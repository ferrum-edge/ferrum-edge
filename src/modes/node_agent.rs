//! Node agent mode — per-node eBPF capture manager for ambient mesh.
//!
//! `FERRUM_MODE=node_agent` runs as a DaemonSet companion alongside the
//! ambient mesh proxy. It attaches BPF programs to enrolled pods' cgroups
//! and veth interfaces to transparently redirect traffic to the co-located
//! Ferrum proxy.
//!
//! The node agent does NOT run proxy listeners. Traffic capture is its sole
//! responsibility.

use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::hash::{Hash, Hasher};
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use futures_util::{Stream, StreamExt};
use k8s_openapi::api::core::v1::{Container, Node, Pod, PodSpec, PodStatus, Probe};
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;
use kube::api::ListParams;
use kube::runtime::WatchStreamExt;
use kube::runtime::watcher::{self as kube_watcher, Event};
use kube::{Client, api::Api};
use tracing::{debug, error, info, warn};

use crate::admin::jwt_auth::create_jwt_manager_from_env;
use crate::admin::{self, AdminState};
use crate::capture::{
    CaptureConfig, CaptureMode, FERRUM_INCLUDE_OUTBOUND_PORTS_ANNOTATION,
    ISTIO_INCLUDE_OUTBOUND_PORTS_ANNOTATION, IncludeOutboundPorts, IptablesPlan,
    include_outbound_ports_from_annotations,
};
use crate::cni::ownership::{
    CniCleanupLimitExceeded, DurableCniCleanupSnapshot, DurableCniOwnershipRecord,
    cni_ownership_store_state, configure_cni_ownership_store, is_safe_cni_pod_uid,
    load_configured_cni_ownership, ownership_store_path_for_socket,
    persist_configured_cni_ownership,
};
use crate::cni::rpc::{CniRpcRequest, CniRpcResponse, RpcVerb};
use crate::cni::spec::{
    CniValidAttachment, ingest_valid_attachments, is_safe_cni_container_id, is_safe_cni_ifname,
};
use crate::config::EnvConfig;
use crate::config::conf_file::resolve_ferrum_var;
#[cfg(any(test, target_os = "linux"))]
use crate::ebpf::NODE_WAYPOINT_INGRESS_REDIRECT_RULE_PRIORITY;
use crate::ebpf::cgroup;
use crate::ebpf::ingress_topology::{
    IngressTopologyMonitor, IngressTopologyOutcome, IngressTopologyStatus,
    IngressTopologyValidator, MAX_CONFIGURED_INTERFACE_BYTES, MAX_CONFIGURED_INTERFACES,
};
use crate::ebpf::kernel_probe::{self, KernelProbeResult};
use crate::ebpf::pod_watcher::{self, EnrollmentDecision};
use crate::ebpf::veth;
use crate::ebpf::{
    CaptureContract, DEFAULT_NODE_AGENT_SOCKET_PATH, EbpfBackend, FallbackMode, INCLUDE_PORTS_MAX,
    IncludePortsPolicy, NODE_AGENT_CAPTURE_STATE_IDENTITY_BRIDGE_UNAVAILABLE,
    NODE_AGENT_CAPTURE_STATE_INTERFACE_TOPOLOGY_UNAVAILABLE,
    NODE_AGENT_CAPTURE_STATE_PARTIALLY_ATTACHED, NODE_AGENT_CAPTURE_STATE_READY,
    NODE_AGENT_CAPTURE_STATE_UNAVAILABLE, NODE_WAYPOINT_INGRESS_REDIRECT_MARK,
    NODE_WAYPOINT_INGRESS_REDIRECT_TABLE, NodeAgentMetrics, NodeAgentProxyMode, PodAttachmentState,
    PodInfo, TcAttachDirection,
};
use crate::modes::node_agent_cni_server::{
    self, CniListenerExit, CniWorkItem, CniWorkReceiver, cni_work_channel, spawn_cni_listener,
};
use crate::proxy::node_waypoint_udp_reply_source::ReplySourceGeneration;

const DEFAULT_CGROUP_ROOT: &str = "/sys/fs/cgroup";
const DEFAULT_BPF_FS_PATH: &str = crate::ebpf::BPF_FS_MOUNT_PATH;
const DEFAULT_FALLBACK_MODE: &str = "fail";
const CNI_METADATA_FETCH_TIMEOUT: Duration = Duration::from_millis(750);
/// Bounded attempts at the CNI ADD pod metadata GET. Two attempts plus the
/// pause between them stay well under the ferrum-cni RPC client timeout
/// (`DEFAULT_RPC_TIMEOUT` = 5s), so a transient API hiccup is absorbed while a
/// real outage still answers ADD (fail closed) before the client gives up.
const CNI_METADATA_FETCH_ATTEMPTS: u32 = 2;
const CNI_METADATA_FETCH_RETRY_DELAY: Duration = Duration::from_millis(100);
/// Sanitized ADD refusal when the pod's Kubernetes metadata cannot be read:
/// without labels/annotations the node-agent cannot tell whether the pod must
/// be captured, and acknowledging ADD would let an opted-in pod start outside
/// the mesh (GHSA-7x6j-vmqm-xx2v). kubelet retries the sandbox.
pub(crate) const CNI_ADD_METADATA_UNAVAILABLE_REASON: &str = "Kubernetes API pod metadata is unavailable; ADD fails closed so the pod cannot start outside the mesh";
/// Sanitized ADD refusal when an opted-in pod's capture enrollment did not land
/// (GHSA-7x6j-vmqm-xx2v). kubelet retries the sandbox.
pub(crate) const CNI_ADD_ENROLLMENT_INCOMPLETE_REASON: &str = "pod is opted in to the mesh but capture enrollment did not complete; ADD fails closed so the pod cannot start outside the mesh";
/// Live Kubernetes ADD-dependency probe budget for CNI STATUS.
///
/// Equal to the ADD metadata GET budget so STATUS cannot occupy the serial
/// node-agent CNI work loop longer than an ADD metadata attempt. Both stay
/// well under the ferrum-cni RPC client timeout (`DEFAULT_RPC_TIMEOUT` = 5s).
const CNI_STATUS_KUBE_PROBE_TIMEOUT: Duration = CNI_METADATA_FETCH_TIMEOUT;
/// Sanitized STATUS failure when the Kubernetes API refuses the readiness probe.
const CNI_STATUS_KUBE_UNAVAILABLE_REASON: &str =
    "Kubernetes API dependency is unavailable; not ready for ADD";
/// Sanitized STATUS failure when the readiness probe exceeds its bound.
const CNI_STATUS_KUBE_TIMEOUT_REASON: &str =
    "Kubernetes API dependency probe timed out; not ready for ADD";
const POD_ENROLLMENT_RETRY_BACKOFF: Duration = Duration::from_secs(30);
const INGRESS_TOPOLOGY_INITIAL_TIMEOUT: Duration = Duration::from_secs(2);
const INGRESS_TOPOLOGY_DATAPATH_RETRY: Duration = Duration::from_secs(5);
const UDP_REGISTRY_RETRACTION_RETRY: Duration = Duration::from_secs(1);
const UDP_CAPTURE_READINESS_POLL: Duration = Duration::from_millis(250);
/// Bounded Node GET used to publish and revalidate this node's Kubernetes UID.
/// Matches the privileged preflight's lookup window so both authorities fail in
/// the same outage rather than one masking the other.
const NODE_UID_LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);
const UDP_HANDSHAKE_ORPHAN_GRACE: Duration = Duration::from_secs(30);
// Verified handshakes need longer than the ordinary orphan grace for producer
// polling, bounded responder batches, and process restarts, but cannot live
// forever after their producer exits. 20 * the 30s grace gives those paths ten
// minutes in production while keeping the test helper's age injectable.
const VERIFIED_UDP_HANDSHAKE_RETENTION_MULTIPLIER: u32 = 20;

static FAILED_POD_ENROLLMENT_ATTEMPTS: LazyLock<DashMap<String, FailedPodEnrollmentAttempt>> =
    LazyLock::new(DashMap::new);
/// Pod UIDs whose adopted (earlier-generation) link release was decided —
/// re-enrollment, removal, or absence from the relist — but failed, so the
/// retry tick retries it even when no pod state is left to say so
/// (GHSA-7q68-vc4h-r27x).
static ADOPTED_POD_LINK_RELEASES_PENDING: LazyLock<DashMap<String, ()>> =
    LazyLock::new(DashMap::new);
/// Pods (keyed by `pod_state_key`) whose hostNetwork enrollment skip was
/// already logged at `WARN` (issue #7818). Every watcher `Apply` event and
/// every relist re-evaluates enrollment, so without this the WARN repeated for
/// the pod's whole life. Cleared when the pod is deleted.
static HOST_NETWORK_SKIP_WARNED: LazyLock<DashMap<String, ()>> = LazyLock::new(DashMap::new);
/// Upper bound on [`HOST_NETWORK_SKIP_WARNED`]. A node runs far fewer pods;
/// past the bound a skip is still logged, only at `debug!`, so a watch gap that
/// misses Deletes can never grow the set without limit.
const HOST_NETWORK_SKIP_WARNED_MAX: usize = 4096;
/// Pending per-pod capture failures, keyed by `pod_state_key` (owning
/// `pod_states` instance + pod UID). An entry is present only while its set is
/// non-empty; it is mutated only through the remember/forget API below.
static PENDING_CAPTURE_FAILURES: LazyLock<
    DashMap<String, std::collections::BTreeSet<CaptureFailureOp>>,
> = LazyLock::new(DashMap::new);
/// Ferrum-CNI-owned attachment identities keyed by generation + CNI network +
/// `(containerID, ifname)`.
///
/// Only pods whose enrollment was driven by a successful CNI ADD (with both
/// `container_id` and `ifname`) appear here. GC removes stale Ferrum state by
/// comparing this index against the runtime's valid-attachment set — never by
/// sweeping watcher-only enrollments or another node-agent generation's keys.
///
/// A pod may have more than one attachment claim. GC is authoritative only for
/// the network named in its request, and shared pod-capture state is removed
/// only when no other Ferrum claim remains. When CNI is enabled, the records are
/// mirrored into a crash-safe durable store beside the configured CNI socket so
/// a process restart can rehydrate ownership and the exact cleanup snapshot GC
/// needs before acting. In-memory keys remain scoped by `pod_states` address so
/// concurrent test harnesses / foreign generations are never swept.
static CNI_OWNED_ATTACHMENTS: LazyLock<DashMap<String, CniOwnedAttachment>> =
    LazyLock::new(DashMap::new);
/// Pods (keyed by `pod_state_key`) whose live cleanup snapshot is over a durable
/// ownership record limit, so their last committed snapshot stays in the store.
/// A live pod whose restored claim could not be refreshed is tracked the same way.
///
/// Capture of such a pod is complete. It is therefore neither a failed
/// enrollment nor a pending capture failure: it fences GC of that pod and is
/// checked again on the retry tick, and must not withhold node-wide readiness.
static CNI_OWNERSHIP_OVER_LIMIT: LazyLock<DashMap<String, ()>> = LazyLock::new(DashMap::new);

/// Attachment identity recorded for Ferrum CNI ADD ownership / GC matching,
/// plus the cleanup projection required to tear down Ferrum-owned eBPF state
/// after a restart when live `pod_states` is empty.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CniOwnedAttachment {
    network_name: String,
    container_id: String,
    ifname: String,
    pod_uid: String,
    cleanup: DurableCniCleanupSnapshot,
}

/// One pending, retryable capture failure recorded against a pod-state
/// identity (`pod_state_key`: the owning `pod_states` instance plus pod UID).
///
/// Every operation carries exactly the typed data its retry or supersession
/// needs, so no record is ever encoded into, or parsed back out of, a string.
/// Records are created and dropped only through `remember_capture_failure` /
/// `forget_capture_failure` / `forget_capture_failures_matching`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum CaptureFailureOp {
    /// A live pod's move to this IPv4 address failed part-way: its redirect
    /// scope and/or pod-IP entry may already be written there while the tracked
    /// address was not advanced.
    PodIpUpdate(std::net::Ipv4Addr),
    /// IPv6 counterpart of `PodIpUpdate`.
    PodIp6Update(std::net::Ipv6Addr),
    /// A live pod's node probe-port maps could not be brought to `desired_ports`.
    NodeProbePortUpdate { desired_ports: Vec<u16> },
    /// A live pod's Ambient UDP readiness bit could not be reconciled.
    UdpReadiness,
    /// A live pod's inbound redirect scope/flag write failed part-way, so the
    /// BPF-written scope may differ from the tracked `inbound_redirect_ports`.
    InboundRedirectUpdate,
    /// Removal blocker: the pod-IP entry (and its redirect scope) for this
    /// address may still be present.
    PodIpRemove(std::net::IpAddr),
    /// Removal blocker: the pod's cgroup/tc programs may still be attached.
    PodDetach,
    /// Removal blocker: a node probe-port map key may still be present.
    NodeProbePortRemove { ip: std::net::IpAddr, port: u16 },
    /// Removal blocker: an includeOutboundPorts cgroup entry may still be present.
    IncludePortsRemove { cgroup_id: u64 },
    /// Removal blocker: a workload-identity cgroup entry may still be present.
    WorkloadIdentityRemove { cgroup_id: u64 },
}

impl CaptureFailureOp {
    /// Whether this record is BPF state that must still be torn down after the
    /// pod is gone. Removal blockers are the durable retry queue for teardown
    /// and survive pod removal; every other record describes a desired state of
    /// a LIVE pod and is meaningless (and must be pruned) once the pod is gone.
    ///
    /// Deliberately exhaustive (no wildcard arm): a new operation must be
    /// classified here, so pod removal can never silently strand it.
    fn blocks_removal(&self) -> bool {
        match self {
            Self::PodIpRemove(_)
            | Self::PodDetach
            | Self::NodeProbePortRemove { .. }
            | Self::IncludePortsRemove { .. }
            | Self::WorkloadIdentityRemove { .. } => true,
            Self::PodIpUpdate(_)
            | Self::PodIp6Update(_)
            | Self::NodeProbePortUpdate { .. }
            | Self::UdpReadiness
            | Self::InboundRedirectUpdate => false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct NodeAgentConfig {
    pub node_name: String,
    pub capture_config: CaptureConfig,
    pub cgroup_root: String,
    pub bpf_fs_path: String,
    pub fallback_mode: FallbackMode,
    pub excluded_namespaces: HashSet<String>,
    pub capture_contract: CaptureContract,
    /// SPIFFE trust domain used to derive each enrolled pod's workload SPIFFE
    /// ID (`spiffe://{trust_domain}/ns/{namespace}/sa/{service_account}`) for
    /// the `FERRUM_WORKLOAD_IDENTITY` map (GAP-1b). Sourced from
    /// `FERRUM_K8S_TRUST_DOMAIN` (default `cluster.local`) so it matches the
    /// CP-side SPIFFE format that the node-waypoint resolver enrolls.
    pub trust_domain: String,
    /// Directory under which the node-agent publishes a per-pod registry file
    /// (`<dir>/<pod_uid>` containing the pod cgroup path plus optional
    /// `ipv4=`/`ipv6=` source-IP lines) for the mesh proxy's in-netns capture
    /// listeners or Ambient UDP producer to consume. `Some` when NodeWaypoint
    /// in-netns TCP capture or Ambient UDP capture needs the registry; `None`
    /// disables publishing entirely. Sourced from
    /// `FERRUM_MESH_NODE_WAYPOINT_POD_REGISTRY_DIR`.
    pub node_waypoint_pod_registry_dir: Option<std::path::PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct PodSourceIps {
    pub ipv4: Option<std::net::Ipv4Addr>,
    pub ipv6: Option<std::net::Ipv6Addr>,
}

impl PodSourceIps {
    /// Prefer the primary CNI's allocation for THIS sandbox (the chained
    /// `prevResult` the ADD carried) over Kubernetes status, which is usually
    /// still empty at ADD and can name a previous sandbox's address on a
    /// sandbox restart. An empty allocation keeps the status view unchanged.
    fn preferring_cni_allocation(self, allocation: &[std::net::IpAddr]) -> Self {
        if allocation.is_empty() {
            return self;
        }
        let mut ips = Self::default();
        for ip in allocation {
            match ip {
                std::net::IpAddr::V4(ip) if ips.ipv4.is_none() => ips.ipv4 = Some(*ip),
                std::net::IpAddr::V6(ip) if ips.ipv6.is_none() => ips.ipv6 = Some(*ip),
                _ => {}
            }
        }
        ips
    }

    #[cfg(test)]
    fn from_primary_str(ip: Option<&str>) -> Self {
        let mut ips = Self::default();
        if let Some(ip) = ip {
            ips.insert_str(ip);
        }
        ips
    }

    fn from_status(status: Option<&PodStatus>) -> Self {
        let mut ips = Self::default();
        let Some(status) = status else {
            return ips;
        };
        if let Some(primary) = status.pod_ip.as_deref() {
            ips.insert_str(primary);
        }
        if let Some(pod_ips) = &status.pod_ips {
            for pod_ip in pod_ips {
                ips.insert_str(&pod_ip.ip);
            }
        }
        ips
    }

    fn insert_str(&mut self, ip: &str) {
        match ip.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(ip)) => {
                if self.ipv4.is_none() {
                    self.ipv4 = Some(ip);
                }
            }
            Ok(std::net::IpAddr::V6(ip)) => {
                if self.ipv6.is_none() {
                    self.ipv6 = Some(ip);
                }
            }
            Err(_) => {}
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct NodeSourceIps {
    ipv4: Vec<std::net::Ipv4Addr>,
    ipv6: Vec<std::net::Ipv6Addr>,
}

impl NodeSourceIps {
    fn is_empty(&self) -> bool {
        self.ipv4.is_empty() && self.ipv6.is_empty()
    }

    fn insert(&mut self, ip: std::net::IpAddr) {
        match ip {
            std::net::IpAddr::V4(ip) => {
                if !self.ipv4.contains(&ip) {
                    self.ipv4.push(ip);
                }
            }
            std::net::IpAddr::V6(ip) => {
                if !self.ipv6.contains(&ip) {
                    self.ipv6.push(ip);
                }
            }
        }
    }

    #[cfg(test)]
    fn extend(&mut self, other: NodeSourceIps) {
        for ip in other.ipv4 {
            self.insert(std::net::IpAddr::V4(ip));
        }
        for ip in other.ipv6 {
            self.insert(std::net::IpAddr::V6(ip));
        }
    }
}

/// CNI plugin listener configuration. Resolved from the env config in
/// `run` so the eBPF path and the fallback path agree on whether the
/// listener should come up. Empty `socket_path` is normalized to the
/// default in `EnvConfig`; the boolean `enabled` is the operator switch
/// that flips the entire CNI hot path on or off.
#[derive(Debug, Clone)]
pub struct CniListenerConfig {
    pub enabled: bool,
    pub socket_path: String,
}

impl CniListenerConfig {
    pub fn from_env_config(env_config: &EnvConfig) -> Self {
        Self {
            enabled: env_config.node_agent_cni_enabled,
            socket_path: env_config.node_agent_cni_socket_path.clone(),
        }
    }
}

/// Validate `FERRUM_NODE_AGENT_BPF_FS_PATH` against the fixed pin contract.
///
/// Every pinned map lives at a constant path under
/// [`crate::ebpf::BPF_PIN_DIR`], shared with the mesh-proxy / NodeWaypoint
/// readers, so the in-container bpffs mount point cannot move. A different
/// value would let the capability probe pass on one mount while pins are
/// written to (and read from) another, so it is refused at startup. To use a
/// non-default *host* bpffs, mount it at `/sys/fs/bpf` inside the container
/// (the Helm chart does this for `nodeAgent.bpfFsPath`).
fn validate_bpf_fs_path(raw: Option<String>) -> Result<String, String> {
    let Some(raw) = raw else {
        return Ok(DEFAULT_BPF_FS_PATH.to_string());
    };
    let trimmed = raw.trim();
    let normalized = trimmed.trim_end_matches('/');
    if trimmed.is_empty() || normalized == DEFAULT_BPF_FS_PATH {
        return Ok(DEFAULT_BPF_FS_PATH.to_string());
    }
    Err(format!(
        "FERRUM_NODE_AGENT_BPF_FS_PATH={} is not supported: Ferrum pins its BPF maps at \
         fixed paths under {} that the mesh proxy also opens, so bpffs must be mounted at \
         {} inside the container. Mount a non-default host bpffs at {} instead \
         (the Helm chart does this for nodeAgent.bpfFsPath)",
        crate::startup::sanitize_startup_scalar(trimmed),
        crate::ebpf::BPF_PIN_DIR,
        DEFAULT_BPF_FS_PATH,
        DEFAULT_BPF_FS_PATH,
    ))
}

/// `FERRUM_MESH_TOPOLOGY` as the node-agent sees it: parsed by the same
/// [`crate::modes::mesh::MeshTopology::parse`] the mesh proxy uses (default
/// `sidecar` when unset), so a typo fails node-agent startup instead of being
/// read as "not ambient" (issue #7237).
fn node_agent_mesh_topology() -> Result<crate::modes::mesh::MeshTopology, String> {
    crate::modes::mesh::MeshTopology::parse(
        &resolve_ferrum_var("FERRUM_MESH_TOPOLOGY").unwrap_or_else(|| "sidecar".to_string()),
    )
}

/// Set when a non-Ambient node-agent could not remove a node identity or
/// registry-sync proof an earlier Ambient incarnation left (issue #7820); the
/// maintenance tick retries until both are gone.
static STALE_AMBIENT_NODE_PUBLICATIONS_PENDING: AtomicBool = AtomicBool::new(false);

/// Remove the node-bound publications an earlier Ambient node-agent may have
/// left in the shared registry, in `publish_node_identity`'s order: the
/// registry-sync proof first, then the identity. A topology that does not
/// publish them must not let a predecessor's proof outlive the registry
/// contents it vouched for, or a later rollback to Ambient could let the
/// preflight accept it before the new agent relists. Returns whether both are
/// gone.
fn retract_stale_ambient_node_publications(registry_dir: &std::path::Path) -> bool {
    let mut retracted = true;
    if let Err(error) =
        crate::proxy::udp_placement_migration::clear_registry_sync_marker(registry_dir)
    {
        warn!(
            error = %crate::startup::sanitize_startup_scalar(&error),
            "could not remove an Ambient UDP registry proof left by an earlier Ambient \
             node-agent; retrying on the maintenance cadence"
        );
        retracted = false;
    }
    if let Err(error) = crate::proxy::udp_placement_migration::retract_node_identity(registry_dir) {
        warn!(
            error = %crate::startup::sanitize_startup_scalar(&error),
            "could not remove a node identity left by an earlier Ambient node-agent; \
             retrying on the maintenance cadence"
        );
        retracted = false;
    }
    retracted
}

/// Whether this node-agent resolves and publishes its Node UID (issue #7820).
fn node_identity_lookup_enabled(config: &NodeAgentConfig) -> bool {
    node_identity_lookup_enabled_for(
        config.node_waypoint_pod_registry_dir.is_some(),
        node_agent_mesh_topology(),
    )
}

/// Only the Ambient topology consumes the published node identity (its UDP
/// placement proof and the privileged preflight), and the chart grants
/// `get nodes` only for it. NodeWaypoint also publishes the pod registry, but a
/// lookup there could only fail with a 403 every maintenance tick.
fn node_identity_lookup_enabled_for(
    registry_published: bool,
    topology: Result<crate::modes::mesh::MeshTopology, String>,
) -> bool {
    registry_published && topology == Ok(crate::modes::mesh::MeshTopology::Ambient)
}

impl NodeAgentConfig {
    pub fn from_env_config(env_config: &EnvConfig) -> Result<Self, String> {
        let node_name = resolve_ferrum_var("FERRUM_NODE_AGENT_NODE_NAME").ok_or(
            "FERRUM_NODE_AGENT_NODE_NAME is required in node_agent mode \
             (set via Kubernetes downward API: spec.nodeName)"
                .to_string(),
        )?;
        if node_name.trim().is_empty() {
            return Err("FERRUM_NODE_AGENT_NODE_NAME must not be empty".to_string());
        }

        let mut capture_config = CaptureConfig::from_env()?;
        // The node-agent DaemonSet runs `hostNetwork: true` (host netns), so the
        // UDP TPROXY `addrtype --dst-type LOCAL` direction split (valid only in a
        // pod netns) is suppressed for it — see
        // `CaptureConfig::host_netns` and `udp_tproxy_commands_for_family`.
        //
        // The node-agent itself never emits UDP rules: it has no UDP listener, and
        // rules without a socket are a black hole. UDP capture is owned by the mesh
        // proxy — the injector's pod-netns init container for Sidecar, and for
        // Ambient either the per-pod-netns producer or the host-network capture
        // path (issue #3288), both of which install and consume their own rules.
        // eBPF does not cover UDP either (TCP-only connect()-cgroup hooks). The
        // node-agent's UDP role is publishing the pod registry and gating the tc
        // UDP guard on the producer's readiness marker.
        capture_config.host_netns = true;
        // Both the node-agent and the mesh proxy read FERRUM_MESH_OUTBOUND_LISTEN_ADDR
        // (default 127.0.0.1:15001), so the eBPF connect4 rewrite port and the
        // proxy's in-netns listener stay aligned — co-deployed node-waypoint
        // node-agent + proxy must set this env consistently. Port 0 means the
        // proxy disables its outbound listener, so disable outbound capture here
        // too (no connect4/connect6, no in-netns registry) rather than rewrite
        // egress to a dead loopback port; inbound capture is unaffected.
        match resolve_ferrum_var("FERRUM_MESH_OUTBOUND_LISTEN_ADDR")
            .and_then(|raw| raw.trim().parse::<std::net::SocketAddr>().ok())
        {
            Some(addr) if addr.port() == 0 => capture_config.outbound_capture_enabled = false,
            Some(addr) => capture_config.outbound_port = addr.port(),
            None => {}
        }
        capture_config.ensure_exclude_port(env_config.node_agent_hbone_redirect_port);
        let cgroup_root = resolve_ferrum_var("FERRUM_NODE_AGENT_CGROUP_ROOT")
            .unwrap_or_else(|| DEFAULT_CGROUP_ROOT.to_string());
        let bpf_fs_path =
            validate_bpf_fs_path(resolve_ferrum_var("FERRUM_NODE_AGENT_BPF_FS_PATH"))?;
        let fallback_mode = FallbackMode::parse(
            &resolve_ferrum_var("FERRUM_NODE_AGENT_FALLBACK_MODE")
                .unwrap_or_else(|| DEFAULT_FALLBACK_MODE.to_string()),
        )?;

        let excluded_namespaces = pod_watcher::excluded_namespaces_from_env();
        let mut capture_contract = CaptureContract::new(
            env_config.node_agent_proxy_mode,
            capture_config.outbound_port,
            env_config.node_agent_hbone_redirect_port,
        )?;

        // In-netns capture is the default for NodeWaypoint: publish the per-pod
        // registry whenever the node-agent runs in NodeWaypoint proxy mode with
        // outbound capture enabled. The registry is also published for every
        // Ambient topology (see `should_publish_registry` below); otherwise it
        // stays `None` and the filesystem work is skipped on the hot paths.
        let node_waypoint_in_netns = env_config.node_agent_proxy_mode
            == NodeAgentProxyMode::NodeWaypoint
            && capture_config.outbound_capture_enabled;
        // Inbound tc ingress redirect (issue #3287). Off unless the operator
        // names at least one node capture interface: the redirect replaces the
        // node-global iptables REDIRECT for enrolled workloads and needs an
        // explicit attach point, and silently guessing the uplink would be a
        // node-wide datapath change made on the node-agent's own initiative.
        capture_contract.ingress_redirect_ifaces = node_agent_ingress_redirect_ifaces_from_env()?;
        capture_contract.node_waypoint_ingress_redirect_mark =
            if capture_contract.ingress_redirect_ifaces.is_empty() {
                0
            } else {
                NODE_WAYPOINT_INGRESS_REDIRECT_MARK
            };
        // The steer target is the proxy's TRANSPARENT INBOUND CAPTURE listener,
        // NOT the HBONE listener: HBONE terminates authenticated H2 CONNECT
        // over mesh mTLS, while captured traffic is raw application bytes.
        //
        // Both processes derive the port from the SAME variable
        // (`FERRUM_MESH_INBOUND_LISTEN_ADDR`, which the proxy binds), so there
        // is no second setting that can silently disagree — and a chart that
        // sets it on only one of the two DaemonSet containers lands on the
        // default on the other, which the validation below still catches if the
        // two are incompatible.
        if !capture_contract.ingress_redirect_ifaces.is_empty() {
            let capture_addr = crate::modes::mesh::node_waypoint_ingress_capture_addr()?;
            crate::modes::mesh::validate_ingress_capture_addr(capture_addr)?;
            capture_contract.ingress_capture_port = capture_addr.port();
            // `0.0.0.0` binds an AF_INET socket, and the kernel never returns
            // an AF_INET socket for an IPv6 wildcard lookup — so the
            // classifier's IPv6 path could not resolve it and would drop every
            // in-scope IPv6 packet fail-closed. Only a `[::]` bind is
            // dual-stack, so IPv6 scope is published only for that case.
            capture_contract.ingress_capture_supports_ipv6 = capture_addr.is_ipv6();
            if !capture_contract.ingress_capture_supports_ipv6 {
                info!(
                    capture_addr = %crate::startup::sanitize_startup_scalar(capture_addr),
                    "The NodeWaypoint inbound capture listener is bound IPv4-only; enrolled pods' \
                     IPv6 inbound traffic is left un-redirected and keeps its existing direct-pod \
                     behavior. Bind FERRUM_MESH_INBOUND_LISTEN_ADDR to [::] to redirect IPv6 too."
                );
            }
        }
        // Fail closed on the whole port contract before anything is attached.
        capture_contract.validate_ingress_redirect()?;
        // The redirect is armed only when every precondition holds; if the
        // operator asked for it and it did not arm, that is a bug in the gate
        // above rather than a silent downgrade, so refuse to start.
        if !capture_contract.ingress_redirect_ifaces.is_empty()
            && !capture_contract.ingress_redirect_enabled()
        {
            return Err(
                "FERRUM_NODE_AGENT_INGRESS_REDIRECT_IFACES is set but the inbound tc ingress \
                 redirect could not be armed; refusing to start rather than silently leaving \
                 inbound capture on the previous datapath"
                    .to_string(),
            );
        }
        // NodeWaypoint captures IPv6 even when an explicit list names IPv4 ranges
        // only. The default list already covers both families.
        if node_waypoint_in_netns
            && !capture_config
                .include_cidrs
                .iter()
                .any(|cidr| cidr_is_ipv6(cidr))
        {
            capture_config.include_cidrs.push("::/0".to_string());
        }
        // Publish the per-pod registry (uid → cgroup) when EITHER the NodeWaypoint
        // TCP in-netns capture path needs it (the historical consumer) OR the
        // topology is Ambient. Ambient's mesh proxy consumes the same registry
        // for both the enabled `NetnsUdpCaptureManager` producer and the disabled
        // `NetnsUdpCleanupManager`; suppressing publication when UDP is disabled
        // would make an enabled-to-disabled rollout unable to visit pod netns and
        // reap stale rules from the prior producer (#2013, codex). The registry
        // is a generic per-pod map; publishing it does NOT change eBPF/redirect
        // behavior — that stays gated on `node_waypoint_in_netns` via the capture
        // contract, so a plain Ambient (LocalPod) deployment gets the registry for
        // the UDP producer WITHOUT the NodeWaypoint forced `::/0` include /
        // connect4-deferral posture. The UDP gate is `udp_capture_enabled && topology == ambient`,
        // but is NOT anded with `outbound_capture_enabled`: the producer binds its own
        // `FERRUM_MESH_CAPTURE_UDP_PORT` inside each pod netns and does not use the
        // TCP `FERRUM_MESH_OUTBOUND_LISTEN_ADDR` listener at all, so a port-0
        // outbound listener (which clears `outbound_capture_enabled` for the TCP
        // connect4/connect6 redirect path) MUST NOT suppress UDP registry
        // publication — doing so would leave the producer polling an empty
        // directory while pod UDP egress bypasses capture/authz (fail-open, #2013
        // codex). The node-agent writes the pod-IP map with UDP readiness closed
        // before publishing this entry. The host-veth tc guard drops pod UDP until
        // the producer installs its guard/socket/rules and publishes
        // `.udp-ready/<uid>`.
        let mesh_topology = node_agent_mesh_topology()?;
        let ambient_topology = mesh_topology == crate::modes::mesh::MeshTopology::Ambient;
        let udp_capture_requested = capture_config.udp_capture_enabled;
        if udp_capture_requested && !ambient_topology {
            warn!(
                mesh_topology = ?mesh_topology,
                "FERRUM_MESH_CAPTURE_UDP_ENABLED=true requires FERRUM_MESH_TOPOLOGY=ambient; the Ambient UDP readiness guard is disabled and registry publication remains topology-dependent"
            );
        }
        let ambient_udp_producer = udp_capture_requested && ambient_topology;
        // The node-agent readiness guard is meaningful only when the Ambient
        // mesh runtime starts `NetnsUdpCaptureManager`. Other topologies keep
        // their documented unsupported/pass-through posture.
        capture_config.udp_capture_enabled = ambient_udp_producer;
        let should_publish_registry = node_waypoint_in_netns || ambient_topology;
        let node_waypoint_pod_registry_dir = if should_publish_registry {
            Some(std::path::PathBuf::from(
                &env_config.mesh_node_waypoint_pod_registry_dir,
            ))
        } else {
            None
        };

        Ok(Self {
            node_name,
            capture_config,
            cgroup_root,
            bpf_fs_path,
            fallback_mode,
            excluded_namespaces,
            capture_contract,
            trust_domain: env_config.k8s_trust_domain.clone(),
            node_waypoint_pod_registry_dir,
        })
    }
}

/// Parse `FERRUM_NODE_AGENT_INGRESS_REDIRECT_IFACES` into a deduplicated,
/// order-preserving interface list.
///
/// Empty / unset (the default) disables the inbound tc ingress redirect
/// entirely. Entries are deduplicated because attaching the same classifier
/// twice to one interface would install two filters that both try to
/// `bpf_sk_assign` the same packet.
fn node_agent_ingress_redirect_ifaces_from_env() -> Result<Vec<String>, String> {
    let Some(raw) = resolve_ferrum_var("FERRUM_NODE_AGENT_INGRESS_REDIRECT_IFACES") else {
        return Ok(Vec::new());
    };
    if raw.len() > MAX_CONFIGURED_INTERFACE_BYTES {
        return Err(format!(
            "FERRUM_NODE_AGENT_INGRESS_REDIRECT_IFACES exceeds the supported {}-byte bound",
            MAX_CONFIGURED_INTERFACE_BYTES
        ));
    }
    let mut ifaces: Vec<String> = Vec::new();
    for name in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if name.len() > 15
            || !name.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':')
            })
        {
            return Err(
                "FERRUM_NODE_AGENT_INGRESS_REDIRECT_IFACES contains an invalid interface name; \
                 names must be 1..=15 bytes and use only ASCII letters, digits, '_', '-', '.', \
                 or ':'"
                    .to_string(),
            );
        }
        let name = name.to_string();
        if !ifaces.contains(&name) {
            if ifaces.len() == MAX_CONFIGURED_INTERFACES {
                return Err(format!(
                    "FERRUM_NODE_AGENT_INGRESS_REDIRECT_IFACES exceeds the supported limit of {} \
                     explicitly configured interfaces",
                    MAX_CONFIGURED_INTERFACES
                ));
            }
            ifaces.push(name);
        }
    }
    Ok(ifaces)
}

/// Whether this node is configured for the NodeWaypoint inbound tc ingress
/// redirect.
///
/// Read by the **mesh proxy** (not just the node-agent) to decide whether to
/// emit its transparent inbound CAPTURE listener: the redirect preserves the
/// packet's original destination, so that listener's accepted socket carries
/// the workload's `podIP:appPort` and replies can only be routed from a
/// transparent socket. Both processes read the same operator variable, so there
/// is no IPC to keep in sync — mirroring the pinned-path / registry-dir
/// contracts the node-waypoint datapath already uses. The PORT contract is
/// likewise single-sourced, from `FERRUM_MESH_INBOUND_LISTEN_ADDR`
/// (`crate::modes::mesh::node_waypoint_ingress_capture_addr`).
///
/// Evaluated once per listener plan / startup, never on a request path.
pub fn node_waypoint_ingress_redirect_configured() -> bool {
    node_agent_ingress_redirect_ifaces_from_env()
        .map(|interfaces| !interfaces.is_empty())
        // Invalid non-empty input must not suppress the proxy listener while
        // the node-agent rejects the same configuration. Returning true keeps
        // the two-process contract fail-closed rather than silently disabling
        // one half.
        .unwrap_or(true)
}

/// Declared inbound TCP application ports for a pod, derived from its
/// `containerPorts`.
///
/// These are the ports the tc ingress redirect is allowed to steer. Non-TCP
/// ports are excluded (the redirect is TCP-only — `bpf_sk_assign` on the TCP
/// path), and so is port `0`. Kubernetes probe ports are deliberately NOT
/// folded in: those keep their existing direct-to-pod exemption through
/// `FERRUM_NODE_PROBE_PORTS` so kubelet health checking never depends on the
/// relay being up.
fn pod_inbound_redirect_ports_from_spec(spec: Option<&PodSpec>) -> Vec<u16> {
    let Some(spec) = spec else {
        return Vec::new();
    };
    let mut ports = Vec::new();
    for container in &spec.containers {
        let Some(container_ports) = container.ports.as_ref() else {
            continue;
        };
        for declared in container_ports {
            if declared
                .protocol
                .as_deref()
                .is_some_and(|protocol| !protocol.eq_ignore_ascii_case("TCP"))
            {
                continue;
            }
            if let Some(port) = valid_probe_port(declared.container_port) {
                ports.push(port);
            }
        }
    }
    ports.sort_unstable();
    ports.dedup();
    ports
}

/// `ip` argument vectors that install local delivery for tc-ingress-redirected
/// inbound packets, for one address family.
///
/// `bpf_sk_assign` attaches the relay socket to the skb, but the IP input path
/// still consults the routing tables: without a rule that classifies the marked
/// packet as LOCAL, `main` resolves it as forwardable and it is delivered to
/// the pod with the assignment silently discarded. The RPDB is scanned in
/// ascending priority order, so the rule sits at
/// `NODE_WAYPOINT_INGRESS_REDIRECT_RULE_PRIORITY` (101) — a LOWER priority
/// number than the kernel `main` rule at 32766, and therefore evaluated
/// **before** it. A rule numbered above `main` would never be reached for these
/// packets.
///
/// The table (`33134`) is Ferrum-owned and distinct from the UDP TPROXY table
/// (`33133`), so tearing one down can never reap the other, and from Istio's
/// conventional tables so a co-resident Istio is unaffected.
///
/// Pure so the exact rule/route shape is unit-testable without root.
// Pure, but only ever *run* on Linux: the production callers are the
// `ip`-invoking Linux impls and the aya loader's netns datapath test.
// Compiling it into a non-Linux library would be dead code under
// `-D warnings`, while the in-crate tests must still exercise the exact
// rule shape on every developer host.
#[cfg(any(test, target_os = "linux"))]
pub(crate) fn ingress_redirect_routing_commands(ipv6: bool) -> Vec<Vec<String>> {
    let ip_family: &[&str] = if ipv6 { &["-6"] } else { &[] };
    let default_route = if ipv6 { "::/0" } else { "0.0.0.0/0" };
    let mark = format!("{NODE_WAYPOINT_INGRESS_REDIRECT_MARK:#x}");
    let table = NODE_WAYPOINT_INGRESS_REDIRECT_TABLE.to_string();
    let priority = NODE_WAYPOINT_INGRESS_REDIRECT_RULE_PRIORITY.to_string();

    let build = |args: Vec<&str>| -> Vec<String> {
        ip_family
            .iter()
            .copied()
            .chain(args)
            .map(str::to_string)
            .collect()
    };

    vec![
        // Delete-before-add keeps installation idempotent across restarts.
        build(vec!["rule", "del", "priority", &priority, "lookup", &table]),
        build(vec![
            "rule", "add", "priority", &priority, "fwmark", &mark, "lookup", &table,
        ]),
        build(vec![
            "route",
            "replace",
            "local",
            default_route,
            "dev",
            "lo",
            "table",
            &table,
        ]),
    ]
}

/// `ip` argument vectors that remove exactly the Ferrum-owned rule and route.
///
/// Deletion names the exact priority + table (never `flush`, never a
/// lookup-only match), so a co-resident routing policy is never disturbed.
// Pure, but only ever *run* on Linux: the production callers are the
// `ip`-invoking Linux impls and the aya loader's netns datapath test.
// Compiling it into a non-Linux library would be dead code under
// `-D warnings`, while the in-crate tests must still exercise the exact
// rule shape on every developer host.
#[cfg(any(test, target_os = "linux"))]
pub(crate) fn ingress_redirect_routing_teardown_commands(ipv6: bool) -> Vec<Vec<String>> {
    let ip_family: &[&str] = if ipv6 { &["-6"] } else { &[] };
    let default_route = if ipv6 { "::/0" } else { "0.0.0.0/0" };
    let table = NODE_WAYPOINT_INGRESS_REDIRECT_TABLE.to_string();
    let priority = NODE_WAYPOINT_INGRESS_REDIRECT_RULE_PRIORITY.to_string();

    let build = |args: Vec<&str>| -> Vec<String> {
        ip_family
            .iter()
            .copied()
            .chain(args)
            .map(str::to_string)
            .collect()
    };

    vec![
        build(vec!["rule", "del", "priority", &priority, "lookup", &table]),
        build(vec![
            "route",
            "del",
            "local",
            default_route,
            "dev",
            "lo",
            "table",
            &table,
        ]),
    ]
}

/// Install the inbound-redirect local-delivery routing for every family the
/// capture listener can actually accept.
///
/// The load-bearing `rule add` / `route replace` are **fatal** on failure —
/// TPROXY-style steering without local delivery is a black hole, so the two go
/// in together or not at all. Only the idempotence `rule del` is best-effort.
///
/// Failure is **partial by nature**: an earlier command can be in place when a
/// later route fails, so `initialize_backend_after_load` removes the
/// Ferrum-owned routing in place on that path — safe there because no
/// classifier has attached yet. Once a classifier IS attached, removal moves to
/// [`release_ingress_redirect_routing`], which runs after `cleanup_all` has
/// retried the detach and withholds the removal while a classifier may be live.
fn install_ingress_redirect_routing(supports_ipv6: bool) -> Result<(), String> {
    #[cfg(test)]
    let result = ingress_redirect_routing_seam::install(supports_ipv6);
    #[cfg(not(test))]
    let result = install_ingress_redirect_routing_impl(supports_ipv6);
    result
}

/// Best-effort teardown of the inbound-redirect routing. Always best-effort:
/// it runs on shutdown and on every unsuccessful startup path, where a missing
/// rule is the expected outcome, and a failure must never mask the original
/// error.
///
/// Do NOT call this directly from a path where a classifier may be attached —
/// go through [`release_ingress_redirect_routing`], which gates on the
/// classifier being provably gone.
fn remove_ingress_redirect_routing() {
    #[cfg(test)]
    ingress_redirect_routing_seam::remove();
    #[cfg(not(test))]
    remove_ingress_redirect_routing_impl();
}

/// Unit-test seam for the routing halves. `ip` is a privileged, node-global
/// side effect, so the in-crate tests never run it: they drive install/teardown
/// ordering through this recorder instead. Not activating it is itself a
/// failure, so a test can never silently shell out.
#[cfg(test)]
pub(crate) mod ingress_redirect_routing_seam {
    use std::cell::RefCell;

    #[derive(Debug, Default, Clone, PartialEq, Eq)]
    pub(crate) struct RoutingCalls {
        pub installs: usize,
        pub removals: usize,
        pub install_supports_ipv6: Option<bool>,
    }

    struct SeamState {
        fail_install: bool,
        calls: RoutingCalls,
        /// Optional log shared with a `MockEbpfBackend`, so a test can assert
        /// the ordering between classifier detach and routing removal from one
        /// interleaved sequence.
        op_log: Option<std::sync::Arc<std::sync::Mutex<Vec<String>>>>,
    }

    thread_local! {
        static SEAM: RefCell<Option<SeamState>> = const { RefCell::new(None) };
    }

    /// Arm the seam for the current thread. `fail_install` models a partially
    /// applied `ip` batch (e.g. the v4 rule landed, the v6 route did not).
    pub(crate) fn activate(fail_install: bool) {
        activate_with_log(fail_install, None);
    }

    pub(crate) fn activate_with_log(
        fail_install: bool,
        op_log: Option<std::sync::Arc<std::sync::Mutex<Vec<String>>>>,
    ) {
        SEAM.with(|seam| {
            *seam.borrow_mut() = Some(SeamState {
                fail_install,
                calls: RoutingCalls::default(),
                op_log,
            });
        });
    }

    fn record(state: &SeamState, op: &str) {
        if let Some(log) = &state.op_log
            && let Ok(mut entries) = log.lock()
        {
            entries.push(op.to_string());
        }
    }

    /// Disarm and return what the production code did.
    pub(crate) fn take_calls() -> RoutingCalls {
        SEAM.with(|seam| {
            seam.borrow_mut()
                .take()
                .map(|state| state.calls)
                .unwrap_or_default()
        })
    }

    pub(super) fn install(supports_ipv6: bool) -> Result<(), String> {
        SEAM.with(|seam| match seam.borrow_mut().as_mut() {
            Some(state) => {
                state.calls.installs += 1;
                state.calls.install_supports_ipv6 = Some(supports_ipv6);
                record(state, "install_ingress_redirect_routing");
                if state.fail_install {
                    Err("injected ingress redirect routing install failure".to_string())
                } else {
                    Ok(())
                }
            }
            // Never shell out to a privileged `ip` from a unit test.
            None => Err("ingress redirect routing seam is not activated".to_string()),
        })
    }

    pub(super) fn remove() {
        SEAM.with(|seam| {
            if let Some(state) = seam.borrow_mut().as_mut() {
                state.calls.removals += 1;
                record(state, "remove_ingress_redirect_routing");
            }
        });
    }
}

#[cfg(all(target_os = "linux", not(test)))]
fn install_ingress_redirect_routing_impl(supports_ipv6: bool) -> Result<(), String> {
    install_ingress_redirect_routing_with(supports_ipv6, |args| {
        std::process::Command::new("ip").args(args).output()
    })
}

#[cfg(any(target_os = "linux", all(test, unix)))]
fn install_ingress_redirect_routing_with(
    supports_ipv6: bool,
    mut execute: impl FnMut(&[String]) -> std::io::Result<std::process::Output>,
) -> Result<(), String> {
    for ipv6 in [false, true] {
        if ipv6 && !supports_ipv6 {
            continue;
        }
        for args in ingress_redirect_routing_commands(ipv6) {
            let best_effort = args.iter().any(|arg| arg == "del");
            match execute(&args) {
                Ok(output) if output.status.success() => {}
                Ok(output) if best_effort => {
                    debug!(
                        args = ?args,
                        stderr = %crate::startup::sanitize_startup_scalar(String::from_utf8_lossy(&output.stderr).trim()),
                        "Idempotence delete of the inbound redirect routing found nothing to remove"
                    );
                }
                Ok(output) => {
                    return Err(format!(
                        "`ip {}` failed with {}; provider details withheld. \
                         Ensure iproute2 is installed and the container has NET_ADMIN",
                        args.join(" "),
                        output.status
                    ));
                }
                Err(e) => {
                    return Err(format!(
                        "could not run `ip {}` ({:?}); provider details withheld. \
                         Ensure iproute2 is installed and the container has NET_ADMIN",
                        args.join(" "),
                        e.kind()
                    ));
                }
            }
        }
    }
    Ok(())
}

#[cfg(all(not(target_os = "linux"), not(test)))]
fn install_ingress_redirect_routing_impl(_supports_ipv6: bool) -> Result<(), String> {
    Err("the NodeWaypoint inbound tc ingress redirect is Linux-only".to_string())
}

/// Teardown stays **best-effort** — it runs on shutdown and on every
/// unsuccessful startup path, where "nothing to remove" is the expected outcome
/// and a failure must never mask the original error. But best-effort is not the
/// same as unobserved: a command that RUNS and exits non-zero for a reason other
/// than "no such rule/route" means Ferrum-owned policy routing is still claiming
/// the redirect fwmark, which can interfere with other software on the node and
/// will silently pre-satisfy a later reinstall.
///
/// So each command's exit status is inspected and reported. The diagnostic is
/// bounded (`ip`'s stderr, trimmed, first line only, capped) for classification.
/// Logs withhold provider text in full; only the argv's fixed Ferrum
/// rule/route/table/priority constants and the measured exit status are emitted.
#[cfg(all(target_os = "linux", not(test)))]
fn remove_ingress_redirect_routing_impl() {
    /// Upper bound on the `ip` stderr text folded into a log line.
    const MAX_TEARDOWN_STDERR_BYTES: usize = 200;

    for ipv6 in [false, true] {
        for args in ingress_redirect_routing_teardown_commands(ipv6) {
            match std::process::Command::new("ip").args(&args).output() {
                Ok(output) if output.status.success() => {}
                Ok(output) => {
                    let stderr = bounded_command_stderr(&output.stderr, MAX_TEARDOWN_STDERR_BYTES);
                    // An absent rule/route is the normal, expected teardown
                    // outcome (idempotent delete), so it stays at debug; any
                    // other non-zero exit leaves Ferrum-owned routing behind and
                    // is surfaced.
                    if teardown_stderr_is_absent_entry(&stderr) {
                        debug!(
                            args = ?args,
                            status = ?output.status.code(),
                            stderr = %crate::startup::sanitize_startup_scalar(&stderr),
                            "Inbound redirect routing teardown found nothing to remove"
                        );
                    } else {
                        warn!(
                            args = ?args,
                            status = ?output.status.code(),
                            stderr = %crate::startup::sanitize_startup_scalar(&stderr),
                            "Inbound redirect routing teardown command exited non-zero; the \
                             Ferrum-owned rule/route may still claim the redirect fwmark. Remove \
                             it manually with the same `ip` arguments if it persists."
                        );
                    }
                }
                Err(e) => {
                    warn!(
                        args = ?args,
                        error = %crate::startup::sanitize_startup_scalar(&e),
                        "Could not run the inbound redirect routing teardown command; the \
                         Ferrum-owned rule/route may still claim the redirect fwmark"
                    );
                }
            }
        }
    }
}

/// First line of a command's stderr, trimmed and capped at `max_bytes` on a
/// character boundary. Keeps a teardown diagnostic bounded no matter what the
/// tool wrote.
#[cfg(all(target_os = "linux", not(test)))]
fn bounded_command_stderr(stderr: &[u8], max_bytes: usize) -> String {
    let text = String::from_utf8_lossy(stderr);
    let line = text.lines().next().unwrap_or("").trim();
    if line.len() <= max_bytes {
        return line.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !line.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &line[..end])
}

/// Whether an `ip rule del` / `ip route del` failure means the entry simply was
/// not there. iproute2 has no stable exit code for this, so match its messages.
#[cfg(all(target_os = "linux", not(test)))]
fn teardown_stderr_is_absent_entry(stderr: &str) -> bool {
    let lowered = stderr.to_ascii_lowercase();
    lowered.contains("no such file or directory")
        || lowered.contains("no such process")
        || lowered.contains("cannot find")
        || lowered.contains("rtnetlink answers: no such")
}

#[cfg(all(not(target_os = "linux"), not(test)))]
fn remove_ingress_redirect_routing_impl() {}

fn cidr_is_ipv6(cidr: &str) -> bool {
    let Some((addr, _prefix)) = cidr.split_once('/') else {
        return false;
    };
    addr.parse::<std::net::IpAddr>()
        .map(|ip| ip.is_ipv6())
        .unwrap_or(false)
}

/// Warn when a pod has an IPv6 address and the configured capture ranges name
/// IPv4 only.
///
/// An explicit range list replaces the default for both address families, so a
/// list written for an IPv4 cluster leaves every IPv6 connection of a dual-stack
/// pod outside the mesh. Nothing else reports that: the pod enrolls and its IPv4
/// traffic is captured. An IPv6 range in either list says the operator decided
/// about IPv6. A pod with an `includeOutboundPorts` policy is captured by port,
/// not by range.
fn warn_if_pod_ipv6_outside_capture_ranges(config: &NodeAgentConfig, state: &PodAttachmentState) {
    let Some(pod_ip6) = state.pod_ip6 else {
        return;
    };
    let capture = &config.capture_config;
    if !capture.outbound_capture_enabled
        || state.include_ports_policy.is_some()
        || capture.include_cidrs.is_empty()
        || capture
            .include_cidrs
            .iter()
            .chain(&capture.exclude_cidrs)
            .any(|cidr| cidr_is_ipv6(cidr))
    {
        return;
    }
    warn!(
        pod_uid = %crate::startup::sanitize_k8s_identifier(&state.pod_uid),
        pod_name = %crate::startup::sanitize_k8s_identifier(&state.pod_name),
        namespace = %crate::startup::sanitize_k8s_identifier(&state.namespace),
        pod_ip6 = %crate::startup::sanitize_k8s_identifier(pod_ip6),
        "This pod has an IPv6 address, but FERRUM_MESH_CAPTURE_INCLUDE_CIDRS names IPv4 ranges \
         only: its outbound IPv6 connections are not captured. Add an IPv6 range such as ::/0 to \
         capture them, or name one in FERRUM_MESH_CAPTURE_EXCLUDE_CIDRS to leave them out on \
         purpose"
    );
}

fn node_agent_node_source_ips_from_env() -> Result<NodeSourceIps, String> {
    let mut ips = NodeSourceIps::default();
    if let Some(raw) = resolve_ferrum_var("FERRUM_NODE_AGENT_NODE_IP") {
        insert_node_source_ip(&mut ips, "FERRUM_NODE_AGENT_NODE_IP", raw.trim())?;
    }
    if let Some(raw) = resolve_ferrum_var("FERRUM_NODE_AGENT_NODE_IPS") {
        for raw_ip in raw.split(',') {
            insert_node_source_ip(&mut ips, "FERRUM_NODE_AGENT_NODE_IPS", raw_ip.trim())?;
        }
    }
    Ok(ips)
}

fn insert_node_source_ip(ips: &mut NodeSourceIps, var_name: &str, raw: &str) -> Result<(), String> {
    if raw.is_empty() {
        return Ok(());
    }
    match raw.parse::<std::net::IpAddr>() {
        Ok(ip) => {
            ips.insert(ip);
            Ok(())
        }
        Err(e) => Err(format!(
            "{var_name} contains invalid IP address {raw:?}: {e}"
        )),
    }
}

fn pod_uses_host_network(pod: &Pod) -> bool {
    pod.spec
        .as_ref()
        .and_then(|spec| spec.host_network)
        .unwrap_or(false)
}

fn pod_probe_ports_from_spec(spec: Option<&PodSpec>) -> Vec<u16> {
    let Some(spec) = spec else {
        return Vec::new();
    };
    let mut ports = Vec::new();
    for container in &spec.containers {
        for probe in [
            container.liveness_probe.as_ref(),
            container.readiness_probe.as_ref(),
            container.startup_probe.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            collect_probe_ports(&mut ports, probe, container);
        }
    }
    ports.sort_unstable();
    ports.dedup();
    ports
}

fn collect_probe_ports(ports: &mut Vec<u16>, probe: &Probe, container: &Container) {
    if let Some(http_get) = &probe.http_get
        && let Some(port) = resolve_probe_port(&http_get.port, container)
    {
        ports.push(port);
    }
    if let Some(tcp_socket) = &probe.tcp_socket
        && let Some(port) = resolve_probe_port(&tcp_socket.port, container)
    {
        ports.push(port);
    }
    if let Some(grpc) = &probe.grpc
        && let Some(port) = valid_probe_port(grpc.port)
    {
        ports.push(port);
    }
}

fn resolve_probe_port(port: &IntOrString, container: &Container) -> Option<u16> {
    match port {
        IntOrString::Int(port) => valid_probe_port(*port),
        IntOrString::String(name) => container.ports.as_ref()?.iter().find_map(|candidate| {
            if candidate.name.as_deref() != Some(name.as_str()) {
                return None;
            }
            if candidate
                .protocol
                .as_deref()
                .is_some_and(|protocol| !protocol.eq_ignore_ascii_case("TCP"))
            {
                return None;
            }
            valid_probe_port(candidate.container_port)
        }),
    }
}

fn valid_probe_port(port: i32) -> Option<u16> {
    u16::try_from(port).ok().filter(|port| *port != 0)
}

fn log_node_agent_startup(config: &NodeAgentConfig) {
    // Configuration and opaque provider fields are withheld independently at
    // tracing boundaries. Fixed event text identifies the operation; provider
    // text must never be treated as a safely quoted validation cause. The node
    // name is a Kubernetes identifier and is shown when it has that shape
    // (issue #7819).
    info!(
        node_name = %crate::startup::sanitize_config_k8s_identifier("FERRUM_NODE_AGENT_NODE_NAME", &config.node_name),
        capture_mode = %crate::startup::sanitize_startup_scalar(format_args!("{:?}", config.capture_config.mode)),
        proxy_mode = %crate::startup::sanitize_startup_scalar(config.capture_contract.proxy_mode),
        outbound_capture_port = %crate::startup::sanitize_startup_scalar(config.capture_contract.outbound_capture_port),
        hbone_redirect_port = %crate::startup::sanitize_startup_scalar(config.capture_contract.hbone_redirect_port),
        cgroup_root = %crate::startup::sanitize_startup_scalar(&config.cgroup_root),
        bpf_fs_path = %crate::startup::sanitize_startup_scalar(&config.bpf_fs_path),
        fallback_mode = %crate::startup::sanitize_startup_scalar(format_args!("{:?}", config.fallback_mode)),
        "Starting node agent"
    );
}

pub async fn run(
    env_config: EnvConfig,
    shutdown_tx: crate::overload::ShutdownSender,
) -> Result<(), anyhow::Error> {
    let config = NodeAgentConfig::from_env_config(&env_config).map_err(anyhow::Error::msg)?;
    log_node_agent_startup(&config);
    if matches!(config.fallback_mode, FallbackMode::Iptables) {
        // Accepted for compatibility, but no longer a way to keep a degraded
        // node serving (issue #7851): see `handle_fallback`.
        warn!(
            "FERRUM_NODE_AGENT_FALLBACK_MODE=iptables is deprecated: a node that fails the eBPF \
             kernel probe now refuses startup exactly like fallback_mode=fail (after removing any \
             Ferrum host iptables capture rules an earlier release left behind). Set \
             FERRUM_NODE_AGENT_FALLBACK_MODE=fail"
        );
        // First, before anything below can fail: stale host jumps cut the
        // node off whatever happens next (topology read error, admin bind
        // error, failed probe, Ambient refusal, healthy eBPF start).
        remove_stale_fallback_host_rules(&mut execute_owned_iptables_commands).await;
    }

    // Read before any listener starts, so the `?` needs no cleanup.
    // `from_env_config` already refused an unparseable value.
    let ambient_topology = node_agent_mesh_topology().map_err(anyhow::Error::msg)?
        == crate::modes::mesh::MeshTopology::Ambient;
    let metrics = Arc::new(NodeAgentMetrics::default());
    crate::plugins::prometheus_metrics::global_registry().set_node_agent_metrics(metrics.clone());
    let startup_ready = Arc::new(AtomicBool::new(false));
    let admin_handles =
        start_node_agent_admin_listeners(&env_config, &shutdown_tx, startup_ready.clone()).await?;

    let probe = kernel_probe::probe_kernel(&config.cgroup_root, &config.bpf_fs_path);
    info!(
        kernel_release = %crate::startup::sanitize_startup_scalar(&probe.kernel_release),
        meets_version = probe.meets_version_requirement,
        cgroup_v2 = probe.cgroup_v2_available,
        bpf_fs = probe.bpf_fs_available,
        "Kernel probe complete"
    );

    let cni_config = CniListenerConfig::from_env_config(&env_config);

    // Fail closed when Ambient UDP capture needs the per-pod registry but the
    // node cannot run eBPF capture (#2013). The `NetnsUdpCaptureManager` producer
    // and disabled `NetnsUdpCleanupManager` on the mesh proxy poll the per-pod
    // registry (`node_waypoint_pod_registry_dir`) as its ONLY source of enrolled
    // pods, and that registry is populated exclusively by the eBPF-backed pod
    // watcher (`run_with_backend` → `handle_kube_pod_applied` → `publish_pod_
    // registry`). Without it the producer would poll an empty directory while
    // enabled capture bypasses authz or disabled cleanup strands stale
    // fail-closed guards. `handle_fallback()` refuses startup too, but knows
    // nothing about the Ambient UDP lifecycle. Refuse startup with an
    // actionable error rather than silently break either lifecycle phase,
    // mirroring `create_backend`'s refusal to no-op when eBPF is unavailable.
    if ambient_udp_registry_requires_ebpf(
        probe.supports_ebpf(),
        ambient_topology,
        config.node_waypoint_pod_registry_dir.is_some(),
    ) {
        metrics.set_topology_degraded(probe.degradation_reason().unwrap_or("unknown"));
        metrics.set_capture_state(NODE_AGENT_CAPTURE_STATE_UNAVAILABLE);
        shutdown_tx.shutdown();
        for handle in admin_handles {
            if let Err(err) = handle.await {
                warn!(error = %crate::startup::sanitize_startup_scalar(&err), "Node agent admin listener task failed");
            }
        }
        anyhow::bail!(
            "Ambient UDP capture and its cleanup require the per-pod registry, but this node \
             cannot run eBPF capture (kernel_release={}, cgroup_v2={}, bpf_fs={}, reason={}), and \
             only the eBPF pod watcher publishes that registry. Without it, enabled UDP capture \
             would leave pod UDP uncaptured and unauthorized, and disabled UDP capture would leave \
             stale fail-closed guards in place. Remediation: upgrade this node to kernel >= 5.7 \
             with cgroup v2 + bpffs mounted (use the -ebpf image variant), and keep workloads that \
             require capture off it until then. FERRUM_NODE_AGENT_FALLBACK_MODE=iptables does not \
             help.",
            probe.kernel_release,
            probe.cgroup_v2_available,
            probe.bpf_fs_available,
            probe.degradation_reason().unwrap_or("unknown"),
        );
    }

    let result = if !probe.supports_ebpf() {
        handle_fallback(&config, &probe, metrics.as_ref()).await
    } else {
        // A backend failure takes the common tail below like every other exit,
        // so the admin listeners are shut down and joined (#2372, #3704).
        match create_backend(&config, &metrics) {
            Ok(backend) => {
                run_with_backend(
                    backend,
                    &config,
                    metrics,
                    &shutdown_tx,
                    startup_ready,
                    cni_config,
                )
                .await
            }
            Err(error) => Err(error),
        }
    };

    shutdown_tx.shutdown();
    for handle in admin_handles {
        if let Err(err) = handle.await {
            warn!(error = %crate::startup::sanitize_startup_scalar(&err), "Node agent admin listener task failed");
        }
    }

    result
}

/// Pure predicate: does this node need to refuse startup because Ambient UDP
/// capture depends on the per-pod registry, but the node cannot run the eBPF
/// pod watcher that populates it?
///
/// Returns `true` when ALL hold:
/// - `supports_ebpf` is `false` (the pod watcher and `publish_pod_registry`
///   never run),
/// - `ambient_topology` is `true` (the registry is needed for the Ambient UDP
///   producer or disabled stale-rule cleanup), and
/// - `registry_dir_configured` is `true` (a registry directory is actually set,
///   so either the producer or disabled cleanup manager has somewhere to poll).
///
/// When `true`, the node-agent must fail startup rather than silently run in a
/// state where pod UDP egress bypasses capture/authz (enabled capture, fail-open,
/// #2013) or stale fail-closed guards stay in place (disabled capture). This is
/// split out as a pure function so the fail-closed decision is unit-testable
/// without the Linux-gated capture path.
fn ambient_udp_registry_requires_ebpf(
    supports_ebpf: bool,
    ambient_topology: bool,
    registry_dir_configured: bool,
) -> bool {
    !supports_ebpf && ambient_topology && registry_dir_configured
}

async fn start_node_agent_admin_listeners(
    env_config: &EnvConfig,
    shutdown_tx: &crate::overload::ShutdownSender,
    startup_ready: Arc<AtomicBool>,
) -> Result<Vec<tokio::task::JoinHandle<()>>, anyhow::Error> {
    let mut handles = Vec::new();
    if !env_config.node_agent_admin_enabled {
        return Ok(handles);
    }
    // Fail closed on HTTPS-only incomplete intent before treating the admin
    // surface as inactive (issue #3704). When plaintext HTTP is also active the
    // shared planner below owns the same TLS/CRL/admin-TLS loads — skip the
    // duplicate I/O here. Inherited default 9443 without TLS stays HTTP-only
    // compatible.
    if env_config.admin_http_port == 0
        && env_config.admin_https_port != 0
        && crate::modes::startup_security::node_agent_admin_https_security_applicable(env_config)
        && !env_config.admin_https_listener_enabled()
    {
        let tls_policy = crate::modes::startup_security::load_tls_policy(env_config)?;
        let crls = crate::modes::startup_security::load_crls_from_env(env_config)?;
        let _ = crate::modes::startup_security::load_admin_https_tls_fail_closed(
            env_config,
            &tls_policy,
            &crls,
            "Invalid node_agent admin TLS configuration",
        )?;
    }
    // HTTP and HTTPS are planned independently. Port 0 disables only that
    // transport; a nonzero HTTPS port with cert/key still starts HTTPS when
    // HTTP is disabled (issue #3704).
    if !crate::modes::startup_security::node_agent_admin_surface_active(env_config) {
        if env_config.admin_https_port == 0 {
            info!(
                "{} — node_agent admin HTTPS listener disabled",
                crate::secrets::report_env_assignment("FERRUM_ADMIN_HTTPS_PORT", "0")
            );
        } else if !env_config.admin_https_explicitly_requested() {
            info!("Node agent admin TLS not configured - HTTPS listener disabled");
        }
        if env_config.admin_http_port == 0 {
            info!(
                "{} — plaintext node_agent admin HTTP listener disabled",
                crate::secrets::report_env_assignment("FERRUM_ADMIN_HTTP_PORT", "0")
            );
            warn!(
                "No node_agent admin API listeners are active — {} and admin HTTPS not configured or {}. The admin API is unreachable.",
                crate::secrets::report_env_assignment("FERRUM_ADMIN_HTTP_PORT", "0"),
                format_args!(
                    "FERRUM_ADMIN_HTTPS_PORT={}",
                    crate::startup::sanitize_startup_scalar(crate::secrets::report_env_field(
                        "FERRUM_ADMIN_HTTPS_PORT",
                        &env_config.admin_https_port.to_string()
                    ))
                )
            );
        }
        return Ok(handles);
    }

    let admin_allowed_cidrs = Arc::new(crate::modes::startup_security::load_admin_allowed_cidrs(
        env_config,
    )?);
    let metrics_auth = Arc::new(crate::modes::startup_security::load_metrics_auth(
        env_config,
    )?);
    let jwt_manager = match create_jwt_manager_from_env() {
        Ok(manager) => manager,
        Err(crate::admin::jwt_auth::JwtError::NotConfigured) => {
            warn!(
                "Admin JWT not configured for node_agent mode, generating a random read-only secret; \
                 authenticated admin endpoints will reject operator tokens"
            );
            crate::admin::jwt_auth::random_read_only_jwt_manager()
                .map_err(|err| anyhow::anyhow!("Invalid admin JWT configuration: {}", err))?
        }
        Err(err) => {
            return Err(anyhow::anyhow!("Invalid admin JWT configuration: {}", err));
        }
    };

    crate::admin::tls_management::set_process_env_config(Arc::new(env_config.clone()));
    let admin_state = AdminState {
        db: None,
        jwt_manager,
        proxy_state: None,
        cached_config: None,
        mode: "node_agent".to_string(),
        read_only: true,
        admin_audit_enabled: env_config.admin_audit_enabled,
        admin_audit_fallback_dir: None,
        admin_require_namespace_claim: env_config.admin_require_namespace_claim,
        startup_ready: Some(startup_ready),
        // Node-agent readiness is governed by this shared flag. The pod relist
        // raises it only while the ingress-interface topology proof is valid;
        // the bounded drift monitor may lower it after startup.
        serving_degraded: None,
        serving_listener_failures: None,
        gateway_listener_status: None,
        gateway_listener_failure_fails_readiness: false,
        db_available: None,
        config_rejected: None,
        admin_restore_max_body_size_mib: env_config.admin_restore_max_body_size_mib,
        admin_spec_max_body_size_mib: env_config.admin_spec_max_body_size_mib,
        reserved_ports: env_config.reserved_gateway_ports(),
        stream_proxy_bind_address: env_config.stream_proxy_bind_address.clone(),
        admin_allowed_cidrs,
        metrics_auth,
        cached_db_health: Arc::new(arc_swap::ArcSwap::new(Arc::new(None))),
        db_health_refresh: Arc::new(tokio::sync::Mutex::new(())),
        dp_registry: None,
        mesh_registry: None,
        cp_connection_state: None,
        admin_http_header_read_timeout_seconds: env_config.http_header_read_timeout_seconds,
        mesh_runtime_state: None,
        admin_tls_handshake_timeout_seconds: env_config.frontend_tls_handshake_timeout_seconds,
        admin_request_limits: crate::admin::AdminRequestLimits::from_env_config(env_config),
        backend_allow_ips: env_config.backend_allow_ips.clone(),
        external_ref_policy: std::sync::Arc::new(env_config.admin_spec_external_ref_policy.clone()),
        external_ref_loader: std::sync::Arc::new(
            crate::admin::api_specs::DefaultExternalDocumentLoader {
                egress: env_config.backend_allow_ips.clone(),
                dns_cache: None,
            },
        ),
        runtime_config_apply: None,
    };
    let admin_state_for_https = admin_state.clone();

    // Safe-by-default bind: when the operator opts into the node-agent admin
    // listener but configures neither an explicit bind nor an allowlist, fall
    // back to loopback so the admin surface is not exposed on the network by
    // default. Endpoint authentication and observability-detail tiers still
    // apply. See `decide_admin_bind_address`.
    let signals = AdminBindSignals::from_env();
    let admin_conn_limiter = Arc::new(admin::AdminConnLimiter::new_with_ipv6_prefix(
        env_config.admin_max_connections,
        env_config.admin_max_connections_per_ip,
        env_config.per_ip_ipv6_prefix,
    ));

    // Validate admin HTTPS TLS material BEFORE spawning any admin listener so a
    // bad cert/key cannot orphan an already-running plaintext admin task
    // (issue #2372 / #3704). Reuse the shared reloadable frontend/admin TLS
    // planner rather than a node-agent-only TLS stack. Skip TLS policy/CRL loads
    // for the inherited default HTTPS port when HTTPS was never requested.
    let admin_https_plan = if env_config.admin_https_port == 0 {
        info!(
            "{} — node_agent admin HTTPS listener disabled",
            crate::secrets::report_env_assignment("FERRUM_ADMIN_HTTPS_PORT", "0")
        );
        None
    } else if env_config.admin_https_listener_enabled()
        || env_config.admin_https_explicitly_requested()
    {
        let tls_policy = crate::modes::startup_security::load_tls_policy(env_config)?;
        let crls = crate::modes::startup_security::load_crls_from_env(env_config)?;
        let admin_https_addr = decide_admin_bind_address(
            &env_config.admin_bind_address,
            env_config.admin_https_port,
            &signals,
        )?;
        match crate::modes::startup_security::plan_admin_https_listener(
            env_config,
            &tls_policy,
            &crls,
            "Invalid node_agent admin TLS configuration",
            admin_https_addr,
            Some(shutdown_tx.subscribe()),
        )? {
            crate::modes::startup_security::AdminHttpsListenerPlan::Enabled(planned) => {
                if env_config.admin_tls_no_verify {
                    warn!(
                        "Node agent admin TLS configuration loaded with certificate verification DISABLED (testing mode)"
                    );
                } else if env_config.admin_tls_client_ca_bundle_path.is_some() {
                    info!(
                        "Node agent admin TLS configuration loaded with client certificate verification (HTTPS with mTLS available)"
                    );
                } else {
                    info!(
                        "Node agent admin TLS configuration loaded without client certificate verification (HTTPS available)"
                    );
                }
                if planned.reload.watcher_handle.is_some() {
                    info!("Frontend TLS live reload enabled for node_agent admin HTTPS");
                }
                Some(planned)
            }
            crate::modes::startup_security::AdminHttpsListenerPlan::DisabledByPort => None,
            crate::modes::startup_security::AdminHttpsListenerPlan::DisabledByMissingTls => {
                info!("Node agent admin TLS not configured - HTTPS listener disabled");
                None
            }
        }
    } else {
        info!("Node agent admin TLS not configured - HTTPS listener disabled");
        None
    };

    let mut startup_signals = Vec::new();

    if env_config.admin_http_port != 0 {
        let admin_http_addr = decide_admin_bind_address(
            &env_config.admin_bind_address,
            env_config.admin_http_port,
            &signals,
        )?;
        let shutdown = shutdown_tx.subscribe();
        let admin_http_limiter = admin_conn_limiter.clone();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        handles.push(tokio::spawn(async move {
            info!(
                "Starting node_agent admin HTTP listener on {}",
                crate::startup::sanitize_startup_scalar(crate::secrets::report_listener_addr(
                    "FERRUM_ADMIN_BIND_ADDRESS",
                    "FERRUM_ADMIN_HTTP_PORT",
                    &admin_http_addr.to_string()
                ))
            );
            if let Err(err) = admin::start_admin_listener_with_tls_and_signal(
                admin_http_addr,
                admin_state,
                shutdown,
                None,
                Some(started_tx),
                admin_http_limiter,
            )
            .await
            {
                error!(
                    "Node agent admin HTTP listener error: {}",
                    crate::startup::sanitize_startup_scalar(&err)
                );
            }
        }));
        startup_signals.push(("Node agent admin HTTP listener".to_string(), started_rx));
    } else {
        info!(
            "{} — plaintext node_agent admin HTTP listener disabled",
            crate::secrets::report_env_assignment("FERRUM_ADMIN_HTTP_PORT", "0")
        );
    }

    if let Some(mut planned) = admin_https_plan {
        if let Some(handle) = planned.reload.watcher_handle.take() {
            handles.push(handle);
        }
        let admin_https_addr = planned.addr;
        let admin_tls_config = planned.tls_config;
        let admin_tls_slot = planned.reload.slot.take();
        let shutdown = shutdown_tx.subscribe();
        let admin_https_limiter = admin_conn_limiter.clone();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        handles.push(tokio::spawn(async move {
            info!(
                "Starting node_agent admin HTTPS listener on {}",
                crate::startup::sanitize_startup_scalar(crate::secrets::report_listener_addr(
                    "FERRUM_ADMIN_BIND_ADDRESS",
                    "FERRUM_ADMIN_HTTPS_PORT",
                    &admin_https_addr.to_string()
                ))
            );
            let result = if let Some(slot) = admin_tls_slot {
                admin::start_admin_listener_with_dynamic_tls_and_signal(
                    admin_https_addr,
                    admin_state_for_https,
                    shutdown,
                    slot,
                    Some(started_tx),
                    admin_https_limiter,
                )
                .await
            } else {
                admin::start_admin_listener_with_tls_and_signal(
                    admin_https_addr,
                    admin_state_for_https,
                    shutdown,
                    Some(admin_tls_config),
                    Some(started_tx),
                    admin_https_limiter,
                )
                .await
            };
            if let Err(err) = result {
                error!(
                    "Node agent admin HTTPS listener error: {}",
                    crate::startup::sanitize_startup_scalar(&err)
                );
            }
        }));
        startup_signals.push(("Node agent admin HTTPS listener".to_string(), started_rx));
    }

    if let Err(err) =
        crate::startup::wait_for_start_signals(startup_signals, Duration::from_secs(10)).await
    {
        // Partial bind must not leave a half-started admin surface: shut down
        // and join every listener/watcher already spawned.
        shutdown_tx.shutdown();
        for handle in handles {
            if let Err(join_err) = handle.await {
                warn!(
                    error = %crate::startup::sanitize_startup_scalar(&join_err),
                    "Node agent admin listener task failed during startup rollback"
                );
            }
        }
        return Err(err);
    }

    Ok(handles)
}

/// Test-only seam for issue #3704 external coverage of the production
/// node-agent admin HTTP/HTTPS planner and startup path.
#[doc(hidden)]
pub async fn start_node_agent_admin_listeners_for_test(
    env_config: &EnvConfig,
    shutdown_tx: &crate::overload::ShutdownSender,
    startup_ready: Arc<AtomicBool>,
) -> Result<Vec<tokio::task::JoinHandle<()>>, anyhow::Error> {
    start_node_agent_admin_listeners(env_config, shutdown_tx, startup_ready).await
}

/// Operator signals that confirm the node-agent admin listener is intentionally
/// reachable beyond loopback. Captured at startup via `resolve_ferrum_var` so
/// the env > conf-file precedence chain matches the rest of the gateway.
#[derive(Debug, Clone)]
struct AdminBindSignals {
    /// `FERRUM_ADMIN_BIND_ADDRESS` set explicitly (env or ferrum.conf).
    bind_address_explicit: bool,
    /// `FERRUM_ADMIN_ALLOWED_CIDRS` set to a non-empty allowlist.
    allowed_cidrs_set: bool,
}

impl AdminBindSignals {
    fn from_env() -> Self {
        Self::from_lookup(resolve_ferrum_var)
    }

    fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Self {
        Self {
            bind_address_explicit: lookup("FERRUM_ADMIN_BIND_ADDRESS")
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false),
            allowed_cidrs_set: lookup("FERRUM_ADMIN_ALLOWED_CIDRS")
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false),
        }
    }
}

/// The address node-agent admin will bind, as [`decide_admin_bind_address`]
/// picks it, without logging: an allowlist with no explicit
/// `FERRUM_ADMIN_BIND_ADDRESS` binds `0.0.0.0`; otherwise the configured
/// address (the no-signal loopback pin matters only without an allowlist).
/// Used for the startup health-probe allowlist warning (issue #7576), with
/// the settings read through `lookup` (startup passes `resolve_ferrum_var`).
pub fn node_agent_effective_admin_bind(
    configured_bind: &str,
    lookup: impl Fn(&str) -> Option<String>,
) -> String {
    let signals = AdminBindSignals::from_lookup(lookup);
    if !signals.bind_address_explicit && signals.allowed_cidrs_set {
        "0.0.0.0".to_string()
    } else {
        configured_bind.to_string()
    }
}

/// Pure helper: pick the admin listener bind address for node-agent mode.
///
/// The admin bind defaults to loopback (`127.0.0.1`), keeping the admin surface
/// off the network unless the operator opts in. Endpoint authentication and
/// observability-detail tiers still apply. Two opt-in signals are honored:
///
/// - An explicit `FERRUM_ADMIN_BIND_ADDRESS` is used verbatim.
/// - `FERRUM_ADMIN_ALLOWED_CIDRS` with no explicit bind binds to `0.0.0.0` so
///   cluster scraping can reach the listener — restricted by that allowlist.
///   Because the bind now defaults to loopback, an allowlist alone could not
///   otherwise make `/metrics` reachable, so this restores that documented
///   contract.
///
/// With neither signal the listener is pinned to `127.0.0.1` (with a `warn!`
/// pointing operators at the opt-ins) even if a stale `0.0.0.0`/`::` is passed,
/// so it is never silently exposed.
fn decide_admin_bind_address(
    configured_bind: &str,
    port: u16,
    signals: &AdminBindSignals,
) -> Result<std::net::SocketAddr, anyhow::Error> {
    let configured_ip: std::net::IpAddr = configured_bind.parse().map_err(|_| {
        anyhow::anyhow!(
            "Invalid FERRUM_ADMIN_BIND_ADDRESS {} (expected a valid IP address)",
            crate::startup::quoted_config_value("FERRUM_ADMIN_BIND_ADDRESS", configured_bind)
        )
    })?;

    // An explicit bind address always wins.
    if signals.bind_address_explicit {
        return Ok(std::net::SocketAddr::new(configured_ip, port));
    }

    // Allowlist-only opt-in: bind to all interfaces (restricted by the
    // allowlist) so cluster scraping reaches /metrics and /health. The bind
    // otherwise defaults to loopback, which the allowlist alone cannot override.
    if signals.allowed_cidrs_set {
        warn!(
            "FERRUM_NODE_AGENT_ADMIN_ENABLED=true with FERRUM_ADMIN_ALLOWED_CIDRS and no explicit \
             FERRUM_ADMIN_BIND_ADDRESS; binding node-agent admin to 0.0.0.0:{} (restricted by the \
             admin allowlist) so admin routes are reachable for cluster scraping; endpoint authentication \
             and observability-detail policies still apply. \
             Set FERRUM_ADMIN_BIND_ADDRESS to pin a specific address.",
            crate::startup::sanitize_startup_scalar(port)
        );
        return Ok(std::net::SocketAddr::new(
            std::net::Ipv4Addr::UNSPECIFIED.into(),
            port,
        ));
    }

    // No opt-in signal: keep the safe loopback default, pinning 127.0.0.1 even
    // if a non-loopback bind was passed without a signal so /metrics is never
    // silently exposed. Warn in either case (issue #7785): the usual no-signal
    // configuration already resolves to loopback, and that is exactly the
    // operator who enabled the listener for scraping and cannot reach it.
    let addr = if configured_ip.is_loopback() {
        std::net::SocketAddr::new(configured_ip, port)
    } else {
        std::net::SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), port)
    };
    warn!(
        "FERRUM_NODE_AGENT_ADMIN_ENABLED=true with no allowlist or explicit bind address configured; \
         keeping the node-agent admin listener on loopback port {} so the admin surface is not exposed \
         on the network. To expose it, set FERRUM_ADMIN_ALLOWED_CIDRS=<cidr-list> \
         or FERRUM_ADMIN_BIND_ADDRESS=<address>.",
        crate::startup::sanitize_startup_scalar(port)
    );
    Ok(addr)
}

fn create_backend(
    config: &NodeAgentConfig,
    metrics: &Arc<NodeAgentMetrics>,
) -> Result<Box<dyn EbpfBackend>, anyhow::Error> {
    #[cfg(all(feature = "ebpf", target_os = "linux"))]
    {
        let _ = (config, metrics);
        Ok(Box::new(crate::ebpf::AyaEbpfBackend::new()))
    }
    #[cfg(not(all(feature = "ebpf", target_os = "linux")))]
    {
        // The kernel probe said this node CAN run eBPF capture, but THIS
        // binary was built without the `ebpf` feature (or for a non-Linux
        // target), so the mock backend would attach nothing. Refuse startup
        // and set observable degraded state instead of silently no-op'ing as
        // if the node were healthy.
        let _ = config;
        metrics.set_topology_degraded("ebpf_feature_disabled");
        metrics.set_capture_state(NODE_AGENT_CAPTURE_STATE_UNAVAILABLE);
        anyhow::bail!(
            "node-agent eBPF capture requires a Linux binary built with --features ebpf. \
             This binary would select the mock backend, which attaches nothing and captures \
             no traffic. Use the -ebpf image variant or rebuild with FEATURES=cloud-secrets,ebpf."
        );
    }
}

/// Why the node-agent pod-watcher select loop stopped.
///
/// Explicit shutdown remains a clean `Ok` exit. Unexpected end-of-stream from
/// the Kubernetes watcher still runs the same BPF/CNI cleanup, then returns
/// `Err` so supervisors that restart only on nonzero exit will relaunch the
/// agent (#2369). A CNI listener that stops serving outside shutdown is fatal
/// the same way (#7253): with the chained conflist installed every pod
/// creation on the node fails until a listener serves the socket again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PodWatcherLoopExit {
    ShutdownRequested,
    WatcherExhausted,
    CniListenerStopped(CniListenerExit),
}

/// Timer for the pod/CNI select loop's maintenance arms. `Delay` keeps a loop
/// that was stalled (for example by an awaited Kubernetes call) from replaying
/// every missed tick back to back once it resumes (#7254).
fn maintenance_interval(period: Duration) -> tokio::time::Interval {
    let mut interval = tokio::time::interval(period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval
}

async fn run_with_backend(
    mut backend: Box<dyn EbpfBackend>,
    config: &NodeAgentConfig,
    metrics: Arc<NodeAgentMetrics>,
    shutdown_tx: &crate::overload::ShutdownSender,
    startup_ready: Arc<AtomicBool>,
    cni_config: CniListenerConfig,
) -> Result<(), anyhow::Error> {
    let topology_validator = IngressTopologyValidator::new(
        config.capture_contract.ingress_redirect_ifaces.clone(),
        config.node_name.clone(),
        config.capture_contract.ingress_capture_supports_ipv6,
    );
    // `initialize_backend` is transactional: any post-`load_programs` failure
    // rolls back via `cleanup_all` before returning. Once it succeeds, THIS
    // function owns cleanup exactly once through `InitializedBackendOwner`
    // (normal shutdown, Kubernetes client construction failure, and Drop on
    // any other exit). Do not call `cleanup_all` on a second path.
    initialize_backend(backend.as_mut(), config, metrics.as_ref())?;
    let mut owner =
        InitializedBackendOwner::new(backend, config.capture_contract.ingress_redirect_enabled());
    let client = match build_node_agent_kube_client().await {
        Ok(client) => client,
        Err(err) => return Err(owner.fail_with(err)),
    };
    // An explicit migration generation always wins; a settled release falls
    // back to its node-proof generation so the privileged Ambient UDP node
    // preflight (#3809) can require the SAME authoritative registry publication
    // proof the cleanup phase does, instead of retiring predecessor rules
    // against a registry that may not yet list every enrolled pod.
    let udp_migration_generation =
        crate::proxy::udp_placement_migration::registry_sync_generation_from_env()
            .map_err(anyhow::Error::msg)?;
    if udp_migration_generation.is_some() && config.node_waypoint_pod_registry_dir.is_none() {
        anyhow::bail!(
            "Ambient UDP migration generation requires the node-waypoint pod registry directory"
        );
    }
    if cni_config.enabled && ownership_store_path_for_socket(&cni_config.socket_path).is_none() {
        anyhow::bail!("CNI listener requires an absolute socket path with a parent directory");
    }
    // A tc attach proves only that the configured link accepted the program.
    // One shutdown-owned background monitor performs the initial bounded Node
    // LIST, follows its watch, and re-reads host route/link state. The pod/CNI
    // loop receives completed outcomes only and never waits on Kubernetes or
    // procfs/sysfs I/O.
    let mut topology_monitor = if config.capture_contract.ingress_redirect_enabled() {
        Some(topology_validator.spawn_monitor(client.clone(), shutdown_tx.subscribe()))
    } else {
        None
    };
    let initial_topology = if let Some(monitor) = topology_monitor.as_mut() {
        match tokio::time::timeout(INGRESS_TOPOLOGY_INITIAL_TIMEOUT, monitor.outcomes.changed())
            .await
        {
            Ok(Ok(())) => monitor.outcomes.borrow_and_update().clone(),
            Ok(Err(_)) => IngressTopologyOutcome::monitor_stopped(
                config.capture_contract.ingress_redirect_ifaces.len(),
            ),
            Err(_) => IngressTopologyOutcome::validation_timeout(
                config.capture_contract.ingress_redirect_ifaces.len(),
                false,
                false,
            ),
        }
    } else {
        IngressTopologyOutcome {
            status: IngressTopologyStatus::disabled(),
            diagnostic: "inbound ingress redirect is disabled".to_string(),
        }
    };
    let initial_topology_application = apply_ingress_topology_outcome(
        owner.backend_mut(),
        config,
        metrics.as_ref(),
        false,
        &initial_topology,
        "startup",
    );
    // Publish this node's immutable Kubernetes UID beside the pod registry
    // (issue #3809). A validated `FERRUM_K8S_NODE_UID` is first-precedence and
    // skips the Node API; only when that variable is unset does the node-agent
    // perform its bounded node-name GET. A present empty or malformed explicit
    // UID publishes neither identity nor a bound registry proof. The downward
    // API exposes `spec.nodeName` but NOT the node UID, and the Ambient proxy
    // has no Kubernetes client of its own, so this agent is the publisher the
    // mesh proxy consults. A missing RBAC grant or an unavailable API is NOT
    // fatal here: the publisher retracts the previous publication before it can
    // fail, so a failure leaves the proxy with NO node identity — not with a
    // predecessor Node object's UID — and the proxy's own guard treats an
    // absent identity as a fail-closed refusal. Adoption stays fail-closed
    // until a later maintenance-lane retry can read this Node object (or the
    // explicit UID is restored); a same-name Node recreation that resolves to a
    // different UID never keeps using the old one.
    //
    // The resolved UID also BINDS this incarnation's registry-synchronization
    // publications: the marker lives on a persistent registry path, so one left
    // by the node-agent of a previous Kubernetes Node object would otherwise
    // let the privileged preflight retire predecessor rules against that
    // object's pod inventory. An unresolved UID publishes the marker unbound,
    // which the preflight refuses and the migration cleanup phase — which
    // decides from durable node-bound ownership — still accepts.
    //
    // Only the Ambient topology consumes this identity (its UDP placement
    // proof), and the chart grants `get nodes` only there (issue #7820). Every
    // other topology that publishes the pod registry (NodeWaypoint) makes no
    // Node API call; it only removes an identity a previous Ambient incarnation
    // may have left, so nothing can read a predecessor's UID from this registry.
    let udp_node_uid = match config.node_waypoint_pod_registry_dir.as_deref() {
        Some(registry_dir) if node_identity_lookup_enabled(config) => {
            publish_node_identity(&client, config.node_name.as_str(), registry_dir).await
        }
        Some(registry_dir) => {
            if !retract_stale_ambient_node_publications(registry_dir) {
                STALE_AMBIENT_NODE_PUBLICATIONS_PENDING.store(true, Ordering::Relaxed);
            }
            None
        }
        None => None,
    };
    let pods: Api<Pod> = Api::all(client.clone());
    let watcher_config =
        kube_watcher::Config::default().fields(&format!("spec.nodeName={}", config.node_name));
    // `watcher()` yields errors to the consumer without pausing. Chain the
    // kube runtime's default backoff at construction (same contract as
    // `k8s_controller::watcher`) so a persistently failing node-scoped Pods
    // watch cannot tight-loop list/watch on every DaemonSet replica. Do not
    // add a second sleep in the select error arm.
    let pod_stream = Box::pin(kube_watcher::watcher(pods, watcher_config).default_backoff());
    run_with_pod_stream(
        &mut owner,
        config,
        metrics,
        shutdown_tx,
        startup_ready,
        cni_config,
        Some(client),
        topology_monitor,
        initial_topology_application,
        udp_migration_generation,
        udp_node_uid,
        pod_stream,
        std::iter::empty(),
    )
    .await
}

/// Pod-watch synchronization phase. kube-rs emits `Init`, `InitApply`*, then
/// `InitDone` for every (re)list; only a completed relist makes `pod_states`
/// authoritative enough to treat an absent UID as removed.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PodSyncState {
    /// No relist has completed since the last `Init`, or this run just started.
    Unsynced,
    /// A relist is in progress; the UIDs observed so far feed the `InitDone`
    /// stale sweep.
    Relisting(HashSet<String>),
    /// The last relist completed and `pod_states` is authoritative.
    Synced,
}

impl PodSyncState {
    fn is_synced(&self) -> bool {
        match self {
            Self::Synced => true,
            Self::Unsynced | Self::Relisting(_) => false,
        }
    }
}

/// Ambient UDP migration registry-synchronization proof (issue #3809):
/// the `.udp-registry-synced` marker this loop publishes for the migration
/// cleanup phase and the privileged preflight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UdpRegistryProof {
    /// No migration generation is configured; the proof does not gate
    /// readiness and no lane retracts or publishes it.
    NotRequired,
    /// The marker is durably absent: never published, retracted, or withheld
    /// until inventory converges.
    Withheld,
    /// A marker bound to the current pod inventory is published.
    Published,
    /// A retraction failed, so a stale marker may still be visible. It is
    /// never a valid proof: readiness and the CNI capture gate treat it like
    /// `Withheld`, and every capture mutation stays fenced until a retraction
    /// succeeds.
    RetractionPending,
}

/// Completed marker operation that moves [`UdpRegistryProof`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UdpRegistryProofEvent {
    /// The marker is durably absent (a retraction or publication rollback
    /// succeeded).
    Absent,
    /// Publication was declined because inventory has not converged; the
    /// marker was not touched.
    PublicationDeclined,
    /// A fresh marker was published for the current pod inventory.
    Published,
    /// Retracting the marker failed; it may still be visible.
    RetractionFailed,
}

impl UdpRegistryProof {
    fn for_generation(generation: Option<&str>) -> Self {
        match generation {
            Some(_) => Self::Withheld,
            None => Self::NotRequired,
        }
    }

    /// The single transition function. `NotRequired` is absorbing: without a
    /// migration generation the marker never gates readiness or mutations.
    /// A declined publication leaves the marker untouched, so a marker that
    /// was (or may still be) visible stays a stale proof awaiting retraction.
    fn transition(self, event: UdpRegistryProofEvent) -> Self {
        match (self, event) {
            (Self::NotRequired, _) => Self::NotRequired,
            (_, UdpRegistryProofEvent::Absent) => Self::Withheld,
            (_, UdpRegistryProofEvent::Published) => Self::Published,
            (_, UdpRegistryProofEvent::RetractionFailed) => Self::RetractionPending,
            (Self::Withheld, UdpRegistryProofEvent::PublicationDeclined) => Self::Withheld,
            (
                Self::Published | Self::RetractionPending,
                UdpRegistryProofEvent::PublicationDeclined,
            ) => Self::RetractionPending,
        }
    }

    /// Whether the proof satisfies `/health` readiness and the CNI
    /// ADD/CHECK/STATUS capture gate.
    fn admits_readiness(self) -> bool {
        match self {
            Self::NotRequired | Self::Published => true,
            Self::Withheld | Self::RetractionPending => false,
        }
    }

    fn retraction_pending(self) -> bool {
        match self {
            Self::RetractionPending => true,
            Self::NotRequired | Self::Withheld | Self::Published => false,
        }
    }
}

/// The node-agent's published `/health` readiness and every input it is
/// derived from. `startup_ready` is written only by [`Self::publish`], always
/// from [`Self::readiness`], so no caller chooses which inputs to pass.
#[derive(Debug)]
struct NodeAgentReadiness {
    startup_ready: Arc<AtomicBool>,
    pod_sync: PodSyncState,
    topology_ready: bool,
    udp_proof: UdpRegistryProof,
}

impl NodeAgentReadiness {
    fn readiness(&self) -> bool {
        self.pod_sync.is_synced() && self.topology_ready && self.udp_proof.admits_readiness()
    }

    /// Store the derived readiness. Call after every transition of any input;
    /// publishing more often than needed is always correct.
    fn publish(&self) -> bool {
        let ready = self.readiness();
        self.startup_ready.store(ready, Ordering::Release);
        ready
    }

    fn set_topology_ready(&mut self, topology_ready: bool) {
        self.topology_ready = topology_ready;
        self.publish();
    }

    fn record_udp_proof(&mut self, event: UdpRegistryProofEvent) {
        self.udp_proof = self.udp_proof.transition(event);
        self.publish();
    }

    /// Teardown begins: `pod_states` stops being the authoritative capture
    /// view, so readiness is withdrawn before the potentially slow cleanup.
    fn begin_shutdown(&mut self) {
        self.pod_sync = PodSyncState::Unsynced;
        self.publish();
    }
}

pub(crate) fn set_node_agent_startup_readiness_for_test(
    initial_pod_sync_complete: bool,
    topology_ready: bool,
    udp_migration_ready: bool,
) -> bool {
    NodeAgentReadiness {
        startup_ready: Arc::new(AtomicBool::new(false)),
        pod_sync: if initial_pod_sync_complete {
            PodSyncState::Synced
        } else {
            PodSyncState::Unsynced
        },
        topology_ready,
        udp_proof: if udp_migration_ready {
            UdpRegistryProof::Published
        } else {
            UdpRegistryProof::Withheld
        },
    }
    .publish()
}

/// Result of publishing one ingress-topology outcome to the BPF capture map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct IngressTopologyApplication {
    /// The topology is proved and its quarantine state reached the datapath.
    topology_ready: bool,
    /// The capture-map update succeeded (or redirect is disabled). `false`
    /// arms the bounded datapath publication retry.
    datapath_published: bool,
}

fn apply_ingress_topology_outcome(
    backend: &mut dyn EbpfBackend,
    config: &NodeAgentConfig,
    metrics: &NodeAgentMetrics,
    capture_failures_pending: bool,
    outcome: &IngressTopologyOutcome,
    phase: &'static str,
) -> IngressTopologyApplication {
    let previous_snapshot = metrics.snapshot();
    let previous = previous_snapshot.ingress_topology;
    let ingress_redirect_enabled = config.capture_contract.ingress_redirect_enabled();
    let requested_ready = !ingress_redirect_enabled || outcome.status.is_ready();
    let datapath_update_ok = !ingress_redirect_enabled
        || backend
            .update_capture_config(
                &config
                    .capture_contract
                    .bpf_capture_config_for_topology(requested_ready),
            )
            .is_ok();
    let (status, diagnostic) = if datapath_update_ok {
        (outcome.status, outcome.diagnostic.as_str())
    } else {
        (
            IngressTopologyStatus {
                state: crate::ebpf::ingress_topology::IngressTopologyState::Unavailable,
                reason: crate::ebpf::ingress_topology::IngressTopologyReason::DatapathUpdateFailed,
                ..outcome.status
            },
            "the ingress redirect quarantine state could not be published to the BPF capture map",
        )
    };
    metrics.set_ingress_topology(status);
    let ready = requested_ready && datapath_update_ok;
    if ready {
        if previous_snapshot.capture_state
            == NODE_AGENT_CAPTURE_STATE_INTERFACE_TOPOLOGY_UNAVAILABLE
        {
            metrics.set_capture_state(if capture_failures_pending {
                NODE_AGENT_CAPTURE_STATE_PARTIALLY_ATTACHED
            } else {
                NODE_AGENT_CAPTURE_STATE_READY
            });
        }
        if previous.state != status.state || previous.reason != status.reason {
            info!(
                phase,
                state = status.state.label(),
                reason = status.reason.label(),
                configured_interfaces = status.configured_interfaces,
                expected_interfaces = status.expected_interfaces,
                ipv4_covered = status.ipv4_covered,
                ipv6_required = %crate::startup::sanitize_startup_scalar(status.ipv6_required),
                ipv6_covered = status.ipv6_covered,
                "NodeWaypoint ingress interface topology is proved"
            );
        }
    } else {
        metrics.set_capture_state(NODE_AGENT_CAPTURE_STATE_INTERFACE_TOPOLOGY_UNAVAILABLE);
        if previous.state != status.state || previous.reason != status.reason {
            warn!(
                phase,
                state = status.state.label(),
                reason = status.reason.label(),
                configured_interfaces = status.configured_interfaces,
                expected_interfaces = status.expected_interfaces,
                ipv4_required = %crate::startup::sanitize_startup_scalar(status.ipv4_required),
                ipv6_required = %crate::startup::sanitize_startup_scalar(status.ipv6_required),
                diagnostic = %crate::startup::sanitize_startup_scalar(diagnostic),
                "NodeWaypoint ingress interface topology is unproved; readiness withdrawn. \
                 Correct the explicit interface set or restore the node routes/link state; \
                 Ferrum will not guess or broaden capture."
            );
        }
    }
    IngressTopologyApplication {
        topology_ready: ready,
        datapath_published: datapath_update_ok,
    }
}

/// Narrow external-test seam for the production topology outcome transition.
/// It exposes only the topology bit and the readiness derived from it (with no
/// UDP migration generation); BPF-map and metrics effects remain observable
/// through the existing mock backend and metrics snapshots.
pub(crate) fn apply_ingress_topology_outcome_for_test(
    backend: &mut crate::ebpf::MockEbpfBackend,
    config: &NodeAgentConfig,
    metrics: &NodeAgentMetrics,
    initial_sync_complete: bool,
    outcome: &IngressTopologyOutcome,
) -> (bool, bool) {
    let application =
        apply_ingress_topology_outcome(backend, config, metrics, false, outcome, "test");
    let readiness = NodeAgentReadiness {
        startup_ready: Arc::new(AtomicBool::new(false)),
        pod_sync: if initial_sync_complete {
            PodSyncState::Synced
        } else {
            PodSyncState::Unsynced
        },
        topology_ready: application.topology_ready,
        udp_proof: UdpRegistryProof::NotRequired,
    };
    (application.topology_ready, readiness.publish())
}

/// Test seam for [#2369](https://github.com/ferrum-edge/ferrum-edge/issues/2369):
/// drive the node-agent watcher loop against an injected finite (or pending)
/// pod-event stream without a live Kubernetes API. CNI is disabled; callers
/// may seed already-attached pods to assert BPF detach/cleanup side effects.
pub(crate) async fn run_with_pod_stream_for_test<S, I>(
    backend: &mut crate::ebpf::MockEbpfBackend,
    config: &NodeAgentConfig,
    metrics: Arc<NodeAgentMetrics>,
    shutdown_tx: &crate::overload::ShutdownSender,
    pod_stream: S,
    seed_pods: I,
) -> Result<(), anyhow::Error>
where
    S: Stream<Item = Result<Event<Pod>, kube_watcher::Error>> + Unpin,
    I: IntoIterator<Item = PodAttachmentState>,
{
    initialize_backend(backend, config, metrics.as_ref())?;
    let mut owner = InitializedBackendOwner::borrowed(
        backend,
        config.capture_contract.ingress_redirect_enabled(),
    );
    let startup_ready = Arc::new(AtomicBool::new(false));
    let cni_config = CniListenerConfig {
        enabled: false,
        socket_path: DEFAULT_NODE_AGENT_SOCKET_PATH.to_string(),
    };
    run_with_pod_stream(
        &mut owner,
        config,
        metrics,
        shutdown_tx,
        startup_ready,
        cni_config,
        None,
        None,
        IngressTopologyApplication {
            topology_ready: true,
            datapath_published: true,
        },
        None,
        None,
        pod_stream,
        seed_pods,
    )
    .await
}

/// Inject completed topology outcomes into the production pod/CNI select loop.
/// Kubernetes and host I/O stay outside this seam; it exists solely so external
/// tests can exercise the real outcome arm and readiness/quarantine wiring.
/// `startup_ready` is the loop's published `/health` bit, and a
/// `udp_migration_generation` requires `config.node_waypoint_pod_registry_dir`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_with_topology_outcome_stream_for_test<S, T>(
    backend: &mut crate::ebpf::MockEbpfBackend,
    config: &NodeAgentConfig,
    metrics: Arc<NodeAgentMetrics>,
    shutdown_tx: &crate::overload::ShutdownSender,
    startup_ready: Arc<AtomicBool>,
    udp_migration_generation: Option<String>,
    pod_stream: S,
    initial_topology: IngressTopologyOutcome,
    mut topology_stream: T,
) -> Result<(), anyhow::Error>
where
    S: Stream<Item = Result<Event<Pod>, kube_watcher::Error>> + Unpin,
    T: Stream<Item = IngressTopologyOutcome> + Unpin + Send + 'static,
{
    let (outcomes_tx, outcomes) = tokio::sync::watch::channel(initial_topology.clone());
    let task = tokio::spawn(async move {
        while let Some(outcome) = topology_stream.next().await {
            outcomes_tx.send_replace(outcome);
        }
    });
    let monitor = IngressTopologyMonitor { outcomes, task };
    let initial_topology_application = apply_ingress_topology_outcome(
        backend,
        config,
        metrics.as_ref(),
        false,
        &initial_topology,
        "test_startup",
    );
    let mut owner = InitializedBackendOwner::borrowed(backend, false);
    run_with_pod_stream(
        &mut owner,
        config,
        metrics,
        shutdown_tx,
        startup_ready,
        CniListenerConfig {
            enabled: false,
            socket_path: DEFAULT_NODE_AGENT_SOCKET_PATH.to_string(),
        },
        None,
        Some(monitor),
        initial_topology_application,
        udp_migration_generation,
        None,
        pod_stream,
        std::iter::empty(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_with_pod_stream<S, I>(
    owner: &mut InitializedBackendOwner<'_>,
    config: &NodeAgentConfig,
    metrics: Arc<NodeAgentMetrics>,
    shutdown_tx: &crate::overload::ShutdownSender,
    startup_ready: Arc<AtomicBool>,
    cni_config: CniListenerConfig,
    kube_client: Option<Client>,
    mut topology_monitor: Option<IngressTopologyMonitor>,
    initial_topology: IngressTopologyApplication,
    udp_migration_generation: Option<String>,
    // This node-agent incarnation's AUTHORITATIVELY resolved
    // `Node.metadata.uid`, or `None` when it could not prove one. It binds every
    // registry-synchronization publication this loop makes to the machine whose
    // pod inventory it enumerates (issue #3809). Revalidated on the existing
    // enrollment-retry cadence so a transient API/RBAC/publication failure does
    // not leave this None forever, and a same-name Node recreation cannot keep
    // using the predecessor UID.
    mut udp_node_uid: Option<String>,
    mut pod_stream: S,
    seed_pods: I,
) -> Result<(), anyhow::Error>
where
    S: Stream<Item = Result<Event<Pod>, kube_watcher::Error>> + Unpin,
    I: IntoIterator<Item = PodAttachmentState>,
{
    // Caller must have already initialized the backend (`run_with_backend` or
    // `run_with_pod_stream_for_test`). Production preserves the established
    // init → Kubernetes-client cleanup ownership, then takes the initial
    // topology snapshot before entering this loop. This loop owns only
    // periodic revalidation and pod reconciliation.
    if cni_config.enabled && kube_client.is_none() {
        anyhow::bail!("CNI plugin listener requires a Kubernetes client for pod metadata lookups");
    }

    let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
    for state in seed_pods {
        pod_states.insert(state.pod_uid.clone(), state);
    }

    let mut shutdown_rx = shutdown_tx.subscribe();
    if udp_migration_generation.is_some() && config.node_waypoint_pod_registry_dir.is_none() {
        anyhow::bail!(
            "Ambient UDP migration generation requires the node-waypoint pod registry directory"
        );
    }
    let mut topology_publication_ok = initial_topology.datapath_published;
    let mut readiness = NodeAgentReadiness {
        startup_ready,
        pod_sync: PodSyncState::Unsynced,
        topology_ready: initial_topology.topology_ready,
        udp_proof: UdpRegistryProof::for_generation(udp_migration_generation.as_deref()),
    };
    readiness.publish();
    let mut pending_pod_event = None;
    if udp_migration_generation.is_some()
        && let Some(registry_dir) = config.node_waypoint_pod_registry_dir.as_deref()
        && let Err(error) =
            crate::proxy::udp_placement_migration::clear_registry_sync_marker(registry_dir)
    {
        readiness.record_udp_proof(UdpRegistryProofEvent::RetractionFailed);
        warn!(
            error = %crate::startup::sanitize_startup_scalar(&error),
            "Ambient UDP registry proof retraction failed at startup; keeping capture mutations and readiness fenced while retrying"
        );
    }

    // Optional CNI plugin listener: when enabled, spawns a UDS server that
    // funnels ADD/DEL/CHECK/STATUS/GC calls from the `ferrum-cni` binary into this
    // loop via the `cni_work_rx` channel. When disabled (the default), no
    // listener holds a sender and the select! arm is never enabled — the
    // kube-rs watcher remains the sole enrollment driver.
    let (cni_work_tx, mut cni_work_rx): (_, CniWorkReceiver) = cni_work_channel();
    let mut cni_listener_handle = if cni_config.enabled {
        // Durable ownership rides beside the configured CNI socket. Rehydrate
        // before the listener accepts GC so crash recovery can identify
        // Ferrum-owned attachments. Rejected durable state fails closed for GC
        // without sweeping watcher-only or foreign state.
        let Some(ownership_store_path) = ownership_store_path_for_socket(&cni_config.socket_path)
        else {
            anyhow::bail!("CNI listener requires an absolute socket path with a parent directory");
        };
        configure_cni_ownership_store(Some(ownership_store_path));
        if let Err(error) = rehydrate_cni_owned_attachments(&pod_states) {
            if cni_ownership_store_state().load_is_retryable() {
                warn!(
                    error = %crate::startup::sanitize_startup_scalar(&error),
                    "Durable Ferrum CNI ownership state is unavailable; CNI ADD, GC, and STATUS fail closed and the load is retried before each CNI request"
                );
            } else {
                error!(
                    error = %crate::startup::sanitize_startup_scalar(&error),
                    "Durable Ferrum CNI ownership state rejected; CNI ADD, GC, and STATUS fail closed until the store is repaired and the node-agent restarts"
                );
            }
        }
        Some(spawn_cni_listener(
            cni_config.socket_path.clone(),
            cni_work_tx.clone(),
            metrics.clone(),
            shutdown_tx.subscribe(),
        ))
    } else {
        configure_cni_ownership_store(None);
        info!("CNI plugin listener disabled; kube-rs watcher is the sole enrollment path");
        None
    };
    // Drop the local sender so the receiver closes cleanly when the
    // listener task exits — otherwise the select! would park forever on
    // the receiver during shutdown. With the listener disabled no sender
    // remains and the receiver is closed from the start: keep its arm off
    // rather than reading that as a listener that stopped serving (#7253).
    drop(cni_work_tx);
    let mut cni_work_open = cni_listener_handle.is_some();

    info!(
        "Node agent initialized, watching pod events on node {}",
        crate::startup::sanitize_config_k8s_identifier(
            "FERRUM_NODE_AGENT_NODE_NAME",
            &config.node_name
        )
    );

    // Periodic re-drive of transiently-failed enrollments. Failed pods are not
    // in `pod_states`, and the watcher/CNI arms only enroll on fresh events, so
    // without this a transient eBPF attach/map failure (after cgroup+veth
    // resolved) would become an indefinite capture gap until the next pod event.
    // `retry_backed_off_pod_enrollments` is a cheap no-op when no failures are
    // pending. Consume the immediate first tick that `interval` fires so the
    // first real pass waits a full backoff window rather than firing instantly.
    let mut retry_interval = maintenance_interval(POD_ENROLLMENT_RETRY_BACKOFF);
    retry_interval.tick().await;
    // The Node GET behind node-identity revalidation is bounded only by
    // NODE_UID_LOOKUP_TIMEOUT (10 s), longer than the CNI server gives this
    // loop to answer an RPC. It runs as a background task started on the
    // retry cadence; this loop applies its result when it lands, so pod
    // events, CNI calls and the other timers never wait on the API (#7254).
    let mut node_uid_lookup: Option<tokio::task::JoinHandle<Result<String, String>>> = None;
    // Only the Ambient topology resolves its Node UID (issue #7820).
    let node_identity_lookup_enabled = node_identity_lookup_enabled(config);
    // The last applied refresh left identity fenced; the capture retry pass
    // stays deferred while its registry-proof retraction is outstanding.
    let mut node_identity_fenced = false;
    let mut topology_monitor_open = topology_monitor.is_some();
    let mut last_topology_outcome = topology_monitor
        .as_ref()
        .map(|monitor| monitor.outcomes.borrow().clone());
    let mut topology_datapath_retry = maintenance_interval(INGRESS_TOPOLOGY_DATAPATH_RETRY);
    topology_datapath_retry.tick().await;
    let mut udp_registry_retraction_retry = maintenance_interval(UDP_REGISTRY_RETRACTION_RETRY);
    udp_registry_retraction_retry.tick().await;
    let mut udp_readiness_interval = maintenance_interval(UDP_CAPTURE_READINESS_POLL);
    udp_readiness_interval.tick().await;
    let mut udp_ready_uids = HashSet::new();
    // NodeWaypoint UDP/DTLS reply-source authorization (issue #3286). Shares
    // the readiness cadence: the proxy withdraws a claim before its listener's
    // socket goes away, so this is the bound on how long a revoked ClusterIP
    // can stay authorized, and it must stay short.
    let mut udp_reply_source_interval = maintenance_interval(UDP_CAPTURE_READINESS_POLL);
    udp_reply_source_interval.tick().await;
    let mut udp_reply_source_state = NodeWaypointUdpReplySourceState::default();

    let exit_reason = loop {
        if *shutdown_rx.borrow() {
            break PodWatcherLoopExit::ShutdownRequested;
        }
        tokio::select! {
            // Keep selection fair so a continuously-ready pod stream cannot
            // starve CNI work or the security-relevant maintenance timers.
            // The None arm rechecks the watch value, closing the race where
            // shutdown arrives after this arm was polled but before the stream
            // is polled without imposing priority on every select branch.
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break PodWatcherLoopExit::ShutdownRequested;
                }
            }
            event = async {
                match pending_pod_event.take() {
                    Some(event) => Some(Ok(event)),
                    None => pod_stream.next().await,
                }
            }, if !readiness.udp_proof.retraction_pending() => {
                match event {
                    Some(Ok(Event::Apply(pod))) => {
                        let refresh_udp_registry_sync = match
                            retract_udp_migration_registry_sync_for_mutation(
                                readiness.pod_sync.is_synced(),
                                config,
                                &mut readiness,
                                UdpRegistryMutationLane::WatchApply,
                            )
                        {
                            Ok(refresh) => refresh,
                            Err(error) => {
                                pending_pod_event = Some(Event::Apply(pod));
                                warn!(
                                    error = %crate::startup::sanitize_startup_scalar(&error),
                                    "Deferring pod Apply until the stale Ambient UDP registry proof is retracted"
                                );
                                continue;
                            }
                        };
                        handle_kube_pod_applied(
                            owner.backend_mut(),
                            &pod_states,
                            config,
                            metrics.as_ref(),
                            &pod,
                        );
                        if refresh_udp_registry_sync {
                            let Some(generation) = udp_migration_generation.as_deref() else {
                                warn!(
                                    "Ambient UDP migration generation disappeared during registry refresh; readiness remains fenced"
                                );
                                continue;
                            };
                            publish_udp_migration_registry_sync_with_recovery(
                                generation,
                                &pod_states,
                                config,
                                udp_node_uid.as_deref(),
                                &mut readiness,
                            );
                        }
                    }
                    Some(Ok(Event::Delete(pod))) => {
                        let refresh_udp_registry_sync = match
                            retract_udp_migration_registry_sync_for_mutation(
                                readiness.pod_sync.is_synced(),
                                config,
                                &mut readiness,
                                UdpRegistryMutationLane::WatchDelete,
                            )
                        {
                            Ok(refresh) => refresh,
                            Err(error) => {
                                pending_pod_event = Some(Event::Delete(pod));
                                warn!(
                                    error = %crate::startup::sanitize_startup_scalar(&error),
                                    "Deferring pod Delete until the stale Ambient UDP registry proof is retracted"
                                );
                                continue;
                            }
                        };
                        if let Some(uid) = pod_uid(&pod) {
                            forget_host_network_enrollment_skip(&pod_state_key(&pod_states, &uid));
                            handle_pod_removed(owner.backend_mut(), &pod_states, config, metrics.as_ref(), &uid);
                        }
                        if refresh_udp_registry_sync {
                            let Some(generation) = udp_migration_generation.as_deref() else {
                                warn!(
                                    "Ambient UDP migration generation disappeared during registry refresh; readiness remains fenced"
                                );
                                continue;
                            };
                            publish_udp_migration_registry_sync_with_recovery(
                                generation,
                                &pod_states,
                                config,
                                udp_node_uid.as_deref(),
                                &mut readiness,
                            );
                        }
                    }
                    Some(Ok(Event::Init)) => {
                        if let Err(error) = retract_udp_migration_registry_sync_for_mutation(
                            true,
                            config,
                            &mut readiness,
                            UdpRegistryMutationLane::WatchRelist,
                        ) {
                            pending_pod_event = Some(Event::Init);
                            warn!(
                                error = %crate::startup::sanitize_startup_scalar(&error),
                                "Deferring pod relist until the stale Ambient UDP registry proof is retracted"
                            );
                            continue;
                        }
                        readiness.pod_sync = PodSyncState::Relisting(HashSet::new());
                        readiness.publish();
                    }
                    Some(Ok(Event::InitApply(pod))) => {
                        if let Some(uid) = handle_kube_pod_applied(
                            owner.backend_mut(),
                            &pod_states,
                            config,
                            metrics.as_ref(),
                            &pod,
                        ) && let PodSyncState::Relisting(seen) = &mut readiness.pod_sync {
                            seen.insert(uid);
                        }
                    }
                    Some(Ok(Event::InitDone)) => {
                        // `InitDone` makes `pod_states` authoritative; only a
                        // relist that recorded its seen set runs the sweep.
                        if let PodSyncState::Relisting(seen) =
                            std::mem::replace(&mut readiness.pod_sync, PodSyncState::Synced)
                        {
                            let stale_uids = watcher_init_stale_uids(&pod_states, &seen);
                            for uid in stale_uids {
                                handle_pod_removed(owner.backend_mut(), &pod_states, config, metrics.as_ref(), &uid);
                            }
                            // Also remove pods whose owned failure snapshots
                            // vanished across the relist; otherwise the retry
                            // loop replays them indefinitely (see helper docs).
                            prune_failed_enrollments_from_relist(
                                owner.backend_mut(),
                                &pod_states,
                                config,
                                &metrics,
                                &seen,
                            );
                            release_adopted_pod_links_absent_from_relist(
                                owner.backend_mut(),
                                metrics.as_ref(),
                                &seen,
                            );
                        }
                        if let Some(generation) = udp_migration_generation.as_deref() {
                            publish_udp_migration_registry_sync_with_recovery(
                                generation,
                                &pod_states,
                                config,
                                udp_node_uid.as_deref(),
                                &mut readiness,
                            );
                            if !readiness.udp_proof.admits_readiness() {
                                warn!(
                                    "Withholding Ambient UDP registry synchronization marker until all relisted pod registry entries and cleanup ownership converge"
                                );
                            }
                        }
                        let topology_is_ready = readiness.topology_ready;
                        if readiness.publish() {
                            info!(
                                "Node agent initial pod sync, ingress topology proof, and UDP migration proof complete; /health now reports ready"
                            );
                        } else if !topology_is_ready {
                            warn!(
                                "Node agent initial pod sync complete, but the NodeWaypoint ingress interface topology is unproved; /health remains not ready"
                            );
                        } else {
                            warn!(
                                "Node agent initial pod sync complete, but readiness remains withheld until the migration registry proof is published"
                            );
                        }
                    }
                    Some(Err(e)) => {
                        warn!(error = %crate::startup::sanitize_startup_scalar(&e), "Pod watcher error; kube-rs will retry");
                        metrics.attach_errors.fetch_add(1, Ordering::Relaxed);
                    }
                    None => {
                        if *shutdown_rx.borrow() {
                            break PodWatcherLoopExit::ShutdownRequested;
                        }
                        warn!("Pod watcher ended unexpectedly");
                        break PodWatcherLoopExit::WatcherExhausted;
                    }
                }
            }
            cni_work = cni_work_rx.recv(), if cni_work_open => {
                match cni_work {
                    Some(work) => {
                        let Some(client) = kube_client.as_ref() else {
                            // Unreachable when CNI is enabled (gated at entry).
                            // Respond fail-closed so the CNI binary cannot hang.
                            let _ = work.respond.send(CniRpcResponse::Error {
                                reason: "node-agent Kubernetes client unavailable".to_string(),
                            });
                            continue;
                        };
                        if let Some(reason) = cni_capture_readiness_rejection(
                            work.request.verb,
                            readiness.pod_sync.is_synced(),
                            readiness.topology_ready,
                            readiness.udp_proof.admits_readiness(),
                        ) {
                            // Durable cleanup snapshots may name IP/map keys
                            // now owned by a replacement pod. Until InitDone,
                            // pod_states is not authoritative enough to prove
                            // those keys unowned, so GC must retry later.
                            // ADD/CHECK/STATUS share the combined topology and
                            // UDP migration readiness gate so neither feature
                            // can falsely satisfy the other's proof boundary.
                            let _ = work.respond.send(CniRpcResponse::Error {
                                reason: reason.to_string(),
                            });
                            continue;
                        }
                        let cni_mutates_capture = matches!(
                            work.request.verb,
                            RpcVerb::Add | RpcVerb::Del | RpcVerb::Gc
                        );
                        let refresh_udp_registry_sync = match
                            retract_udp_migration_registry_sync_for_mutation(
                                cni_mutates_capture && readiness.pod_sync.is_synced(),
                                config,
                                &mut readiness,
                                UdpRegistryMutationLane::Cni,
                            )
                        {
                            Ok(refresh) => refresh,
                            Err(error) => {
                                let _ = work.respond.send(CniRpcResponse::Error {
                                    reason: "CNI capture mutation deferred while the node-agent retracts stale UDP migration proof"
                                        .to_string(),
                                });
                                warn!(
                                    error = %crate::startup::sanitize_startup_scalar(&error),
                                    verb = ?work.request.verb,
                                    "Refusing CNI capture mutation until the stale Ambient UDP registry proof is retracted"
                                );
                                continue;
                            }
                        };
                        let enrolled_uid = process_cni_work_item(
                            owner.backend_mut(),
                            &pod_states,
                            config,
                            metrics.as_ref(),
                            client,
                            work,
                        ).await;
                        mark_relist_seen_from_cni_add(&mut readiness.pod_sync, enrolled_uid.as_deref());
                        if refresh_udp_registry_sync {
                            let Some(generation) = udp_migration_generation.as_deref() else {
                                warn!(
                                    "Ambient UDP migration generation disappeared during CNI registry refresh; readiness remains fenced"
                                );
                                continue;
                            };
                            publish_udp_migration_registry_sync_with_recovery(
                                generation,
                                &pod_states,
                                config,
                                udp_node_uid.as_deref(),
                                &mut readiness,
                            );
                        }
                    }
                    None => {
                        // Channel closed — listener task exited. Disable this
                        // select arm so the loop never spins on an
                        // immediately-ready closed receiver.
                        cni_work_open = false;
                        if *shutdown_rx.borrow() {
                            debug!("CNI work queue closed during shutdown");
                            continue;
                        }
                        // Every sender is gone, so the listener task has
                        // returned (or is returning) its exit reason.
                        let listener_exit = match cni_listener_handle.take() {
                            Some(handle) => handle.await.unwrap_or(CniListenerExit::Failed),
                            None => CniListenerExit::Failed,
                        };
                        match listener_exit {
                            CniListenerExit::Unsupported => {
                                warn!(
                                    "Node-agent CNI listener is unavailable on this target; the kube-rs watcher is the sole enrollment path"
                                );
                            }
                            CniListenerExit::Shutdown => {
                                break PodWatcherLoopExit::ShutdownRequested;
                            }
                            CniListenerExit::Failed | CniListenerExit::ReplacedByAnotherOwner => {
                                // With the chained conflist installed, ADD
                                // fails closed while no listener serves the
                                // socket: a node-wide pod-creation outage.
                                // Exit nonzero so the supervisor restarts the
                                // agent and with it the listener (#7253).
                                error!(
                                    listener_exit = ?listener_exit,
                                    "Node-agent CNI listener stopped serving; exiting so a restart restores CNI ADD on this node"
                                );
                                break PodWatcherLoopExit::CniListenerStopped(listener_exit);
                            }
                        }
                    }
                }
            }
            _ = udp_registry_retraction_retry.tick(), if readiness.udp_proof.retraction_pending() => {
                // A failed retraction leaves the proof `RetractionPending`,
                // which already withholds readiness; only success continues.
                // A deferred watcher mutation must run before a fresh proof is
                // published. With no queued mutation, restore the proof
                // immediately once the authoritative initial snapshot already
                // completed.
                if retract_udp_migration_registry_sync_for_mutation(
                    false,
                    config,
                    &mut readiness,
                    UdpRegistryMutationLane::RetryTick,
                )
                .is_ok()
                    && pending_pod_event.is_none()
                    && readiness.pod_sync.is_synced()
                    && let Some(generation) = udp_migration_generation.as_deref()
                {
                    publish_udp_migration_registry_sync_with_recovery(
                        generation,
                        &pod_states,
                        config,
                        udp_node_uid.as_deref(),
                        &mut readiness,
                    );
                }
            }
            node_uid = async {
                match node_uid_lookup.as_mut() {
                    Some(lookup) => lookup.await,
                    None => std::future::pending().await,
                }
            }, if node_uid_lookup.is_some() => {
                node_uid_lookup = None;
                let node_uid = node_uid.unwrap_or_else(|_| {
                    Err("the node UID lookup task did not complete".to_string())
                });
                // Background lookups are started only when both are present.
                let Some(registry_dir) = config.node_waypoint_pod_registry_dir.as_deref() else {
                    continue;
                };
                // Revalidate / retry this node's Kubernetes UID (issue #3809).
                // A transient API, RBAC, or publication failure must not leave
                // identity unresolved forever, and a same-name Node recreation
                // must not keep using the predecessor UID. Registry-sync is
                // retracted before any identity change is applied; capture
                // mutations stay fenced while that retraction is outstanding.
                // The lookup already ran in the background, so this applies its
                // result without awaiting the API.
                let refresh = refresh_node_identity_binding(
                    udp_node_uid.as_deref(),
                    &mut shutdown_rx,
                    || std::future::ready(node_uid),
                    || {
                        match crate::proxy::udp_placement_migration::clear_registry_sync_marker(
                            registry_dir,
                        ) {
                            Ok(()) => {
                                readiness.record_udp_proof(UdpRegistryProofEvent::Absent);
                                Ok(())
                            }
                            Err(error) => {
                                readiness.record_udp_proof(
                                    UdpRegistryProofEvent::RetractionFailed,
                                );
                                Err(error)
                            }
                        }
                    },
                    || {
                        crate::proxy::udp_placement_migration::retract_node_identity(
                            registry_dir,
                        )
                    },
                    |uid| {
                        crate::proxy::udp_placement_migration::publish_node_identity(
                            registry_dir,
                            uid,
                        )
                    },
                )
                .await;
                match refresh {
                    NodeIdentityRefresh::Interrupted { uid } => {
                        udp_node_uid = uid;
                        if *shutdown_rx.borrow() {
                            break PodWatcherLoopExit::ShutdownRequested;
                        }
                    }
                    refresh => {
                        // A retraction during the refresh already moved the
                        // proof (and therefore readiness) through the closure
                        // above.
                        udp_node_uid = refresh.uid().map(str::to_string);
                        node_identity_fenced =
                            matches!(refresh, NodeIdentityRefresh::Fenced { .. });
                    }
                }
                // Republish a registry-sync marker bound to the refreshed
                // identity now rather than on the next retry tick.
                if !node_identity_fenced
                    && readiness.pod_sync.is_synced()
                    && readiness.udp_proof != UdpRegistryProof::Published
                    && let Some(generation) = udp_migration_generation.as_deref()
                {
                    publish_udp_migration_registry_sync_with_recovery(
                        generation,
                        &pod_states,
                        config,
                        udp_node_uid.as_deref(),
                        &mut readiness,
                    );
                }
            }
            _ = retry_interval.tick() => {
                // A non-Ambient topology retries removing a predecessor's
                // node-bound publications until they are gone (issue #7820).
                if STALE_AMBIENT_NODE_PUBLICATIONS_PENDING.load(Ordering::Relaxed)
                    && let Some(registry_dir) = config.node_waypoint_pod_registry_dir.as_deref()
                    && retract_stale_ambient_node_publications(registry_dir)
                {
                    STALE_AMBIENT_NODE_PUBLICATIONS_PENDING.store(false, Ordering::Relaxed);
                }
                // Start the next node-identity revalidation in the background
                // (see `node_uid_lookup`); at most one is in flight.
                if node_uid_lookup.is_none()
                    && node_identity_lookup_enabled
                    && let Some(client) = kube_client.as_ref()
                {
                    let client = client.clone();
                    let node_name = config.node_name.clone();
                    node_uid_lookup = Some(tokio::spawn(async move {
                        resolve_this_node_uid(&client, &node_name).await
                    }));
                }
                // Independent of the UDP registry proof, so it runs before the
                // deferrals below: a pod already re-enrolled by this generation
                // must not keep a failed-to-release earlier generation's hooks
                // stacked on its own (GHSA-7q68-vc4h-r27x).
                retry_adopted_pod_link_releases(owner.backend_mut(), &pod_states, metrics.as_ref());
                if node_identity_fenced && readiness.udp_proof.retraction_pending() {
                    warn!(
                        "Deferring capture retry tick until node identity and Ambient UDP registry proof retraction recover"
                    );
                    continue;
                }
                // Re-drive any pod whose transient enrollment failure has aged
                // past the backoff window, and retry stale detach/map cleanup
                // that would otherwise keep capture partially attached. Cheap
                // no-ops when none are pending.
                let retry_mutates_udp_registry = has_failed_pod_enrollments(&pod_states)
                    || has_pending_capture_failures(&pod_states);
                // A successful retraction leaves the proof `Withheld`; the
                // publication step below republishes it once retries converge.
                if let Err(error) = retract_udp_migration_registry_sync_for_mutation(
                    retry_mutates_udp_registry && readiness.pod_sync.is_synced(),
                    config,
                    &mut readiness,
                    UdpRegistryMutationLane::RetryTick,
                ) {
                    warn!(
                        error = %crate::startup::sanitize_startup_scalar(&error),
                        "Deferring capture retry tick until the stale Ambient UDP registry proof is retracted"
                    );
                    continue;
                }
                retry_backed_off_pod_enrollments(
                    owner.backend_mut(),
                    &pod_states,
                    config,
                    metrics.as_ref(),
                    false,
                );
                retry_pending_pod_detaches(
                    owner.backend_mut(),
                    &pod_states,
                    config,
                    metrics.as_ref(),
                );
                retry_pending_pod_ip_removals(
                    owner.backend_mut(),
                    &pod_states,
                    config,
                    metrics.as_ref(),
                );
                retry_pending_node_probe_port_updates(
                    owner.backend_mut(),
                    &pod_states,
                    metrics.as_ref(),
                );
                retry_pending_node_probe_port_removals(
                    owner.backend_mut(),
                    &pod_states,
                    config,
                    metrics.as_ref(),
                );
                retry_pending_cgroup_map_removals(
                    owner.backend_mut(),
                    &pod_states,
                    config,
                    metrics.as_ref(),
                );
                retry_cni_ownership_over_limit(&pod_states);
                if readiness.pod_sync.is_synced()
                    && readiness.udp_proof != UdpRegistryProof::Published
                    && let Some(generation) = udp_migration_generation.as_deref()
                {
                    publish_udp_migration_registry_sync_with_recovery(
                        generation,
                        &pod_states,
                        config,
                        udp_node_uid.as_deref(),
                        &mut readiness,
                    );
                    if readiness.udp_proof == UdpRegistryProof::Published {
                        info!(
                            "Ambient UDP registry synchronization marker published after relist recovery converged"
                        );
                    }
                }
            }
            changed = async {
                match topology_monitor.as_mut() {
                    Some(monitor) => monitor.outcomes.changed().await,
                    None => std::future::pending().await,
                }
            }, if topology_monitor_open => {
                match changed {
                    Ok(()) => {
                        let Some(monitor) = topology_monitor.as_mut() else {
                            topology_monitor_open = false;
                            continue;
                        };
                        let outcome = monitor.outcomes.borrow_and_update().clone();
                        let application = apply_ingress_topology_outcome(
                            owner.backend_mut(),
                            config,
                            metrics.as_ref(),
                            has_failed_pod_enrollments(&pod_states)
                                || has_pending_capture_failures(&pod_states),
                            &outcome,
                            "runtime_revalidation",
                        );
                        topology_publication_ok = application.datapath_published;
                        readiness.set_topology_ready(application.topology_ready);
                        last_topology_outcome = Some(outcome);
                    }
                    Err(_) => {
                        topology_monitor_open = false;
                        let outcome = IngressTopologyOutcome::monitor_stopped(
                            config.capture_contract.ingress_redirect_ifaces.len(),
                        );
                        let application = apply_ingress_topology_outcome(
                            owner.backend_mut(),
                            config,
                            metrics.as_ref(),
                            has_failed_pod_enrollments(&pod_states)
                                || has_pending_capture_failures(&pod_states),
                            &outcome,
                            "runtime_revalidation",
                        );
                        topology_publication_ok = application.datapath_published;
                        readiness.set_topology_ready(application.topology_ready);
                        last_topology_outcome = Some(outcome);
                    }
                }
            }
            _ = topology_datapath_retry.tick(), if !topology_publication_ok => {
                if let Some(outcome) = last_topology_outcome.as_ref() {
                    let application = apply_ingress_topology_outcome(
                        owner.backend_mut(),
                        config,
                        metrics.as_ref(),
                        has_failed_pod_enrollments(&pod_states)
                            || has_pending_capture_failures(&pod_states),
                        outcome,
                        "datapath_publication_retry",
                    );
                    topology_publication_ok = application.datapath_published;
                    readiness.set_topology_ready(application.topology_ready);
                }
            }
            _ = udp_readiness_interval.tick(), if udp_readiness_reconcile_enabled(config) => {
                reconcile_udp_capture_readiness_with_sync_state(
                    owner.backend_mut(),
                    &pod_states,
                    config,
                    metrics.as_ref(),
                    &mut udp_ready_uids,
                    // Close-ack and orphan-reap safety depend only on whether
                    // `pod_states` is authoritative, not on topology or the
                    // UDP migration proof that also gate `/health`.
                    readiness.pod_sync.is_synced(),
                );
            }
            _ = udp_reply_source_interval.tick(),
                if node_waypoint_udp_reply_source_reconcile_enabled(config) => {
                reconcile_node_waypoint_udp_reply_sources(
                    owner.backend_mut(),
                    config,
                    &pod_states,
                    &mut udp_reply_source_state,
                );
            }
        }
    };
    // A revalidation still in flight has nothing left to apply it to.
    if let Some(lookup) = node_uid_lookup.take() {
        lookup.abort();
    }

    // Same finally-style path for both exit reasons: stop background CNI work,
    // detach BPF / maps, then await the listener. Watcher exhaustion must not
    // skip this and must not hang waiting for a CNI task that never sees
    // shutdown. Drop readiness before the potentially slow CNI join so probes
    // do not keep reporting ready while capture is tearing down.
    //
    readiness.begin_shutdown();
    shutdown_tx.shutdown();

    info!(
        exit_reason = ?exit_reason,
        pods_enrolled = metrics.pods_enrolled.load(Ordering::Relaxed),
        pods_unenrolled = metrics.pods_unenrolled.load(Ordering::Relaxed),
        attach_errors = metrics.attach_errors.load(Ordering::Relaxed),
        attached_pods = pod_states.len(),
        "Node agent shutting down, detaching BPF programs"
    );
    // Another live generation published over this agent's CNI socket: its
    // capture state and registry proof may be what that owner serves, so this
    // agent leaves both untouched (the same latch as a failed retraction).
    let another_owner_is_live = matches!(
        exit_reason,
        PodWatcherLoopExit::CniListenerStopped(CniListenerExit::ReplacedByAnotherOwner)
    );
    let registry_proof_retracted = if another_owner_is_live {
        false
    } else {
        match retract_udp_migration_registry_sync_for_mutation(
            udp_migration_generation.is_some(),
            config,
            &mut readiness,
            UdpRegistryMutationLane::Shutdown,
        ) {
            Ok(_) => true,
            Err(error) => {
                warn!(
                    error = %crate::startup::sanitize_startup_scalar(&error),
                    "Ambient UDP registry proof could not be retracted during shutdown; preserving registry entries and refusing ordered pod detach mutation"
                );
                false
            }
        }
    };
    if another_owner_is_live {
        owner.preserve_fail_closed_state("CNI socket replaced by another live node-agent");
    } else if registry_proof_retracted {
        owner.shutdown_pods(&pod_states, config);
    } else {
        // The marker is still a live proof consumed by the mesh cleanup
        // supervisor. Explicit backend cleanup would detach the capture guard
        // while that stale proof remained observable, defeating the mutation
        // fence we just enforced for every other lane. Latch the owner without
        // cleanup so `Drop` cannot perform that unsafe teardown. Process death
        // may still close kernel handles, but this runtime must not actively
        // weaken the fail-closed posture it could not retract durably.
        owner.preserve_fail_closed_state("UDP registry proof retraction failure");
    }

    if let Some(monitor) = topology_monitor
        && let Err(err) = monitor.task.await
    {
        warn!(error = %crate::startup::sanitize_startup_scalar(&err), "Node ingress-topology monitor task panicked");
    }

    if let Some(handle) = cni_listener_handle
        && let Err(err) = handle.await
    {
        warn!(error = %crate::startup::sanitize_startup_scalar(&err), "Node agent CNI listener task panicked");
    }

    match exit_reason {
        PodWatcherLoopExit::ShutdownRequested => Ok(()),
        PodWatcherLoopExit::WatcherExhausted => {
            Err(anyhow::anyhow!("Pod watcher ended unexpectedly"))
        }
        PodWatcherLoopExit::CniListenerStopped(_) => Err(anyhow::anyhow!(
            "Node-agent CNI listener stopped serving the CNI socket"
        )),
    }
}

fn cni_capture_readiness_rejection(
    verb: RpcVerb,
    initial_sync_complete: bool,
    topology_ready: bool,
    udp_migration_ready: bool,
) -> Option<&'static str> {
    match verb {
        RpcVerb::Gc if !initial_sync_complete => {
            Some("node-agent initial pod sync is incomplete; retry GC")
        }
        RpcVerb::Add | RpcVerb::Check | RpcVerb::Status if !initial_sync_complete => {
            Some("node-agent initial pod sync is incomplete; capture is not ready")
        }
        RpcVerb::Add | RpcVerb::Check | RpcVerb::Status if !topology_ready => {
            Some("NodeWaypoint ingress interface topology is unproved; enrollment is quarantined")
        }
        RpcVerb::Add | RpcVerb::Check | RpcVerb::Status if !udp_migration_ready => {
            Some("Ambient UDP migration registry proof is unavailable; enrollment is fenced")
        }
        _ => None,
    }
}

pub(crate) fn cni_capture_readiness_rejection_for_test(
    verb: RpcVerb,
    initial_sync_complete: bool,
    topology_ready: bool,
    udp_migration_ready: bool,
) -> Option<&'static str> {
    cni_capture_readiness_rejection(
        verb,
        initial_sync_complete,
        topology_ready,
        udp_migration_ready,
    )
}

fn watcher_init_stale_uids(
    pod_states: &DashMap<String, PodAttachmentState>,
    seen: &HashSet<String>,
) -> Vec<String> {
    pod_states
        .iter()
        .filter(|entry| !seen.contains(entry.key().as_str()))
        .map(|entry| entry.key().clone())
        .collect()
}

fn has_failed_pod_enrollments(pod_states: &DashMap<String, PodAttachmentState>) -> bool {
    if FAILED_POD_ENROLLMENT_ATTEMPTS.is_empty() {
        return false;
    }

    let key_prefix = pod_state_key_prefix(pod_states);
    FAILED_POD_ENROLLMENT_ATTEMPTS
        .iter()
        .any(|entry| entry.key().starts_with(&key_prefix))
}

fn has_pending_capture_failures(pod_states: &DashMap<String, PodAttachmentState>) -> bool {
    if PENDING_CAPTURE_FAILURES.is_empty() {
        return false;
    }

    let key_prefix = pod_state_key_prefix(pod_states);
    PENDING_CAPTURE_FAILURES
        .iter()
        .any(|entry| entry.key().starts_with(&key_prefix) && !entry.value().is_empty())
}

/// Outcome of one bounded node-identity retry/revalidation.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum NodeIdentityRefresh {
    /// Authoritative lookup returned the same UID already in use. Registry-sync
    /// was not retracted.
    Unchanged { uid: String },
    /// A UID was published after the retract-then-lookup ordering. Registry-sync
    /// was retracted; the caller republishes a marker bound to this UID only
    /// after the current pod inventory is converged.
    Established { uid: String },
    /// No UID can be vouched for. Identity was retracted. Registry-sync was
    /// retracted when that step ran.
    Unresolved,
    /// A required retraction or publication failed. Readiness and capture
    /// mutation stay fenced. `uid` is `None` whenever the previous UID must not
    /// keep being used.
    Fenced { uid: Option<String> },
    /// Shutdown arrived during the bounded GET. `uid` is the last value this
    /// incarnation may still vouch for.
    Interrupted { uid: Option<String> },
}

impl NodeIdentityRefresh {
    /// The UID this incarnation may still vouch for, if any.
    pub fn uid(&self) -> Option<&str> {
        match self {
            Self::Unchanged { uid } | Self::Established { uid } => Some(uid.as_str()),
            Self::Fenced { uid } | Self::Interrupted { uid } => uid.as_deref(),
            Self::Unresolved => None,
        }
    }
}

/// Resolve this node's `Node.metadata.uid` and publish it into the shared
/// pod-registry directory for the Ambient proxy's UDP placement proof. A
/// validated `FERRUM_K8S_NODE_UID` is first-precedence and skips the Node API;
/// only when that variable is unset does this perform a bounded GET. Returns
/// the resolved UID only when this incarnation both proved it and durably
/// published it.
///
/// The publication is RETRACTED first, before anything that can fail, and again
/// after any failure. A failure is not merely "no new evidence": an identity
/// file left by an EARLIER Kubernetes Node object on this same boot records a
/// UID this incarnation cannot vouch for, and a reader accepts it because the
/// boot id it names is the current one. A Node deleted and recreated under the
/// same name would then let its replacement inherit the predecessor's durable
/// ownership and node-cleanup proof precisely when this agent could NOT read or
/// publish its own UID.
///
/// The initial retraction is therefore a HARD boundary: if the stale file cannot
/// be removed, this function does not proceed to a lookup whose success would be
/// indistinguishable from the stale state it failed to clear, and it returns
/// `None` so the registry-synchronization marker is published unbound — which
/// the privileged preflight refuses. This is a strictly narrower posture than
/// the identity file alone, because the preflight resolves its own identity from
/// the API server and never reads this publication as an authority.
///
/// A transient failure here is retried on the existing enrollment-retry cadence
/// inside the pod-watcher loop; adoption stays fail-closed until that retry can
/// read this Node object.
async fn publish_node_identity(
    client: &Client,
    node_name: &str,
    registry_dir: &std::path::Path,
) -> Option<String> {
    let (_unused_shutdown, mut shutdown) = tokio::sync::watch::channel(false);
    let refresh = refresh_node_identity_binding(
        None,
        &mut shutdown,
        || resolve_this_node_uid(client, node_name),
        || crate::proxy::udp_placement_migration::clear_registry_sync_marker(registry_dir),
        || crate::proxy::udp_placement_migration::retract_node_identity(registry_dir),
        |uid| crate::proxy::udp_placement_migration::publish_node_identity(registry_dir, uid),
    )
    .await;
    refresh.uid().map(str::to_string)
}

/// Authoritative first-precedence node UID for identity publication.
///
/// A validated `FERRUM_K8S_NODE_UID` wins and skips the Node API. A present
/// empty or malformed value fails closed without a GET and without publishing.
/// Only when the variable is unset does this perform the bounded node-name GET.
async fn resolve_this_node_uid(client: &Client, node_name: &str) -> Result<String, String> {
    match crate::proxy::udp_placement_migration::parse_explicit_k8s_node_uid(
        crate::config::conf_file::resolve_ferrum_var("FERRUM_K8S_NODE_UID").as_deref(),
    )? {
        Some(uid) => Ok(uid),
        None => lookup_this_node_uid(client, node_name).await,
    }
}

async fn lookup_this_node_uid(client: &Client, node_name: &str) -> Result<String, String> {
    let nodes: Api<Node> = Api::all(client.clone());
    let node = match tokio::time::timeout(NODE_UID_LOOKUP_TIMEOUT, nodes.get(node_name)).await {
        Ok(Ok(node)) => node,
        Ok(Err(error)) => {
            return Err(format!(
                "could not read this node's Kubernetes object: {error}"
            ));
        }
        Err(_) => return Err("timed out reading this node's Kubernetes object".to_string()),
    };
    node.metadata
        .uid
        .as_deref()
        .filter(|uid| !uid.trim().is_empty())
        .map(str::to_string)
        .ok_or_else(|| "this node's Kubernetes object carries no UID".to_string())
}

async fn lookup_until_shutdown<Fut>(
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
    lookup: Fut,
    keep_uid: Option<String>,
) -> Result<Result<String, String>, NodeIdentityRefresh>
where
    Fut: Future<Output = Result<String, String>>,
{
    if *shutdown.borrow() {
        return Err(NodeIdentityRefresh::Interrupted { uid: keep_uid });
    }
    tokio::pin!(lookup);
    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Err(NodeIdentityRefresh::Interrupted { uid: keep_uid });
                }
            }
            result = &mut lookup => return Ok(result),
        }
    }
}

/// Retry or revalidate the published node identity.
///
/// Hard ordering:
/// 1. retract the registry-sync proof before any identity lookup that can
///    change what this incarnation vouches for (the unresolved retry path) or
///    before applying a detected UID change;
/// 2. retract stale node identity before that lookup (retry) or before
///    publishing a replacement UID;
/// 3. publish the new UID only after authoritative resolution;
/// 4. the caller republishes a registry-sync marker bound to exactly that UID
///    only after the current pod inventory is converged.
///
/// A stable UID is revalidated with a probe lookup first so a healthy node does
/// not fence capture on every cadence. Shutdown aborts the bounded GET.
pub(crate) async fn refresh_node_identity_binding<L, Fut, RS, RI, P>(
    current_uid: Option<&str>,
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
    lookup: L,
    retract_registry_sync: RS,
    retract_identity: RI,
    publish_identity: P,
) -> NodeIdentityRefresh
where
    L: FnOnce() -> Fut,
    Fut: Future<Output = Result<String, String>>,
    RS: FnOnce() -> Result<(), String>,
    RI: FnMut() -> Result<(), String>,
    P: FnOnce(&str) -> Result<(), String>,
{
    if *shutdown.borrow() {
        return NodeIdentityRefresh::Interrupted {
            uid: current_uid.map(str::to_string),
        };
    }

    let mut lookup = Some(lookup);
    let mut retract_identity = retract_identity;
    let resolved = if let Some(current) = current_uid {
        let Some(lookup) = lookup.take() else {
            return NodeIdentityRefresh::Unresolved;
        };
        match lookup_until_shutdown(shutdown, lookup(), Some(current.to_string())).await {
            Err(interrupted) => return interrupted,
            Ok(Ok(uid)) if uid == current => {
                return NodeIdentityRefresh::Unchanged { uid };
            }
            Ok(Ok(uid)) => Some(uid),
            Ok(Err(error)) => {
                warn!(
                    error = %crate::startup::sanitize_startup_scalar(&error),
                    "could not revalidate this node's Kubernetes object; retracting identity and remaining fail-closed until the node-agent can read its own Node object"
                );
                None
            }
        }
    } else {
        None
    };
    let need_lookup_after_retract = current_uid.is_none();

    let registry_sync_retraction_failed = if let Err(error) = retract_registry_sync() {
        warn!(
            error = %crate::startup::sanitize_startup_scalar(&error),
            "could not retract the Ambient UDP registry proof before a node identity lookup or change; retracting node identity and keeping capture mutations and readiness fenced"
        );
        true
    } else {
        false
    };
    if let Err(error) = retract_identity() {
        error!(
            error = %crate::startup::sanitize_startup_scalar(&error),
            "could not retract the previously published node identity before resolving this \
             node's Kubernetes UID; refusing to publish a node identity or a node-bound Ambient \
             UDP registry proof on this incarnation, because a surviving stale publication names \
             a node UID this agent cannot vouch for"
        );
        return NodeIdentityRefresh::Fenced { uid: None };
    }
    if registry_sync_retraction_failed {
        return NodeIdentityRefresh::Fenced { uid: None };
    }

    let uid = if let Some(uid) = resolved {
        Some(uid)
    } else if need_lookup_after_retract {
        let Some(lookup) = lookup.take() else {
            return NodeIdentityRefresh::Unresolved;
        };
        match lookup_until_shutdown(shutdown, lookup(), None).await {
            Err(interrupted) => return interrupted,
            Ok(Ok(uid)) => Some(uid),
            Ok(Err(error)) => {
                warn!(
                    error = %crate::startup::sanitize_startup_scalar(&error),
                    "could not publish this node's Kubernetes UID; Ambient UDP host-placement adoption \
                     will stay fail-closed until the node-agent can read its own Node object"
                );
                None
            }
        }
    } else {
        None
    };

    let Some(uid) = uid else {
        return NodeIdentityRefresh::Unresolved;
    };
    if let Err(error) = publish_identity(&uid) {
        warn!(
            error = %crate::startup::sanitize_startup_scalar(&error),
            "could not publish this node's Kubernetes UID; Ambient UDP host-placement adoption \
             will stay fail-closed until the node-agent can read its own Node object"
        );
        if let Err(error) = retract_identity() {
            error!(
                error = %crate::startup::sanitize_startup_scalar(&error),
                "could not remove the published Ambient UDP node identity after a failed \
                 publication; remove it manually before relying on node-specific placement proof"
            );
            return NodeIdentityRefresh::Fenced { uid: None };
        }
        return NodeIdentityRefresh::Unresolved;
    }
    NodeIdentityRefresh::Established { uid }
}

fn publish_udp_migration_registry_sync_if_ready(
    generation: &str,
    pod_states: &DashMap<String, PodAttachmentState>,
    config: &NodeAgentConfig,
    node_uid: Option<&str>,
) -> Result<bool, String> {
    if has_failed_pod_enrollments(pod_states) || has_pending_capture_failures(pod_states) {
        return Ok(false);
    }
    let Some(registry_dir) = config.node_waypoint_pod_registry_dir.as_deref() else {
        return Err(
            "Ambient UDP migration generation requires the node-waypoint pod registry directory"
                .to_string(),
        );
    };
    let expected_pod_uids: HashSet<String> =
        pod_states.iter().map(|entry| entry.key().clone()).collect();
    crate::proxy::udp_placement_migration::publish_registry_sync_marker_for_pods(
        registry_dir,
        generation,
        &expected_pod_uids,
        node_uid,
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UdpRegistryMutationLane {
    WatchApply,
    WatchDelete,
    WatchRelist,
    Cni,
    RetryTick,
    Shutdown,
}

/// Publish a fresh proof without letting migration-only filesystem failures
/// terminate the pod watcher. A failed publication may have made the marker
/// pathname visible before a final directory sync failed, so immediately
/// retract it. If that retraction also fails, arm the hard mutation fence: no
/// later capture mutation is allowed to proceed under a possibly stale proof.
fn publish_udp_migration_registry_sync_with_recovery(
    generation: &str,
    pod_states: &DashMap<String, PodAttachmentState>,
    config: &NodeAgentConfig,
    node_uid: Option<&str>,
    readiness: &mut NodeAgentReadiness,
) {
    match publish_udp_migration_registry_sync_if_ready(generation, pod_states, config, node_uid) {
        Ok(true) => readiness.record_udp_proof(UdpRegistryProofEvent::Published),
        Ok(false) => readiness.record_udp_proof(UdpRegistryProofEvent::PublicationDeclined),
        Err(error) => {
            let Some(registry_dir) = config.node_waypoint_pod_registry_dir.as_deref() else {
                readiness.record_udp_proof(UdpRegistryProofEvent::RetractionFailed);
                warn!(
                    error = %crate::startup::sanitize_startup_scalar(&error),
                    "Ambient UDP registry proof publication failed without a registry directory; keeping mutation fence closed"
                );
                return;
            };
            match crate::proxy::udp_placement_migration::clear_registry_sync_marker(registry_dir) {
                Ok(()) => {
                    readiness.record_udp_proof(UdpRegistryProofEvent::Absent);
                    warn!(
                        error = %crate::startup::sanitize_startup_scalar(&error),
                        "Ambient UDP registry proof publication failed; proof remains withheld and will be retried"
                    );
                }
                Err(retraction_error) => {
                    readiness.record_udp_proof(UdpRegistryProofEvent::RetractionFailed);
                    warn!(
                        error = %crate::startup::sanitize_startup_scalar(&error),
                        retraction_error = %crate::startup::sanitize_startup_scalar(&retraction_error),
                        "Ambient UDP registry proof publication and rollback both failed; refusing capture mutations until retraction recovers"
                    );
                }
            }
        }
    }
}

/// Retract a previously published migration snapshot before any post-relist
/// mutation can attach, detach, or rewrite pod capture ownership. The caller
/// republishes only after the mutation and all retry/failure state converge.
/// During the initial relist the marker is already retracted by `Event::Init`,
/// so individual `InitApply` events deliberately do not churn it. A pending
/// retraction is retried by every lane, mutating or not. Returns whether the
/// caller must republish after its mutation.
fn retract_udp_migration_registry_sync_for_mutation(
    mutation_requires_refresh: bool,
    config: &NodeAgentConfig,
    readiness: &mut NodeAgentReadiness,
    lane: UdpRegistryMutationLane,
) -> Result<bool, String> {
    match readiness.udp_proof {
        UdpRegistryProof::NotRequired => return Ok(false),
        UdpRegistryProof::Withheld => return Ok(mutation_requires_refresh),
        UdpRegistryProof::Published if !mutation_requires_refresh => return Ok(false),
        UdpRegistryProof::Published | UdpRegistryProof::RetractionPending => {}
    }
    let Some(registry_dir) = config.node_waypoint_pod_registry_dir.as_deref() else {
        readiness.record_udp_proof(UdpRegistryProofEvent::RetractionFailed);
        return Err(
            "Ambient UDP migration generation requires the node-waypoint pod registry directory"
                .to_string(),
        );
    };
    if let Err(error) =
        crate::proxy::udp_placement_migration::clear_registry_sync_marker(registry_dir)
    {
        readiness.record_udp_proof(UdpRegistryProofEvent::RetractionFailed);
        return Err(format!(
            "{} mutation lane could not retract the Ambient UDP registry proof: {error}",
            match lane {
                UdpRegistryMutationLane::WatchApply => "watch_apply",
                UdpRegistryMutationLane::WatchDelete => "watch_delete",
                UdpRegistryMutationLane::WatchRelist => "watch_relist",
                UdpRegistryMutationLane::Cni => "cni",
                UdpRegistryMutationLane::RetryTick => "retry_tick",
                UdpRegistryMutationLane::Shutdown => "shutdown",
            }
        ));
    }
    readiness.record_udp_proof(UdpRegistryProofEvent::Absent);
    Ok(mutation_requires_refresh)
}

fn clear_partial_capture_state_if_recovered(
    pod_states: &DashMap<String, PodAttachmentState>,
    metrics: &NodeAgentMetrics,
) {
    if !has_failed_pod_enrollments(pod_states)
        && !has_pending_capture_failures(pod_states)
        && metrics.snapshot().capture_state == NODE_AGENT_CAPTURE_STATE_PARTIALLY_ATTACHED
    {
        let topology = metrics.snapshot().ingress_topology;
        metrics.set_capture_state(if topology.is_ready() {
            NODE_AGENT_CAPTURE_STATE_READY
        } else {
            NODE_AGENT_CAPTURE_STATE_INTERFACE_TOPOLOGY_UNAVAILABLE
        });
    }
}

/// Remove transiently-failed pods (in `FAILED_POD_ENROLLMENT_ATTEMPTS`) that
/// vanished across a watcher reconnect/relist. The InitDone stale sweep only
/// reconciles enrolled pods (`watcher_init_stale_uids` walks `pod_states`), but a
/// pod that failed enrollment before it was inserted into `pod_states` keeps an
/// owned snapshot *outside* `pod_states`. If that pod is gone after the relist,
/// nothing else clears the record, so the periodic retry loop would replay it
/// forever — warning and bumping `attach_errors` every ~30s for a UID the API no
/// longer reports. Routing it through `handle_pod_removed` consumes any partial
/// BPF cleanup evidence before clearing the retry record.
///
/// Records are scoped by the `pod_states` key prefix so a sibling node-agent
/// runtime (or, under `cargo test`, another test's pods) is never pruned.
fn prune_failed_enrollments_from_relist(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    config: &NodeAgentConfig,
    metrics: &NodeAgentMetrics,
    seen: &HashSet<String>,
) {
    if FAILED_POD_ENROLLMENT_ATTEMPTS.is_empty() {
        return;
    }

    let key_prefix = pod_state_key_prefix(pod_states);
    // Collect first so we never remove while iterating the same DashMap.
    let stale_keys: Vec<String> = FAILED_POD_ENROLLMENT_ATTEMPTS
        .iter()
        .filter_map(|entry| {
            let pod_uid = entry.key().strip_prefix(&key_prefix)?;
            (!seen.contains(pod_uid)).then(|| entry.key().clone())
        })
        .collect();

    for state_key in stale_keys {
        let Some(pod_uid) = state_key.strip_prefix(&key_prefix) else {
            continue;
        };
        handle_pod_removed(backend, pod_states, config, metrics, pod_uid);
    }
    clear_partial_capture_state_if_recovered(pod_states, metrics);
}

fn mark_relist_seen_from_cni_add(pod_sync: &mut PodSyncState, enrolled_uid: Option<&str>) {
    if let (PodSyncState::Relisting(seen), Some(uid)) = (pod_sync, enrolled_uid) {
        seen.insert(uid.to_string());
    }
}

/// Apply one CNI plugin RPC to the same state the kube-rs watcher
/// manipulates. The watcher arm and this arm of the select! loop share
/// `backend` ownership exclusively — no `Mutex`. Idempotency is
/// inherited from `handle_pod_added` / `handle_pod_removed`: repeat
/// calls with the same identity are no-ops.
///
/// The production ADD path first fetches pod metadata from the Kubernetes API
/// in [`apply_cni_request_with_kube_metadata`] and fails ADD closed when that
/// read fails or when an opted-in pod's enrollment does not land
/// (GHSA-7x6j-vmqm-xx2v), so kubelet never starts an opted-in pod outside the
/// mesh. [`apply_cni_request`] is the metadata-free core for the other verbs.
///
/// On the DEL path: when we already have a pod-state entry, we tear
/// down BPF attachment immediately — the CNI DEL is a strong signal
/// that the sandbox is going away, and waiting for the watcher's
/// `Delete` event would leave stale BPF state for the gap.
async fn process_cni_work_item(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    config: &NodeAgentConfig,
    metrics: &NodeAgentMetrics,
    kube_client: &Client,
    work: CniWorkItem,
) -> Option<String> {
    let CniWorkItem { request, respond } = work;
    let (response, enrolled_uid) = apply_cni_request_with_kube_metadata(
        backend,
        pod_states,
        config,
        metrics,
        kube_client,
        &request,
    )
    .await;
    // The remote receiver may have been dropped (CNI client timed out or
    // the listener task is shutting down); that's fine — we still
    // applied the side-effect. The metric/log already reflect the
    // outcome from the server's side.
    let _ = respond.send(response);
    enrolled_uid
}

async fn apply_cni_request_with_kube_metadata(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    config: &NodeAgentConfig,
    metrics: &NodeAgentMetrics,
    kube_client: &Client,
    request: &CniRpcRequest,
) -> (CniRpcResponse, Option<String>) {
    if let Err(reason) = request.validate() {
        return (CniRpcResponse::Error { reason }, None);
    }
    retry_transient_cni_ownership_load(pod_states);
    if request.verb == RpcVerb::Status {
        // CNI 1.1: STATUS must fail when an external service needed for ADD is
        // unavailable. Initial sync (`startup_ready`) is gated in the main loop
        // before this call; prove live Kubernetes API readiness here as well.
        if let Err(reason) =
            probe_kube_add_dependency_ready(kube_client, config.node_name.as_str()).await
        {
            return (CniRpcResponse::Error { reason }, None);
        }
        return (
            apply_cni_request(backend, pod_states, config, metrics, request),
            None,
        );
    }
    if request.verb != RpcVerb::Add {
        return (
            apply_cni_request(backend, pod_states, config, metrics, request),
            None,
        );
    }

    // Fail closed (GHSA-7x6j-vmqm-xx2v): without the pod's labels and
    // annotations the node-agent cannot tell whether the pod must be captured,
    // and acknowledging ADD would let an opted-in pod start outside the mesh
    // until the watcher (which depends on the same API server) catches up.
    // STATUS already reports the Kubernetes API as an ADD dependency.
    let pod_api: Api<Pod> = Api::namespaced(kube_client.clone(), &request.pod_namespace);
    let mut attempt = 0;
    let pod = loop {
        attempt += 1;
        match tokio::time::timeout(CNI_METADATA_FETCH_TIMEOUT, pod_api.get(&request.pod_name)).await
        {
            Ok(Ok(pod)) => break Some(pod),
            Ok(Err(_)) | Err(_) if attempt < CNI_METADATA_FETCH_ATTEMPTS => {
                tokio::time::sleep(CNI_METADATA_FETCH_RETRY_DELAY).await;
            }
            outcome => {
                // The Kubernetes error text and request URI are
                // remote-controlled; log only fixed fields.
                warn!(
                    namespace = %crate::startup::sanitize_k8s_identifier(&request.pod_namespace),
                    pod_name = %crate::startup::sanitize_k8s_identifier(&request.pod_name),
                    attempts = attempt,
                    timed_out = outcome.is_err(),
                    "CNI ADD refused: Kubernetes pod metadata is unavailable, so the node-agent cannot evaluate mesh enrollment; failing closed (kubelet retries the sandbox)"
                );
                break None;
            }
        }
    };
    let Some(pod) = pod else {
        return (
            CniRpcResponse::Error {
                reason: CNI_ADD_METADATA_UNAVAILABLE_REASON.to_string(),
            },
            None,
        );
    };
    apply_cni_add_from_pod(backend, pod_states, config, metrics, request, &pod)
}

/// Re-attempt a durable ownership load that failed on a transient I/O error, so
/// one failed startup read cannot fence ADD, GC, and STATUS for the lifetime of
/// the process. Runs on the serialized CNI work path before the request is
/// applied; content rejection is terminal and is never re-read here.
fn retry_transient_cni_ownership_load(pod_states: &DashMap<String, PodAttachmentState>) {
    if !cni_ownership_store_state().load_is_retryable() {
        return;
    }
    // Warn only on a state change: recovery, or content now rejected. A load
    // that stays unavailable was already reported at startup and repeats on
    // every CNI request, so it is debug-level here.
    match rehydrate_cni_owned_attachments(pod_states) {
        Ok(()) => info!(
            "Durable Ferrum CNI ownership state loaded after a transient failure; CNI ADD, GC, and STATUS resume"
        ),
        Err(error) if cni_ownership_store_state().load_is_retryable() => debug!(
            error = %crate::startup::sanitize_startup_scalar(&error),
            "Durable Ferrum CNI ownership state is still unavailable; CNI ADD, GC, and STATUS remain fail-closed"
        ),
        Err(error) => warn!(
            error = %crate::startup::sanitize_startup_scalar(&error),
            "Durable Ferrum CNI ownership state rejected on retry; CNI ADD, GC, and STATUS fail closed until the store is repaired and the node-agent restarts"
        ),
    }
}

/// Read-only, low-cost Kubernetes readiness probe for CNI STATUS.
///
/// Issues a node-scoped pods list with `limit=1` using the same get/list/watch
/// permissions ADD metadata lookups already require. The call is bounded by
/// [`CNI_STATUS_KUBE_PROBE_TIMEOUT`] so a stuck API cannot head-of-line block
/// the serial CNI work loop beyond that window. Failure reasons are sanitized
/// constants — never raw Kubernetes errors, URLs, tokens, or node/namespace
/// names — for the RPC boundary.
async fn probe_kube_add_dependency_ready(
    kube_client: &Client,
    node_name: &str,
) -> Result<(), String> {
    let pods: Api<Pod> = Api::all(kube_client.clone());
    // Field selector matches the watcher scope; limit keeps the probe cheap.
    let list_params = ListParams::default()
        .fields(&format!("spec.nodeName={node_name}"))
        .limit(1);
    match tokio::time::timeout(CNI_STATUS_KUBE_PROBE_TIMEOUT, pods.list(&list_params)).await {
        Ok(Ok(_list)) => Ok(()),
        Ok(Err(_error)) => {
            // The Kubernetes Status message and request URI are remote-controlled
            // metadata and may contain credentials or tenant identifiers. Keep
            // both the RPC response and local logs on a fixed, redacted reason.
            debug!(
                timeout_ms = CNI_STATUS_KUBE_PROBE_TIMEOUT.as_millis(),
                "CNI STATUS Kubernetes API readiness probe failed; dependency unavailable"
            );
            Err(CNI_STATUS_KUBE_UNAVAILABLE_REASON.to_string())
        }
        Err(_elapsed) => {
            debug!(
                timeout_ms = CNI_STATUS_KUBE_PROBE_TIMEOUT.as_millis(),
                "CNI STATUS Kubernetes API readiness probe timed out"
            );
            Err(CNI_STATUS_KUBE_TIMEOUT_REASON.to_string())
        }
    }
}

/// Test seam for CNI STATUS live Kubernetes ADD-dependency readiness (#3225).
pub(crate) async fn apply_cni_request_with_kube_metadata_for_test(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    config: &NodeAgentConfig,
    metrics: &NodeAgentMetrics,
    kube_client: &Client,
    request: &CniRpcRequest,
) -> (CniRpcResponse, Option<String>) {
    apply_cni_request_with_kube_metadata(backend, pod_states, config, metrics, kube_client, request)
        .await
}

/// External tests advance paused Tokio time against this exact STATUS probe budget.
pub(crate) const CNI_STATUS_KUBE_PROBE_TIMEOUT_FOR_TEST: Duration = CNI_STATUS_KUBE_PROBE_TIMEOUT;

fn apply_cni_add_from_pod(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    config: &NodeAgentConfig,
    metrics: &NodeAgentMetrics,
    request: &CniRpcRequest,
    pod: &Pod,
) -> (CniRpcResponse, Option<String>) {
    // Both refusals below fail closed (GHSA-7x6j-vmqm-xx2v): a `Rejected`
    // ADD is passed through by ferrum-cni, which would start the sandbox
    // without the node-agent having evaluated THIS pod's enrollment.
    let Some(api_uid) = pod_uid(pod) else {
        warn!(
            namespace = %crate::startup::sanitize_k8s_identifier(&request.pod_namespace),
            pod_name = %crate::startup::sanitize_k8s_identifier(&request.pod_name),
            "CNI ADD refused: the Kubernetes API pod has no metadata.uid; failing closed (kubelet retries the sandbox)"
        );
        return (
            CniRpcResponse::Error {
                reason: "Kubernetes API pod is missing metadata.uid; ADD fails closed until it can be evaluated"
                    .to_string(),
            },
            None,
        );
    };
    if let Some(request_uid) = request.pod_uid.as_deref()
        && request_uid != api_uid
    {
        warn!(
            namespace = %crate::startup::sanitize_k8s_identifier(&request.pod_namespace),
            pod_name = %crate::startup::sanitize_k8s_identifier(&request.pod_name),
            "CNI ADD refused: the CNI pod UID does not match the Kubernetes API pod UID; failing closed (kubelet retries the sandbox)"
        );
        return (
            CniRpcResponse::Error {
                reason: "CNI pod UID does not match Kubernetes API pod UID; ADD fails closed until the API view catches up"
                    .to_string(),
            },
            None,
        );
    }

    let labels: HashMap<String, String> = pod
        .metadata
        .labels
        .clone()
        .unwrap_or_default()
        .into_iter()
        .collect();
    let annotations: HashMap<String, String> = pod
        .metadata
        .annotations
        .clone()
        .unwrap_or_default()
        .into_iter()
        .collect();
    let pod_name = pod
        .metadata
        .name
        .as_deref()
        .unwrap_or(request.pod_name.as_str());
    let namespace = pod
        .metadata
        .namespace
        .as_deref()
        .unwrap_or(request.pod_namespace.as_str());
    let status = pod.status.as_ref();
    // Kubernetes publishes `status.podIP` only after ADD returns, so the
    // primary CNI's allocation carried on the request is what lets the pod's
    // dedicated host route resolve and enrollment land before kubelet starts
    // the pod. It is authoritative for this sandbox; status is the fallback.
    let pod_ip = if request.pod_ips.is_empty() {
        status.and_then(|status| status.pod_ip.as_deref())
    } else {
        None
    };
    let pod_source_ips =
        PodSourceIps::from_status(status).preferring_cni_allocation(&request.pod_ips);
    let host_network = pod_uses_host_network(pod);
    let node_probe_ports = pod_probe_ports_from_spec(pod.spec.as_ref());
    let inbound_redirect_ports = pod_inbound_redirect_ports_from_spec(pod.spec.as_ref());
    let service_account = pod
        .spec
        .as_ref()
        .and_then(|spec| spec.service_account_name.as_deref());
    let event = PodEvent {
        pod_uid: &api_uid,
        pod_name,
        namespace,
        service_account,
        labels: &labels,
        annotations: &annotations,
        pod_ip_str: pod_ip,
        pod_source_ips,
        node_probe_ports,
        inbound_redirect_ports,
        veth_iface_override: None,
        host_network,
    };
    handle_pod_added(backend, pod_states, config, metrics, &event);
    // Surface the UID that was actually inserted into `pod_states` (the
    // Kubernetes API `metadata.uid`, which may differ from — or be present when
    // the CRI omitted — `request.pod_uid`) so a CNI ADD during the watcher
    // Init/InitDone relist window marks the enrolled pod seen and survives the
    // stale sweep. `None` when enrollment did not land (e.g. attach failure).
    let enrolled_uid = if pod_states.contains_key(api_uid.as_str()) {
        Some(api_uid)
    } else {
        None
    };
    // An opted-in pod whose enrollment did not land (no dedicated host route
    // for its address, a missing cgroup, an attach or map failure, or a retry
    // still inside its backoff) must not start: acknowledging ADD here is the
    // capture gap GHSA-7x6j-vmqm-xx2v describes. kubelet retries the sandbox,
    // and every retry re-runs enrollment.
    let enrollment_required = pod_watcher::evaluate_enrollment(
        &labels,
        &annotations,
        namespace,
        &config.excluded_namespaces,
        host_network,
    ) == EnrollmentDecision::Enroll;
    if enrollment_required && enrolled_uid.is_none() {
        warn!(
            namespace = %crate::startup::sanitize_k8s_identifier(namespace),
            pod_name = %crate::startup::sanitize_k8s_identifier(pod_name),
            cni_addresses = request.pod_ips.len(),
            "CNI ADD refused: the pod is opted in to the mesh but capture enrollment did not complete; failing closed (kubelet retries the sandbox)"
        );
        return (
            CniRpcResponse::Error {
                reason: CNI_ADD_ENROLLMENT_INCOMPLETE_REASON.to_string(),
            },
            None,
        );
    }
    if let Some(uid) = enrolled_uid.as_deref()
        && let Some(ifname) = request.ifname.as_deref()
        && let Err(refusal) = remember_cni_owned_attachment(
            pod_states,
            uid,
            &request.network_name,
            &request.container_id,
            ifname,
        )
    {
        // Enrollment may have succeeded, but GC ownership was not durably
        // claimed. Fail closed so kubelet retries ADD rather than reporting
        // a false durable-ownership success.
        match &refusal {
            CniClaimRefusal::OverLimit { exceeded, .. } => warn!(
                namespace = %crate::startup::sanitize_k8s_identifier(namespace),
                pod_name = %crate::startup::sanitize_k8s_identifier(pod_name),
                entries = exceeded.entries,
                count = exceeded.count,
                limit = exceeded.limit,
                "CNI ADD refused: the pod exceeds a limit of the CNI ownership store; failing closed (every retry fails until the pod changes)"
            ),
            CniClaimRefusal::Other(reason) => warn!(
                namespace = %crate::startup::sanitize_k8s_identifier(namespace),
                pod_name = %crate::startup::sanitize_k8s_identifier(pod_name),
                reason = %crate::startup::sanitize_startup_cause(reason, &[]),
                "CNI ADD refused: attachment ownership was not recorded; failing closed (kubelet retries the sandbox)"
            ),
        }
        return (
            CniRpcResponse::Error {
                reason: refusal.to_string(),
            },
            enrolled_uid,
        );
    }
    (CniRpcResponse::Ok, enrolled_uid)
}

/// Pure-function core of [`process_cni_work_item`] so tests can drive
/// it without an `mpsc` round-trip.
pub fn apply_cni_request(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    config: &NodeAgentConfig,
    metrics: &NodeAgentMetrics,
    request: &CniRpcRequest,
) -> CniRpcResponse {
    if let Err(reason) = request.validate() {
        return CniRpcResponse::Error { reason };
    }
    let labels: HashMap<String, String> = HashMap::new();
    let annotations: HashMap<String, String> = HashMap::new();
    let event = node_agent_cni_server::pod_event_from_request(request, &labels, &annotations);
    match request.verb {
        RpcVerb::Add => {
            // ADD is decided only by `apply_cni_add_from_pod` over the pod's
            // Kubernetes metadata. Without labels/annotations nothing can say
            // whether the pod must be captured, and acknowledging (or
            // `Rejected`, which ferrum-cni passes through) would let an
            // opted-in pod start outside the mesh (GHSA-7x6j-vmqm-xx2v).
            CniRpcResponse::Error {
                reason: "CNI ADD requires the pod's Kubernetes metadata; a metadata-free ADD fails closed"
                    .to_string(),
            }
        }
        RpcVerb::Del => {
            if event.pod_uid.is_empty() {
                return CniRpcResponse::Rejected {
                    reason: "missing K8S_POD_UID in CNI args; kube-rs watcher will reconcile"
                        .to_string(),
                };
            }
            let Some(ifname) = request.ifname.as_deref() else {
                return CniRpcResponse::Error {
                    reason: "CNI DEL request is missing interface identity".to_string(),
                };
            };
            let claim_key = cni_owned_attachment_key(
                pod_states,
                &request.network_name,
                &request.container_id,
                ifname,
            );
            let Some(owned) = CNI_OWNED_ATTACHMENTS.get(&claim_key) else {
                if cni_owned_claims_for_pod(pod_states, event.pod_uid).is_empty() {
                    // Preserve pre-GC DEL behavior for watcher-enrolled pods
                    // and upgrades with no ownership claim. Once any claim is
                    // present, an unmatched DEL cannot tear down shared state.
                    handle_pod_removed(backend, pod_states, config, metrics, event.pod_uid);
                }
                return CniRpcResponse::Ok;
            };
            if owned.pod_uid != event.pod_uid {
                return CniRpcResponse::Error {
                    reason: "CNI DEL attachment is owned by another pod".to_string(),
                };
            }
            drop(owned);
            let other_claim_exists = cni_owned_claims_for_pod(pod_states, event.pod_uid)
                .iter()
                .any(|(key, _)| key != &claim_key);
            if other_claim_exists {
                return match forget_cni_owned_claims(pod_states, &[claim_key]) {
                    Ok(()) => CniRpcResponse::Ok,
                    Err(_) => CniRpcResponse::Error {
                        reason: "DEL could not persist the attachment ownership update; ownership retained for retry"
                            .to_string(),
                    },
                };
            }

            handle_pod_removed(backend, pod_states, config, metrics, event.pod_uid);
            // Partial cleanup retains ownership intentionally (GC retries). A
            // durable-state update failure after blockers clear also retains
            // ownership — that must not look like DEL success.
            let state_key = pod_state_key(pod_states, event.pod_uid);
            let blockers = pod_states.contains_key(event.pod_uid)
                || has_failed_pod_enrollment_attempt(&state_key)
                || has_pending_removal_blocking_failure(&state_key);
            if !blockers && !cni_owned_claims_for_pod(pod_states, event.pod_uid).is_empty() {
                return CniRpcResponse::Error {
                    reason: "del cleanup completed but durable CNI ownership update failed; ownership retained for retry"
                        .to_string(),
                };
            }
            CniRpcResponse::Ok
        }
        RpcVerb::Check => {
            if event.pod_uid.is_empty() {
                return CniRpcResponse::Rejected {
                    reason: "missing K8S_POD_UID in CNI args".to_string(),
                };
            }
            // CHECK is best-effort verification: report Ok when we have
            // a pod-state entry, Rejected otherwise. kubelet treats
            // Rejected as a hint that ADD needs replaying.
            let Some(ifname) = request.ifname.as_deref() else {
                return CniRpcResponse::Error {
                    reason: "CNI CHECK request is missing interface identity".to_string(),
                };
            };
            let claim_key = cni_owned_attachment_key(
                pod_states,
                &request.network_name,
                &request.container_id,
                ifname,
            );
            let claims = cni_owned_claims_for_pod(pod_states, event.pod_uid);
            let attachment_matches = match CNI_OWNED_ATTACHMENTS.get(&claim_key) {
                Some(owned) => owned.pod_uid == event.pod_uid,
                None => claims.is_empty(),
            };
            if attachment_matches && pod_states.contains_key(event.pod_uid) {
                CniRpcResponse::Ok
            } else {
                CniRpcResponse::Rejected {
                    reason: "pod not currently enrolled".to_string(),
                }
            }
        }
        RpcVerb::Status => {
            // Reaching this arm means validation passed. Production STATUS
            // additionally proves live Kubernetes ADD-dependency readiness in
            // `apply_cni_request_with_kube_metadata` (after the main-loop
            // initial-sync gate). This pure path carries no attachment work.
            // ADD must durably claim GC ownership for every enrolled
            // attachment and fails closed while the store refuses claims, so
            // STATUS cannot report ADD serviceable in that state (CNI 1.1).
            match cni_ownership_store_state().refusal() {
                Some(refusal) => CniRpcResponse::Error {
                    reason: format!(
                        "durable Ferrum CNI ownership state is {refusal}; ADD cannot record GC ownership"
                    ),
                },
                None => CniRpcResponse::Ok,
            }
        }
        RpcVerb::Gc => {
            // Re-validate on the node-agent side so a hostile or buggy CNI
            // binary cannot expand the GC surface past Ferrum's bounds.
            let valid = match ingest_valid_attachments(request.valid_attachments.clone()) {
                Ok(attachments) => attachments,
                Err(err) => {
                    return CniRpcResponse::Error {
                        reason: err.to_string(),
                    };
                }
            };
            apply_cni_gc(
                backend,
                pod_states,
                config,
                metrics,
                &request.network_name,
                &valid,
            )
        }
    }
}

async fn build_node_agent_kube_client() -> Result<kube::Client, anyhow::Error> {
    let config = match kube::Config::incluster() {
        Ok(config) => config,
        Err(in_cluster_err) => match crate::k8s_controller::infer_kube_config().await {
            Ok(config) => config,
            Err(infer_err) => {
                anyhow::bail!(
                    "Failed to build Kubernetes client for node_agent mode: \
                     incluster={in_cluster_err}; inferred={infer_err}"
                );
            }
        },
    };
    crate::k8s_controller::build_kube_client_from_config(config).map_err(anyhow::Error::msg)
}

fn pod_uid(pod: &Pod) -> Option<String> {
    pod.metadata.uid.clone()
}

/// Parse the `includeOutboundPorts` annotations from a pod's annotation map.
/// Returns `None` when the pod has no relevant annotation (the BPF gate
/// fail-opens on missing entries, so absent annotation => capture
/// everything). Returns `Err` only when the annotation is structurally
/// invalid (mixed wildcard / explicit, malformed token, out-of-range port);
/// callers downgrade this to a `warn!` and leave the pod un-narrowed,
/// matching the injector's "reject at admission time, then continue" policy
/// for malformed values.
fn parse_pod_include_outbound_ports(
    annotations: &HashMap<String, String>,
) -> Result<Option<IncludeOutboundPorts>, String> {
    let lookup = |key: &'static str| -> (&'static str, Option<&str>) {
        (key, annotations.get(key).map(String::as_str))
    };
    let result = include_outbound_ports_from_annotations([
        lookup(ISTIO_INCLUDE_OUTBOUND_PORTS_ANNOTATION),
        lookup(FERRUM_INCLUDE_OUTBOUND_PORTS_ANNOTATION),
    ])?;
    if result.is_absent() {
        Ok(None)
    } else {
        Ok(Some(result))
    }
}

/// Convert a parsed pod-level [`IncludeOutboundPorts`] into the BPF wire
/// shape. Emits a `warn!` when the explicit-port list overflows the BPF
/// map's per-entry cap; the shared constructor then captures all ports
/// instead of silently dropping any requested port. Earlier capture
/// exclusions still apply.
fn include_outbound_ports_to_policy(
    pod_uid: &str,
    include: &IncludeOutboundPorts,
) -> IncludePortsPolicy {
    if include.all_ports {
        return IncludePortsPolicy::all();
    }
    if include.ports.len() > INCLUDE_PORTS_MAX {
        warn!(
            pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
            requested = include.ports.len(),
            cap = INCLUDE_PORTS_MAX,
            "includeOutboundPorts annotation exceeds BPF map capacity; capturing all outbound ports subject to earlier exclusions"
        );
    }
    IncludePortsPolicy::explicit(&include.ports)
}

/// Outcome of writing (or attempting to write) a pod's parsed
/// `includeOutboundPorts` annotation into the BPF map.
///
/// Carries the cgroup ids the entry was written under — the pod cgroup inode
/// plus every descendant container-cgroup inode (`connect4`/`connect6` look up
/// `FERRUM_INCLUDE_PORTS` by the *leaf* cgroup, so the policy must live under
/// the whole subtree, not just the pod inode) — so removal can drop every entry
/// without re-statting the cgroup tree, and the [`IncludePortsPolicy`] actually
/// written, so the watcher can diff against this baseline on the next Modified
/// event and skip BPF map churn when the parsed value has not changed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AppliedIncludePorts {
    cgroup_ids: Vec<u64>,
    policy: IncludePortsPolicy,
}

/// Push the parsed per-pod include-port policy into the BPF map. Returns the
/// cgroup ids and policy we wrote so callers can stash both on
/// `PodAttachmentState`: the ids are the removal keys, the policy is the diff
/// baseline for mid-life Modified events. The policy is written under the pod
/// cgroup inode AND every descendant container-cgroup inode, because the
/// `connect4`/`connect6` gate keys `FERRUM_INCLUDE_PORTS` by
/// `bpf_get_current_cgroup_id()` (the container leaf cgroup) — writing only the
/// pod inode would never match the hook's key and the narrowing would silently
/// not engage. Returns `None` when there's nothing to write (no annotation,
/// malformed annotation, no readable cgroup inode, or every write failing) —
/// none of which should abort enrollment.
fn apply_include_outbound_ports(
    backend: &mut dyn EbpfBackend,
    pod_uid: &str,
    cgroup_path: &str,
    annotations: &HashMap<String, String>,
) -> Option<AppliedIncludePorts> {
    let include = match parse_pod_include_outbound_ports(annotations) {
        Ok(Some(include)) => include,
        Ok(None) => return None,
        Err(e) => {
            warn!(
                pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
                error = %crate::startup::sanitize_startup_scalar(&e),
                "Skipping includeOutboundPorts BPF narrowing; pod will capture all outbound ports"
            );
            return None;
        }
    };
    let cgroup_ids = cgroup::collect_cgroup_tree_inodes(std::path::Path::new(cgroup_path));
    if cgroup_ids.is_empty() {
        warn!(
            pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
            cgroup_path = %crate::startup::sanitize_startup_scalar(cgroup_path),
            "Could not read any cgroup inode for pod; includeOutboundPorts narrowing will not engage"
        );
        return None;
    }
    let policy = include_outbound_ports_to_policy(pod_uid, &include);
    let mut written = Vec::with_capacity(cgroup_ids.len());
    for cgroup_id in cgroup_ids {
        match backend.update_pod_include_ports(cgroup_id, &policy) {
            Ok(()) => written.push(cgroup_id),
            Err(e) => {
                warn!(
                    pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
                    cgroup_id,
                    error = %crate::startup::sanitize_startup_scalar(&e),
                    "Failed to write FERRUM_INCLUDE_PORTS for a pod cgroup inode; that cgroup's capture will not narrow"
                );
            }
        }
    }
    if written.is_empty() {
        warn!(
            pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
            "No FERRUM_INCLUDE_PORTS entries written for pod; capture will not narrow"
        );
        return None;
    }
    debug!(
        pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
        cgroup_ids = written.len(),
        all_ports = %crate::startup::sanitize_startup_scalar(policy.is_all_ports()),
        port_count = policy.port_count,
        "Wrote per-pod includeOutboundPorts entries across pod cgroup tree"
    );
    Some(AppliedIncludePorts {
        cgroup_ids: written,
        policy,
    })
}

/// Build the source workload identity for a pod and write it into the
/// `FERRUM_WORKLOAD_IDENTITY` map (GAP-1b) so the connect hooks can stamp
/// orig-dst records with it. The SPIFFE ID is
/// `spiffe://{trust_domain}/ns/{namespace}/sa/{service_account}`, matching the
/// CP-side format the node-waypoint resolver enrolls; the hash uses the same
/// `workload_spiffe_hash` algorithm as the resolver so the two agree.
///
/// The identity is written under the pod cgroup inode AND every descendant
/// container-cgroup inode (`cgroup::collect_cgroup_tree_inodes`). The connect
/// hooks look the identity up by `bpf_get_current_cgroup_id()`, which is the
/// *container* leaf cgroup — a child of the pod cgroup on every Kubernetes
/// cgroup driver — so writing only the pod inode would never match the hook's
/// key and resolution would silently fail closed in real pods.
///
/// Returns the cgroup inodes successfully written (the un-enrollment keys), or
/// an empty Vec on any total failure (bad pod UID, un-buildable SPIFFE ID, no
/// readable cgroup inode, or every BPF write failing). Best-effort: an empty
/// return logs and does not abort enrollment — the connect hooks then fall back
/// to the all-zero sentinel and node-waypoint resolution fails closed for that
/// pod, the same posture as before identity stamping existed.
fn apply_workload_identity(
    backend: &mut dyn EbpfBackend,
    config: &NodeAgentConfig,
    pod_uid: &str,
    namespace: &str,
    service_account: Option<&str>,
    cgroup_path: &str,
) -> Vec<u64> {
    let Some(identity) = build_workload_identity(
        pod_uid,
        namespace,
        service_account.unwrap_or("default"),
        &config.trust_domain,
    ) else {
        return Vec::new();
    };
    let cgroup_ids = cgroup::collect_cgroup_tree_inodes(std::path::Path::new(cgroup_path));
    if cgroup_ids.is_empty() {
        warn!(
            pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
            cgroup_path = %crate::startup::sanitize_startup_scalar(cgroup_path),
            "Could not read any cgroup inode for pod; node-waypoint identity resolution will \
             fail closed for traffic from this pod"
        );
        return Vec::new();
    }

    let mut written = Vec::with_capacity(cgroup_ids.len());
    for cgroup_id in cgroup_ids {
        match backend.update_workload_identity(cgroup_id, &identity) {
            Ok(()) => written.push(cgroup_id),
            Err(e) => {
                warn!(
                    pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
                    cgroup_id,
                    error = %crate::startup::sanitize_startup_scalar(&e),
                    "Failed to write FERRUM_WORKLOAD_IDENTITY for a pod cgroup inode; \
                     traffic from that cgroup will fail closed"
                );
            }
        }
    }
    if written.is_empty() {
        warn!(
            pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
            "No FERRUM_WORKLOAD_IDENTITY entries written for pod; node-waypoint identity \
             resolution will fail closed for traffic from this pod"
        );
    } else {
        debug!(
            pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
            cgroup_ids = written.len(),
            "Wrote source workload identity to FERRUM_WORKLOAD_IDENTITY across pod cgroup tree"
        );
    }
    written
}

fn cleanup_pre_enrollment_maps(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    metrics: &NodeAgentMetrics,
    pod_uid: &str,
    state: &PodAttachmentState,
) {
    cleanup_pre_enrollment_node_probe_ports(backend, pod_states, metrics, pod_uid, state);
    if let Some(ip) = state.pod_ip {
        remove_pre_enrollment_pod_ip_if_unowned(
            backend,
            pod_states,
            metrics,
            pod_uid,
            ip,
            "pre-enrollment cleanup",
        );
    }
    if let Some(ip) = state.pod_ip6 {
        remove_pre_enrollment_pod_ip6_if_unowned(
            backend,
            pod_states,
            metrics,
            pod_uid,
            ip,
            "pre-enrollment cleanup",
        );
    }
    for cgroup_id in &state.include_ports_cgroup_ids {
        if let Err(e) = backend.remove_pod_include_ports(*cgroup_id) {
            warn!(
                pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
                cgroup_id = *cgroup_id,
                error = %crate::startup::sanitize_startup_scalar(&e),
                "Failed to remove pre-enrollment includeOutboundPorts entry from BPF map"
            );
        }
    }
    for cgroup_id in &state.workload_identity_cgroup_ids {
        if let Err(e) = backend.remove_workload_identity(*cgroup_id) {
            warn!(
                pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
                cgroup_id = *cgroup_id,
                error = %crate::startup::sanitize_startup_scalar(&e),
                "Failed to remove pre-enrollment workload-identity entry from BPF map"
            );
        }
    }
}

fn cleanup_pre_enrollment_node_probe_ports(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    metrics: &NodeAgentMetrics,
    pod_uid: &str,
    state: &PodAttachmentState,
) {
    if state.node_probe_ports.is_empty() {
        return;
    }
    if let Some(ip) = state.pod_ip {
        for port in &state.node_probe_ports {
            remove_node_probe_port_if_unowned(
                backend,
                pod_states,
                metrics,
                NodeProbePortRemoval {
                    pod_uid,
                    ip: std::net::IpAddr::V4(ip),
                    port: *port,
                    reason: "pre-enrollment cleanup",
                    clear_recovered_state: false,
                },
            );
        }
    }
    if let Some(ip) = state.pod_ip6 {
        for port in &state.node_probe_ports {
            remove_node_probe_port_if_unowned(
                backend,
                pod_states,
                metrics,
                NodeProbePortRemoval {
                    pod_uid,
                    ip: std::net::IpAddr::V6(ip),
                    port: *port,
                    reason: "pre-enrollment cleanup",
                    clear_recovered_state: false,
                },
            );
        }
    }
}

#[derive(Debug)]
struct NodeProbePortApplyError {
    message: String,
    applied_ports: Vec<u16>,
}

fn remember_applied_node_probe_port(applied_ports: &mut Vec<u16>, port: u16) {
    if !applied_ports.contains(&port) {
        applied_ports.push(port);
    }
}

fn apply_node_probe_ports_collecting(
    backend: &mut dyn EbpfBackend,
    pod_uid: &str,
    state: &PodAttachmentState,
) -> Result<Vec<u16>, NodeProbePortApplyError> {
    let mut applied_ports = Vec::new();
    for port in &state.node_probe_ports {
        if let Some(ip) = state.pod_ip {
            if let Err(e) = backend.update_node_probe_port(ip, *port) {
                return Err(NodeProbePortApplyError {
                    message: format!("failed to write IPv4 node probe port {ip}:{port}: {e}"),
                    applied_ports,
                });
            }
            remember_applied_node_probe_port(&mut applied_ports, *port);
        }
        if let Some(ip) = state.pod_ip6 {
            if let Err(e) = backend.update_node_probe_port6(ip, *port) {
                return Err(NodeProbePortApplyError {
                    message: format!("failed to write IPv6 node probe port {ip}:{port}: {e}"),
                    applied_ports,
                });
            }
            remember_applied_node_probe_port(&mut applied_ports, *port);
        }
    }
    if !state.node_probe_ports.is_empty() {
        debug!(
            pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
            state.node_probe_ports = %crate::startup::sanitize_startup_scalar(format_args!("{:?}", state.node_probe_ports)),
            "Wrote node-source probe-port exemptions for enrolled pod"
        );
    }
    Ok(applied_ports)
}

fn apply_node_probe_ports(
    backend: &mut dyn EbpfBackend,
    pod_uid: &str,
    state: &PodAttachmentState,
) -> Result<(), String> {
    apply_node_probe_ports_collecting(backend, pod_uid, state)
        .map(|_| ())
        .map_err(|e| e.message)
}

fn cleanup_node_probe_ports(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    metrics: &NodeAgentMetrics,
    pod_uid: &str,
    state: &PodAttachmentState,
) {
    if state.node_probe_ports.is_empty() {
        return;
    }
    if let Some(ip) = state.pod_ip {
        for port in &state.node_probe_ports {
            remove_node_probe_port_if_unowned(
                backend,
                pod_states,
                metrics,
                NodeProbePortRemoval {
                    pod_uid,
                    ip: std::net::IpAddr::V4(ip),
                    port: *port,
                    reason: "pod cleanup",
                    clear_recovered_state: true,
                },
            );
        }
    }
    if let Some(ip) = state.pod_ip6 {
        for port in &state.node_probe_ports {
            remove_node_probe_port_if_unowned(
                backend,
                pod_states,
                metrics,
                NodeProbePortRemoval {
                    pod_uid,
                    ip: std::net::IpAddr::V6(ip),
                    port: *port,
                    reason: "pod cleanup",
                    clear_recovered_state: true,
                },
            );
        }
    }
}

struct NodeProbePortRemoval<'a> {
    pod_uid: &'a str,
    ip: std::net::IpAddr,
    port: u16,
    reason: &'static str,
    clear_recovered_state: bool,
}

fn remove_node_probe_port_if_unowned(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    metrics: &NodeAgentMetrics,
    removal: NodeProbePortRemoval<'_>,
) {
    let state_key = pod_state_key(pod_states, removal.pod_uid);
    let failure = CaptureFailureOp::NodeProbePortRemove {
        ip: removal.ip,
        port: removal.port,
    };
    if let Some(owner_pod_uid) =
        other_pod_owning_probe_port_addr(pod_states, removal.pod_uid, removal.ip, removal.port)
    {
        debug!(
            pod_uid = %crate::startup::sanitize_k8s_identifier(removal.pod_uid),
            owner_pod_uid = %crate::startup::sanitize_k8s_identifier(&owner_pod_uid),
            ip = %crate::startup::sanitize_k8s_identifier(removal.ip),
            port = %crate::startup::sanitize_startup_scalar(removal.port),
            removal_reason = removal.reason,
            "Skipping node probe-port map removal; key is owned by another tracked pod"
        );
        forget_capture_failure(&state_key, &failure);
        forget_pending_node_probe_port_remove_failures_for_key(
            pod_states,
            removal.ip,
            removal.port,
        );
        if removal.clear_recovered_state {
            clear_partial_capture_state_if_recovered(pod_states, metrics);
        }
        return;
    }

    let result = match removal.ip {
        std::net::IpAddr::V4(ip) => backend.remove_node_probe_port(ip, removal.port),
        std::net::IpAddr::V6(ip) => backend.remove_node_probe_port6(ip, removal.port),
    };
    if let Err(e) = result {
        warn!(
            pod_uid = %crate::startup::sanitize_k8s_identifier(removal.pod_uid),
            ip = %crate::startup::sanitize_k8s_identifier(removal.ip),
            port = %crate::startup::sanitize_startup_scalar(removal.port),
            error = %crate::startup::sanitize_startup_scalar(&e),
            removal_reason = removal.reason,
            "Failed to remove node probe-port entry from BPF map"
        );
        metrics.record_attach_error();
        remember_capture_failure(&state_key, failure);
        return;
    }

    forget_capture_failure(&state_key, &failure);
    if removal.clear_recovered_state {
        clear_partial_capture_state_if_recovered(pod_states, metrics);
    }
}

fn remove_node_probe_ports_for_ip(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    metrics: &NodeAgentMetrics,
    pod_uid: &str,
    ip: std::net::IpAddr,
    ports: &[u16],
    removal_reason: &'static str,
) {
    for port in ports {
        remove_node_probe_port_if_unowned(
            backend,
            pod_states,
            metrics,
            NodeProbePortRemoval {
                pod_uid,
                ip,
                port: *port,
                reason: removal_reason,
                clear_recovered_state: true,
            },
        );
    }
}

fn cleanup_partial_pod_enrollment(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    metrics: &NodeAgentMetrics,
    pod_uid: &str,
    state: &PodAttachmentState,
) {
    if let Err(e) = backend.detach_pod(pod_uid) {
        warn!(pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid), error = %crate::startup::sanitize_startup_scalar(&e), "Failed to clean up partially attached pod");
    }
    cleanup_pre_enrollment_maps(backend, pod_states, metrics, pod_uid, state);
}

fn build_workload_spiffe_id(
    namespace: &str,
    service_account: &str,
    trust_domain: &str,
) -> Option<crate::identity::SpiffeId> {
    // These typed SPIFFE validators Debug-quote supplied values; retain their
    // safe rejection reasons while withholding each scalar sibling separately.
    let trust_domain = match crate::identity::spiffe::TrustDomain::new(trust_domain) {
        Ok(td) => td,
        Err(e) => {
            warn!(trust_domain = %crate::startup::sanitize_startup_scalar(trust_domain), error = %crate::startup::sanitize_startup_cause(&e, &[]), "Cannot derive workload identity: invalid trust domain");
            return None;
        }
    };
    let path = format!("ns/{namespace}/sa/{service_account}");
    match crate::identity::spiffe::SpiffeId::from_parts(&trust_domain, &path) {
        Ok(id) => Some(id),
        Err(e) => {
            warn!(
                namespace = %crate::startup::sanitize_k8s_identifier(namespace),
                service_account = %crate::startup::sanitize_startup_scalar(service_account),
                error = %crate::startup::sanitize_startup_cause(&e, &[]),
                "Cannot derive workload identity: invalid SPIFFE components"
            );
            None
        }
    }
}

/// Construct the `WorkloadIdentity` for a pod from its UID and the derived
/// SPIFFE ID. Returns `None` when the pod UID is not a valid UUID or the
/// SPIFFE components are unusable.
fn build_workload_identity(
    pod_uid: &str,
    namespace: &str,
    service_account: &str,
    trust_domain: &str,
) -> Option<crate::ebpf::WorkloadIdentity> {
    let uid_bytes = match crate::modes::mesh::node_waypoint::parse_pod_uid(pod_uid) {
        Ok(bytes) => bytes,
        Err(e) => {
            warn!(pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid), error = %crate::startup::sanitize_startup_scalar(&e), "Cannot derive workload identity: invalid pod UID");
            return None;
        }
    };
    let spiffe_id = build_workload_spiffe_id(namespace, service_account, trust_domain)?;
    let hash = crate::modes::mesh::node_waypoint::workload_spiffe_hash(&spiffe_id);
    Some(crate::ebpf::WorkloadIdentity::new(uid_bytes, hash))
}

fn handle_kube_pod_applied(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    config: &NodeAgentConfig,
    metrics: &NodeAgentMetrics,
    pod: &Pod,
) -> Option<String> {
    let pod_uid = pod_uid(pod)?;
    let pod_name = pod.metadata.name.clone().unwrap_or_else(|| pod_uid.clone());
    let namespace = pod
        .metadata
        .namespace
        .clone()
        .unwrap_or_else(|| "default".to_string());
    let labels: HashMap<String, String> = pod
        .metadata
        .labels
        .clone()
        .unwrap_or_default()
        .into_iter()
        .collect();
    let annotations: HashMap<String, String> = pod
        .metadata
        .annotations
        .clone()
        .unwrap_or_default()
        .into_iter()
        .collect();
    let status = pod.status.as_ref();
    let pod_ip = status.and_then(|status| status.pod_ip.as_deref());
    let pod_source_ips = PodSourceIps::from_status(status);
    let node_probe_ports = pod_probe_ports_from_spec(pod.spec.as_ref());
    let inbound_redirect_ports = pod_inbound_redirect_ports_from_spec(pod.spec.as_ref());
    let service_account = pod
        .spec
        .as_ref()
        .and_then(|spec| spec.service_account_name.as_deref());
    let event = PodEvent {
        pod_uid: &pod_uid,
        pod_name: &pod_name,
        namespace: &namespace,
        service_account,
        labels: &labels,
        annotations: &annotations,
        pod_ip_str: pod_ip,
        pod_source_ips,
        node_probe_ports,
        inbound_redirect_ports,
        veth_iface_override: None,
        host_network: pod_uses_host_network(pod),
    };
    handle_pod_added(backend, pod_states, config, metrics, &event);
    Some(pod_uid)
}

/// Describes a pod event for enrollment processing.
pub struct PodEvent<'a> {
    pub pod_uid: &'a str,
    pub pod_name: &'a str,
    pub namespace: &'a str,
    /// Kubernetes `spec.serviceAccountName`. Used to derive the workload
    /// SPIFFE ID for the `FERRUM_WORKLOAD_IDENTITY` map (GAP-1b). `None` (or
    /// the kube default) maps to the `default` service account.
    pub service_account: Option<&'a str>,
    pub labels: &'a HashMap<String, String>,
    pub annotations: &'a HashMap<String, String>,
    pub pod_ip_str: Option<&'a str>,
    pub pod_source_ips: PodSourceIps,
    pub node_probe_ports: Vec<u16>,
    /// Declared inbound TCP application ports (`containerPorts`) that the
    /// NodeWaypoint relay may terminate on this pod's behalf. These scope the
    /// tc ingress redirect: only an exact `(pod address, port)` pair here is
    /// ever steered into the relay. Distinct from `node_probe_ports`, which
    /// grants kubelet a *direct* path that deliberately does NOT go through
    /// the relay.
    pub inbound_redirect_ports: Vec<u16>,
    /// Pre-resolved host-side veth interface name for this pod, bypassing
    /// the production resolver. Production always sets this to `None` and
    /// relies on the dedicated host-route lookup keyed by the pod address
    /// (`veth::discover_dedicated_veth_for_pod`); tests set it to a synthetic
    /// interface name (e.g., `"veth-mock"`) to satisfy the post-`65606d87`
    /// enrollment invariant that requires an inbound tc attach before the pod
    /// is considered enrolled, without needing a real pod route or a Linux
    /// kernel under test.
    pub veth_iface_override: Option<&'a str>,
    /// Kubernetes `spec.hostNetwork`. Host-network pods share the node's netns
    /// and are never enrolled for cgroup-keyed capture.
    pub host_network: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PodEnrollmentAttemptSignature {
    namespace: String,
    service_account: Option<String>,
    pod_ip: Option<std::net::Ipv4Addr>,
    pod_source_ips: PodSourceIps,
    node_probe_ports: Vec<u16>,
    cgroup_path: Option<String>,
    veth_iface: Option<String>,
    labels_fingerprint: u64,
    annotations_fingerprint: u64,
}

/// Owned snapshot of everything needed to rebuild a `PodEvent` and re-drive
/// `handle_pod_added` for a pod whose enrollment failed transiently. A failed
/// enrollment is suppressed for `POD_ENROLLMENT_RETRY_BACKOFF` to avoid the
/// per-Apply churn that issue #1733 fixed, but failed pods are NOT inserted
/// into `pod_states` (insertion only happens once `state.attached` is true), so
/// they cannot be reconciled from `pod_states`. Without an owned record, a
/// transient eBPF attach/map failure that lands *after* the cgroup and veth
/// resolved would become an indefinite capture gap whenever no further pod
/// event arrives for that pod. We keep this snapshot so the periodic retry loop
/// in `run_with_pod_stream` can rebuild the event and try again every ~30s until
/// it succeeds (or the pod is removed / no longer matches enrollment).
///
/// `veth_iface_override` is intentionally not captured: production always sets
/// it to `None` and relies on the live host-route resolver, so the rebuilt
/// `PodEvent` re-resolves the interface on each retry.
#[derive(Debug, Clone)]
struct RetryablePodEnrollment {
    pod_uid: String,
    pod_name: String,
    namespace: String,
    service_account: Option<String>,
    labels: HashMap<String, String>,
    annotations: HashMap<String, String>,
    pod_ip: Option<String>,
    pod_source_ips: PodSourceIps,
    node_probe_ports: Vec<u16>,
    inbound_redirect_ports: Vec<u16>,
    host_network: bool,
}

impl RetryablePodEnrollment {
    fn from_event(event: &PodEvent<'_>) -> Self {
        Self {
            pod_uid: event.pod_uid.to_string(),
            pod_name: event.pod_name.to_string(),
            namespace: event.namespace.to_string(),
            service_account: event.service_account.map(ToOwned::to_owned),
            labels: event.labels.clone(),
            annotations: event.annotations.clone(),
            pod_ip: event.pod_ip_str.map(ToOwned::to_owned),
            pod_source_ips: event.pod_source_ips,
            node_probe_ports: event.node_probe_ports.clone(),
            inbound_redirect_ports: event.inbound_redirect_ports.clone(),
            host_network: event.host_network,
        }
    }

    /// Reconstruct a borrowed `PodEvent` from this owned snapshot for replaying
    /// through `handle_pod_added`. The returned event borrows from `self`, so
    /// `self` must outlive the event.
    fn as_event(&self) -> PodEvent<'_> {
        PodEvent {
            pod_uid: &self.pod_uid,
            pod_name: &self.pod_name,
            namespace: &self.namespace,
            service_account: self.service_account.as_deref(),
            labels: &self.labels,
            annotations: &self.annotations,
            pod_ip_str: self.pod_ip.as_deref(),
            pod_source_ips: self.pod_source_ips,
            node_probe_ports: self.node_probe_ports.clone(),
            inbound_redirect_ports: self.inbound_redirect_ports.clone(),
            // Production always re-resolves the veth on retry (see struct docs).
            veth_iface_override: None,
            host_network: self.host_network,
        }
    }
}

#[derive(Debug, Clone)]
struct FailedPodEnrollmentAttempt {
    signature: PodEnrollmentAttemptSignature,
    last_attempt: Instant,
    /// Owned snapshot used to re-drive enrollment after the backoff window
    /// expires. `Some` for every real failure recorded by `handle_pod_added`;
    /// the periodic retry loop skips records that lack a snapshot.
    snapshot: Option<RetryablePodEnrollment>,
    /// Exact BPF keys that may have been written before enrollment failed.
    /// Removal cannot reconstruct cgroup inode keys after the sandbox dies, so
    /// retain the partial state until a genuine pod removal verifies cleanup.
    cleanup_state: Option<PodAttachmentState>,
}

/// Prefix shared by every `FAILED_POD_ENROLLMENT_ATTEMPTS` key belonging to a
/// given `pod_states`. The map is a process-global static; including the
/// `pod_states` pointer scopes records to the owning node-agent runtime so the
/// periodic retry loop never re-drives another runtime's (or, under `cargo
/// test`, another test's) pods.
fn pod_state_key_prefix(pod_states: &DashMap<String, PodAttachmentState>) -> String {
    format!("{:p}:", pod_states)
}

fn pod_state_key(pod_states: &DashMap<String, PodAttachmentState>, pod_uid: &str) -> String {
    format!("{}{pod_uid}", pod_state_key_prefix(pod_states))
}

/// Log a hostNetwork enrollment skip (issue #7818): one `WARN` per pod that
/// asked to be meshed (`ferrum.io/mesh` / `ferrum.io/inject` opt-in), for as
/// long as the pod exists; every repeat, and every hostNetwork pod that never
/// opted in (kube-proxy, CNI daemons, ...), at `debug!`.
fn log_host_network_enrollment_skip(
    state_key: &str,
    requested_enrollment: bool,
    pod_uid: &str,
    pod_name: &str,
    namespace: &str,
) {
    let first_for_pod = requested_enrollment
        && !HOST_NETWORK_SKIP_WARNED.contains_key(state_key)
        && HOST_NETWORK_SKIP_WARNED.len() < HOST_NETWORK_SKIP_WARNED_MAX
        && HOST_NETWORK_SKIP_WARNED
            .insert(state_key.to_string(), ())
            .is_none();
    if first_for_pod {
        warn!(
            pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
            pod_name = %crate::startup::sanitize_k8s_identifier(pod_name),
            namespace = %crate::startup::sanitize_k8s_identifier(namespace),
            "Node-agent skipping enrollment for pod with spec.hostNetwork=true: \
             the pod shares the node's network namespace, so cgroup-keyed capture \
             and per-pod veth tc attachment cannot be scoped safely; leaving the \
             pod uncaptured"
        );
    } else {
        debug!(
            pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
            pod_name = %crate::startup::sanitize_k8s_identifier(pod_name),
            namespace = %crate::startup::sanitize_k8s_identifier(namespace),
            requested_enrollment,
            "Node-agent skipping enrollment for pod with spec.hostNetwork=true"
        );
    }
}

/// Forget a deleted pod's hostNetwork skip `WARN` (issue #7818).
fn forget_host_network_enrollment_skip(state_key: &str) {
    HOST_NETWORK_SKIP_WARNED.remove(state_key);
}

fn durable_cleanup_snapshot_from_state(state: &PodAttachmentState) -> DurableCniCleanupSnapshot {
    DurableCniCleanupSnapshot {
        attached: state.attached,
        pod_ip: state.pod_ip,
        pod_ip6: state.pod_ip6,
        include_ports_cgroup_ids: state.include_ports_cgroup_ids.clone(),
        workload_identity_cgroup_ids: state.workload_identity_cgroup_ids.clone(),
        node_probe_ports: state.node_probe_ports.clone(),
        inbound_redirect_ports: state.inbound_redirect_ports.clone(),
    }
}

/// The record limit that keeps a cleanup snapshot out of the durable store.
///
/// In-memory ownership is not bounded, so this is `None` while durability is
/// disabled.
fn exceeded_durable_cleanup_limit(
    cleanup: &DurableCniCleanupSnapshot,
) -> Option<CniCleanupLimitExceeded> {
    cni_ownership_store_state().path()?;
    cleanup.exceeded_limit()
}

fn warn_cni_ownership_over_limit(state: &PodAttachmentState, exceeded: &CniCleanupLimitExceeded) {
    warn!(
        pod_uid = %crate::startup::sanitize_k8s_identifier(&state.pod_uid),
        pod_name = %crate::startup::sanitize_k8s_identifier(&state.pod_name),
        namespace = %crate::startup::sanitize_k8s_identifier(&state.namespace),
        entries = exceeded.entries,
        count = exceeded.count,
        limit = exceeded.limit,
        "Pod does not fit one durable CNI ownership record; its ownership is not updated"
    );
}

fn pod_attachment_state_from_cleanup(
    pod_uid: &str,
    cleanup: &DurableCniCleanupSnapshot,
) -> PodAttachmentState {
    PodAttachmentState {
        pod_uid: pod_uid.to_string(),
        // Name/namespace/cgroup/veth/policy are not consumed by the removal
        // path; keep placeholders so reconstructed teardown stays bounded.
        pod_name: String::new(),
        namespace: String::new(),
        pod_ip: cleanup.pod_ip,
        pod_ip6: cleanup.pod_ip6,
        cgroup_path: None,
        veth_iface: None,
        attached: cleanup.attached,
        include_ports_cgroup_ids: cleanup.include_ports_cgroup_ids.clone(),
        include_ports_policy: None,
        workload_identity_cgroup_ids: cleanup.workload_identity_cgroup_ids.clone(),
        node_probe_ports: cleanup.node_probe_ports.clone(),
        inbound_redirect_ports: cleanup.inbound_redirect_ports.clone(),
    }
}

fn cni_owned_attachment_key(
    pod_states: &DashMap<String, PodAttachmentState>,
    network_name: &str,
    container_id: &str,
    ifname: &str,
) -> String {
    format!(
        "{}{}:{network_name}{}:{container_id}{ifname}",
        pod_state_key_prefix(pod_states),
        network_name.len(),
        container_id.len(),
    )
}

fn cni_owned_claims_for_pod(
    pod_states: &DashMap<String, PodAttachmentState>,
    pod_uid: &str,
) -> Vec<(String, CniOwnedAttachment)> {
    let prefix = pod_state_key_prefix(pod_states);
    CNI_OWNED_ATTACHMENTS
        .iter()
        .filter_map(|entry| {
            if !entry.key().starts_with(&prefix) || entry.value().pod_uid != pod_uid {
                return None;
            }
            Some((entry.key().clone(), entry.value().clone()))
        })
        .collect()
}

/// Why [`remember_cni_owned_attachment`] refused a claim.
#[derive(Debug)]
enum CniClaimRefusal {
    /// The pod itself exceeds a limit of one durable record.
    OverLimit {
        /// Sanitized `<namespace>/<name>` of the pod.
        pod: String,
        exceeded: CniCleanupLimitExceeded,
    },
    Other(String),
}

impl From<String> for CniClaimRefusal {
    fn from(reason: String) -> Self {
        Self::Other(reason)
    }
}

impl std::fmt::Display for CniClaimRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OverLimit { pod, exceeded } => {
                write!(f, "refusing CNI ownership claim for {pod}: {exceeded}")
            }
            Self::Other(reason) => f.write_str(reason),
        }
    }
}

fn remember_cni_owned_attachment(
    pod_states: &DashMap<String, PodAttachmentState>,
    pod_uid: &str,
    network_name: &str,
    container_id: &str,
    ifname: &str,
) -> Result<(), CniClaimRefusal> {
    if pod_uid.is_empty()
        || !is_safe_cni_pod_uid(pod_uid)
        || !crate::cni::spec::is_safe_cni_network_name(network_name)
        || !is_safe_cni_container_id(container_id)
        || !is_safe_cni_ifname(ifname)
    {
        // Fail closed: never claim GC ownership for unsafe identity fields.
        return Err(
            "refusing CNI ownership claim for unsafe containerID, ifname, or pod UID"
                .to_string()
                .into(),
        );
    }
    if let Some(refusal) = cni_ownership_store_state().refusal() {
        return Err(format!(
            "refusing CNI ownership claim while durable ownership state is {refusal}"
        )
        .into());
    }
    let Some(state_entry) = pod_states.get(pod_uid) else {
        // Cleanup keys cannot be reconstructed after the sandbox dies; refuse
        // to claim ownership without a live attachment projection.
        return Err(
            "refusing CNI ownership claim without live pod attachment state for cleanup"
                .to_string()
                .into(),
        );
    };
    let cleanup = durable_cleanup_snapshot_from_state(state_entry.value());
    if let Some(exceeded) = exceeded_durable_cleanup_limit(&cleanup) {
        let namespace = crate::startup::sanitize_k8s_identifier(&state_entry.namespace);
        let pod_name = crate::startup::sanitize_k8s_identifier(&state_entry.pod_name);
        return Err(CniClaimRefusal::OverLimit {
            pod: format!("{namespace}/{pod_name}"),
            exceeded,
        });
    }
    drop(state_entry);

    let claim_key = cni_owned_attachment_key(pod_states, network_name, container_id, ifname);
    if let Some(existing) = CNI_OWNED_ATTACHMENTS.get(&claim_key)
        && existing.pod_uid != pod_uid
    {
        return Err(
            "refusing to replace a CNI attachment claim owned by another pod"
                .to_string()
                .into(),
        );
    }
    let owned = CniOwnedAttachment {
        network_name: network_name.to_string(),
        container_id: container_id.to_string(),
        ifname: ifname.to_string(),
        pod_uid: pod_uid.to_string(),
        cleanup,
    };
    let previous = CNI_OWNED_ATTACHMENTS.insert(claim_key.clone(), owned);
    if let Err(err) = persist_cni_owned_attachments_for(pod_states) {
        // Roll back the in-memory claim so ADD cannot report durable ownership
        // when persistence failed.
        if let Some(previous) = previous {
            CNI_OWNED_ATTACHMENTS.insert(claim_key, previous);
        } else {
            CNI_OWNED_ATTACHMENTS.remove(&claim_key);
        }
        return Err(err.into());
    }
    let state_key = pod_state_key(pod_states, pod_uid);
    forget_failed_pod_enrollment(&state_key);
    CNI_OWNERSHIP_OVER_LIMIT.remove(&state_key);
    Ok(())
}

/// Refresh the durable cleanup snapshot for a CNI-owned pod from live state.
///
/// Persistence happens before the in-memory projection changes. On failure the
/// prior snapshot remains authoritative and the caller records a retryable
/// enrollment failure that fences GC until a later pod event persists the
/// current cleanup projection.
///
/// A snapshot over a record limit is not a failure: the prior snapshot stays
/// authoritative, the pod joins [`CNI_OWNERSHIP_OVER_LIMIT`] and this returns
/// `Ok`. The pod leaves that set once a later refresh succeeds.
fn refresh_cni_owned_cleanup_snapshot(
    pod_states: &DashMap<String, PodAttachmentState>,
    pod_uid: &str,
) -> Result<(), String> {
    let state_key = pod_state_key(pod_states, pod_uid);
    let claims = cni_owned_claims_for_pod(pod_states, pod_uid);
    let Some(state_entry) = pod_states.get(pod_uid) else {
        CNI_OWNERSHIP_OVER_LIMIT.remove(&state_key);
        return Ok(());
    };
    let cleanup = durable_cleanup_snapshot_from_state(state_entry.value());
    if claims.is_empty() || claims.iter().all(|(_, owned)| owned.cleanup == cleanup) {
        CNI_OWNERSHIP_OVER_LIMIT.remove(&state_key);
        return Ok(());
    }
    if let Some(exceeded) = exceeded_durable_cleanup_limit(&cleanup) {
        // Log only the transition: every pod event and retry tick lands here.
        if CNI_OWNERSHIP_OVER_LIMIT.insert(state_key, ()).is_none() {
            warn_cni_ownership_over_limit(state_entry.value(), &exceeded);
        }
        return Ok(());
    }
    drop(state_entry);
    persist_cni_owned_attachments_for(pod_states)?;
    CNI_OWNERSHIP_OVER_LIMIT.remove(&state_key);
    Ok(())
}

/// Refresh the ownership of every pod in [`CNI_OWNERSHIP_OVER_LIMIT`] again.
///
/// Only the ownership store is written, never the pod registry, so a published
/// Ambient UDP registry proof stays valid.
fn retry_cni_ownership_over_limit(pod_states: &DashMap<String, PodAttachmentState>) {
    let key_prefix = pod_state_key_prefix(pod_states);
    // Collect first: the refresh mutates the set.
    let pod_uids: Vec<String> = CNI_OWNERSHIP_OVER_LIMIT
        .iter()
        .filter_map(|entry| entry.key().strip_prefix(&key_prefix).map(str::to_string))
        .collect();
    for pod_uid in pod_uids {
        refresh_or_fence_cni_ownership(pod_states, &pod_uid);
    }
}

/// Refresh the ownership of one pod. On a failed write the pod joins (or stays
/// in) [`CNI_OWNERSHIP_OVER_LIMIT`], so GC leaves it alone until a retry
/// succeeds.
fn refresh_or_fence_cni_ownership(pod_states: &DashMap<String, PodAttachmentState>, pod_uid: &str) {
    if let Err(error) = refresh_cni_owned_cleanup_snapshot(pod_states, pod_uid) {
        warn!(
            pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
            error = %crate::startup::sanitize_startup_scalar(&error),
            "Failed to persist refreshed CNI cleanup ownership; will retry"
        );
        CNI_OWNERSHIP_OVER_LIMIT.insert(pod_state_key(pod_states, pod_uid), ());
    }
}

fn durable_cni_ownership_records_for(
    pod_states: &DashMap<String, PodAttachmentState>,
) -> Vec<DurableCniOwnershipRecord> {
    let prefix = pod_state_key_prefix(pod_states);
    let durable = cni_ownership_store_state().path().is_some();
    let mut records = Vec::new();
    for entry in CNI_OWNED_ATTACHMENTS.iter() {
        if !entry.key().starts_with(&prefix) {
            continue;
        }
        let owned = entry.value();
        // Prefer live pod_states when present so mid-life IP/cgroup/port updates
        // are what crash recovery will tear down. A pod whose live snapshot is
        // over a record limit keeps its last committed snapshot.
        let cleanup = pod_states
            .get(&owned.pod_uid)
            .map(|state| durable_cleanup_snapshot_from_state(state.value()))
            .filter(|live| !durable || live.exceeded_limit().is_none())
            .unwrap_or_else(|| owned.cleanup.clone());
        records.push(DurableCniOwnershipRecord {
            network_name: owned.network_name.clone(),
            container_id: owned.container_id.clone(),
            ifname: owned.ifname.clone(),
            pod_uid: owned.pod_uid.clone(),
            cleanup,
        });
    }
    records.sort_by(|a, b| {
        (&a.network_name, &a.container_id, &a.ifname, &a.pod_uid).cmp(&(
            &b.network_name,
            &b.container_id,
            &b.ifname,
            &b.pod_uid,
        ))
    });
    records
}

fn persist_cni_owned_attachments_for(
    pod_states: &DashMap<String, PodAttachmentState>,
) -> Result<(), String> {
    let records = durable_cni_ownership_records_for(pod_states);
    persist_configured_cni_ownership(&records).map_err(|err| err.to_string())?;
    // The durable projection prefers current live pod state. Mirror exactly
    // what was committed back into every surviving in-memory claim so later
    // partial teardown cannot select an older sibling snapshot.
    for record in records {
        let claim_key = cni_owned_attachment_key(
            pod_states,
            &record.network_name,
            &record.container_id,
            &record.ifname,
        );
        if let Some(mut owned) = CNI_OWNED_ATTACHMENTS.get_mut(&claim_key)
            && owned.pod_uid == record.pod_uid
        {
            owned.cleanup = record.cleanup;
        }
    }
    Ok(())
}

/// Rehydrate Ferrum CNI ownership for this `pod_states` generation from the
/// configured durable store. Foreign-generation in-memory keys are left alone.
/// Malformed durable state fails closed: no records are installed and GC must
/// refuse to act.
///
/// A pod enrolled while the store could not be read had no claim to refresh, so
/// every restored pod that is live is refreshed here, before GC can use a claim.
fn rehydrate_cni_owned_attachments(
    pod_states: &DashMap<String, PodAttachmentState>,
) -> Result<(), String> {
    let records = match load_configured_cni_ownership() {
        Ok(None) => return Ok(()),
        Ok(Some(records)) => records,
        // Callers log: startup once, and the transient retry only when the
        // store changes state, so a persistent failure is not logged per
        // CNI request.
        Err(err) => return Err(err.to_string()),
    };
    let prefix = pod_state_key_prefix(pod_states);
    // Drop only this generation's keys before installing durable records.
    let stale_keys: Vec<String> = CNI_OWNED_ATTACHMENTS
        .iter()
        .filter_map(|entry| {
            let key = entry.key();
            key.starts_with(&prefix).then(|| key.clone())
        })
        .collect();
    for key in stale_keys {
        CNI_OWNED_ATTACHMENTS.remove(&key);
    }
    let mut live_pod_uids = HashSet::new();
    for record in records {
        let claim_key = cni_owned_attachment_key(
            pod_states,
            &record.network_name,
            &record.container_id,
            &record.ifname,
        );
        if pod_states.contains_key(&record.pod_uid) {
            live_pod_uids.insert(record.pod_uid.clone());
        }
        CNI_OWNED_ATTACHMENTS.insert(
            claim_key,
            CniOwnedAttachment {
                network_name: record.network_name,
                container_id: record.container_id,
                ifname: record.ifname,
                pod_uid: record.pod_uid,
                cleanup: record.cleanup,
            },
        );
    }
    // Only after every claim is installed: one refresh writes the whole store.
    for pod_uid in &live_pod_uids {
        refresh_or_fence_cni_ownership(pod_states, pod_uid);
    }
    Ok(())
}

fn cni_owned_cleanup_state_for(
    pod_states: &DashMap<String, PodAttachmentState>,
    pod_uid: &str,
) -> Option<PodAttachmentState> {
    let (_, owned) = cni_owned_claims_for_pod(pod_states, pod_uid)
        .into_iter()
        .next()?;
    Some(pod_attachment_state_from_cleanup(pod_uid, &owned.cleanup))
}

fn forget_cni_owned_claims(
    pod_states: &DashMap<String, PodAttachmentState>,
    claim_keys: &[String],
) -> Result<(), String> {
    let mut removed = Vec::new();
    for claim_key in claim_keys {
        if let Some((key, owned)) = CNI_OWNED_ATTACHMENTS.remove(claim_key) {
            removed.push((key, owned));
        }
    }
    if let Err(err) = persist_cni_owned_attachments_for(pod_states) {
        for (key, owned) in removed {
            CNI_OWNED_ATTACHMENTS.insert(key, owned);
        }
        return Err(err);
    }
    Ok(())
}

/// Drop every Ferrum CNI claim for a pod only after removal-blocking cleanup is
/// complete. Retains ownership across partial teardown failures so GC and the
/// pending-removal retry loop can redrive stale candidates.
///
/// Returns `Ok(true)` when ownership was cleared (including already-absent),
/// `Ok(false)` when blockers still require retention, and `Err` when durable
/// persistence failed after an in-memory clear (ownership is restored for retry).
fn forget_cni_owned_attachments_if_removal_complete(
    pod_states: &DashMap<String, PodAttachmentState>,
    pod_uid: &str,
) -> Result<bool, String> {
    if pod_states.contains_key(pod_uid) {
        return Ok(false);
    }
    let state_key = pod_state_key(pod_states, pod_uid);
    if has_failed_pod_enrollment_attempt(&state_key)
        || has_pending_removal_blocking_failure(&state_key)
    {
        return Ok(false);
    }
    let claim_keys = cni_owned_claims_for_pod(pod_states, pod_uid)
        .into_iter()
        .map(|(key, _)| key)
        .collect::<Vec<_>>();
    if claim_keys.is_empty() {
        return Ok(true);
    }
    forget_cni_owned_claims(pod_states, &claim_keys)?;
    Ok(true)
}

/// Reconcile Ferrum-owned CNI attachments against the runtime's valid set.
///
/// Fail-closed ownership rules:
/// - Only entries in [`CNI_OWNED_ATTACHMENTS`] scoped to this `pod_states`
///   generation are candidates for removal.
/// - Watcher-only enrollments (no CNI ownership record) are never touched.
/// - Attachments still present in `valid` are preserved.
/// - Partial BPF cleanup failures are reported after continuing through the
///   full candidate set (CNI SPEC: remove as much as possible, then error).
/// - Rejected durable ownership state fails closed without sweeping.
fn apply_cni_gc(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    config: &NodeAgentConfig,
    metrics: &NodeAgentMetrics,
    network_name: &str,
    valid_attachments: &[CniValidAttachment],
) -> CniRpcResponse {
    if let Some(refusal) = cni_ownership_store_state().refusal() {
        return CniRpcResponse::Error {
            reason: format!("gc refused because durable Ferrum CNI ownership state is {refusal}"),
        };
    }

    let valid: HashSet<(String, String)> = valid_attachments
        .iter()
        .map(|a| (a.container_id.clone(), a.ifname.clone()))
        .collect();
    let prefix = pod_state_key_prefix(pod_states);
    let mut stale_claims_by_uid: HashMap<String, Vec<String>> = HashMap::new();
    for entry in CNI_OWNED_ATTACHMENTS.iter() {
        if !entry.key().starts_with(&prefix) {
            // Another node-agent runtime / test harness owns this key.
            continue;
        }
        let owned = entry.value();
        if owned.network_name != network_name {
            continue;
        }
        if !valid.contains(&(owned.container_id.clone(), owned.ifname.clone())) {
            stale_claims_by_uid
                .entry(owned.pod_uid.clone())
                .or_default()
                .push(entry.key().clone());
        }
    }

    let mut incomplete = 0usize;
    let mut teardown_uids = Vec::new();
    for (pod_uid, stale_claim_keys) in &stale_claims_by_uid {
        let state_key = pod_state_key(pod_states, pod_uid);
        if has_failed_pod_enrollment_attempt(&state_key)
            || CNI_OWNERSHIP_OVER_LIMIT.contains_key(&state_key)
        {
            // This UID's refresh/replacement evidence is unresolved, so its
            // persisted cleanup snapshot cannot yet authorize teardown. Fence
            // only the affected UID and continue removing independent stale
            // attachments as required by the CNI GC contract.
            incomplete += stale_claim_keys.len();
            continue;
        }
        let all_claims = cni_owned_claims_for_pod(pod_states, pod_uid);
        let stale_set = stale_claim_keys
            .iter()
            .map(String::as_str)
            .collect::<HashSet<_>>();
        if all_claims
            .iter()
            .any(|(claim_key, _)| !stale_set.contains(claim_key.as_str()))
        {
            // Another valid or differently-scoped Ferrum claim still shares
            // this pod's capture state. Retire only the stale claim(s).
            if forget_cni_owned_claims(pod_states, stale_claim_keys).is_err() {
                incomplete += stale_claim_keys.len();
            }
            continue;
        }
        teardown_uids.push(pod_uid.clone());
    }

    for pod_uid in &teardown_uids {
        // Drive removal for every stale Ferrum-owned UID. After a process
        // restart, ownership may be rehydrated without a live `pod_states`
        // entry; `handle_pod_removed` reconstructs teardown from the durable
        // cleanup snapshot and retains ownership while removal blockers remain.
        handle_pod_removed(backend, pod_states, config, metrics, pod_uid);
    }
    retry_pending_pod_detaches(backend, pod_states, config, metrics);
    retry_pending_pod_ip_removals(backend, pod_states, config, metrics);
    retry_pending_node_probe_port_removals(backend, pod_states, config, metrics);
    retry_pending_cgroup_map_removals(backend, pod_states, config, metrics);

    for pod_uid in &teardown_uids {
        let state_key = pod_state_key(pod_states, pod_uid);
        if pod_states.contains_key(pod_uid)
            || has_failed_pod_enrollment_attempt(&state_key)
            || has_pending_removal_blocking_failure(&state_key)
        {
            incomplete += 1;
            continue;
        }
        match forget_cni_owned_attachments_if_removal_complete(pod_states, pod_uid) {
            Ok(true) => {}
            Ok(false) => incomplete += 1,
            Err(_) => incomplete += 1,
        }
    }

    if incomplete > 0 {
        CniRpcResponse::Error {
            reason: format!(
                "gc could not complete cleanup for {incomplete} stale Ferrum-owned attachment(s); ownership retained for retry"
            ),
        }
    } else {
        CniRpcResponse::Ok
    }
}

/// Record (idempotently) a pending capture failure for one pod-state identity.
///
/// Callers must not hold a guard on `PENDING_CAPTURE_FAILURES` while calling
/// any of these transition helpers.
fn remember_capture_failure(state_key: &str, op: CaptureFailureOp) {
    PENDING_CAPTURE_FAILURES
        .entry(state_key.to_string())
        .or_default()
        .insert(op);
}

/// Drop every pending record of `state_key` that `matches` selects, removing
/// the per-pod entry once it is empty. Returns how many records were dropped.
fn forget_capture_failures_matching(
    state_key: &str,
    mut matches: impl FnMut(&CaptureFailureOp) -> bool,
) -> usize {
    let removed = match PENDING_CAPTURE_FAILURES.get_mut(state_key) {
        Some(mut record) => {
            let before = record.len();
            record.retain(|op| !matches(op));
            before - record.len()
        }
        None => return 0,
    };
    PENDING_CAPTURE_FAILURES.remove_if(state_key, |_, record| record.is_empty());
    removed
}

/// Drop one exact pending record. Returns whether it was present.
fn forget_capture_failure(state_key: &str, op: &CaptureFailureOp) -> bool {
    forget_capture_failures_matching(state_key, |pending| pending == op) > 0
}

/// Whether one exact pending record is present for `state_key`.
fn has_capture_failure(state_key: &str, op: &CaptureFailureOp) -> bool {
    PENDING_CAPTURE_FAILURES
        .get(state_key)
        .is_some_and(|record| record.contains(op))
}

/// Drop every LIVE-pod record of a pod that is being removed (#7025): any
/// operation that is not a removal blocker describes desired state of a pod
/// that no longer exists, so leaving it would keep `has_pending_capture_failures`
/// true (and the node `PARTIALLY_ATTACHED`) forever. Removal blockers stay:
/// they are the durable teardown retry queue and are re-evaluated by teardown
/// and the periodic retries.
fn forget_live_pod_capture_failures(state_key: &str) -> usize {
    forget_capture_failures_matching(state_key, |op| !op.blocks_removal())
}

/// Collect every pending record in this `pod_states` scope that `select` maps
/// to `Some`, as `(state_key, pod_uid, selected)`. The map guard is released
/// before returning, so callers may freely remember/forget while iterating.
fn pending_capture_failures_in_scope<T>(
    pod_states: &DashMap<String, PodAttachmentState>,
    mut select: impl FnMut(&CaptureFailureOp) -> Option<T>,
) -> Vec<(String, String, T)> {
    if PENDING_CAPTURE_FAILURES.is_empty() {
        return Vec::new();
    }

    let key_prefix = pod_state_key_prefix(pod_states);
    let mut pending = Vec::new();
    for entry in PENDING_CAPTURE_FAILURES.iter() {
        let Some(pod_uid) = entry.key().strip_prefix(key_prefix.as_str()) else {
            continue;
        };
        for op in entry.value() {
            if let Some(selected) = select(op) {
                pending.push((entry.key().clone(), pod_uid.to_string(), selected));
            }
        }
    }
    pending
}

fn normalized_node_probe_ports(ports: &[u16]) -> Vec<u16> {
    let mut ports = ports.to_vec();
    ports.sort_unstable();
    ports.dedup();
    ports
}

fn forget_pending_node_probe_port_remove_failures_for_key(
    pod_states: &DashMap<String, PodAttachmentState>,
    ip: std::net::IpAddr,
    port: u16,
) -> usize {
    let target = CaptureFailureOp::NodeProbePortRemove { ip, port };
    let state_keys: Vec<String> =
        pending_capture_failures_in_scope(pod_states, |op| (op == &target).then_some(()))
            .into_iter()
            .map(|(state_key, _, ())| state_key)
            .collect();
    let mut removed = 0;
    for state_key in state_keys {
        if forget_capture_failure(&state_key, &target) {
            removed += 1;
        }
    }
    removed
}

fn forget_pending_node_probe_port_update_failures_for_state(state_key: &str) -> usize {
    forget_capture_failures_matching(state_key, |op| {
        matches!(op, CaptureFailureOp::NodeProbePortUpdate { .. })
    })
}

fn forget_pending_pod_ip_remove_failures_for_ip(
    pod_states: &DashMap<String, PodAttachmentState>,
    ip: impl Into<std::net::IpAddr>,
) -> usize {
    let target = CaptureFailureOp::PodIpRemove(ip.into());
    let state_keys: Vec<String> =
        pending_capture_failures_in_scope(pod_states, |op| (op == &target).then_some(()))
            .into_iter()
            .map(|(state_key, _, ())| state_key)
            .collect();
    let mut removed = 0;
    for state_key in state_keys {
        if forget_capture_failure(&state_key, &target) {
            removed += 1;
        }
    }
    removed
}

#[cfg(test)]
fn forget_pending_capture_failures_for_pod(state_key: &str) {
    forget_capture_failures_matching(state_key, |_| true);
}

fn map_fingerprint(map: &HashMap<String, String>) -> u64 {
    let mut entries: Vec<_> = map.iter().collect();
    entries.sort_unstable_by_key(|(left_key, _)| *left_key);
    let mut hasher = DefaultHasher::new();
    for (key, value) in entries {
        key.hash(&mut hasher);
        value.hash(&mut hasher);
    }
    hasher.finish()
}

fn pod_enrollment_attempt_signature(
    event: &PodEvent<'_>,
    pod_ip: Option<std::net::Ipv4Addr>,
    cgroup_path: &Option<String>,
    veth_iface: &Option<String>,
) -> PodEnrollmentAttemptSignature {
    PodEnrollmentAttemptSignature {
        namespace: event.namespace.to_string(),
        service_account: event.service_account.map(ToOwned::to_owned),
        pod_ip,
        pod_source_ips: event.pod_source_ips,
        node_probe_ports: event.node_probe_ports.clone(),
        cgroup_path: cgroup_path.clone(),
        veth_iface: veth_iface.clone(),
        labels_fingerprint: map_fingerprint(event.labels),
        annotations_fingerprint: map_fingerprint(event.annotations),
    }
}

fn recently_failed_pod_enrollment(
    state_key: &str,
    signature: &PodEnrollmentAttemptSignature,
) -> bool {
    let Some(previous) = FAILED_POD_ENROLLMENT_ATTEMPTS.get(state_key) else {
        return false;
    };
    if &previous.value().signature != signature {
        return false;
    }
    if previous.last_attempt.elapsed() >= POD_ENROLLMENT_RETRY_BACKOFF {
        drop(previous);
        FAILED_POD_ENROLLMENT_ATTEMPTS.remove(state_key);
        return false;
    }
    true
}

#[cfg(test)]
fn remember_failed_pod_enrollment(
    state_key: &str,
    signature: PodEnrollmentAttemptSignature,
    snapshot: RetryablePodEnrollment,
) {
    let prior_cleanup_state = FAILED_POD_ENROLLMENT_ATTEMPTS
        .get(state_key)
        .and_then(|attempt| attempt.cleanup_state.clone());
    remember_failed_pod_enrollment_preserving_cleanup(
        state_key,
        signature,
        snapshot,
        prior_cleanup_state.as_ref(),
    );
}

fn remember_failed_pod_enrollment_preserving_cleanup(
    state_key: &str,
    signature: PodEnrollmentAttemptSignature,
    snapshot: RetryablePodEnrollment,
    prior_cleanup_state: Option<&PodAttachmentState>,
) {
    FAILED_POD_ENROLLMENT_ATTEMPTS.insert(
        state_key.to_string(),
        FailedPodEnrollmentAttempt {
            signature,
            last_attempt: Instant::now(),
            snapshot: Some(snapshot),
            cleanup_state: prior_cleanup_state.cloned(),
        },
    );
}

#[cfg(test)]
fn remember_failed_pod_enrollment_with_cleanup_state(
    state_key: &str,
    signature: PodEnrollmentAttemptSignature,
    snapshot: RetryablePodEnrollment,
    cleanup_state: &PodAttachmentState,
) {
    let prior_cleanup_state = FAILED_POD_ENROLLMENT_ATTEMPTS
        .get(state_key)
        .and_then(|attempt| attempt.cleanup_state.clone());
    remember_failed_pod_enrollment_with_merged_cleanup_state(
        state_key,
        signature,
        snapshot,
        prior_cleanup_state.as_ref(),
        cleanup_state,
    );
}

fn extend_unique_cgroup_ids(target: &mut Vec<u64>, source: &[u64]) {
    for cgroup_id in source {
        if !target.contains(cgroup_id) {
            target.push(*cgroup_id);
        }
    }
}

fn merge_failed_enrollment_cleanup_state(
    prior: Option<&PodAttachmentState>,
    current: &PodAttachmentState,
) -> PodAttachmentState {
    let Some(prior) = prior else {
        return current.clone();
    };
    let mut merged = current.clone();
    extend_unique_cgroup_ids(
        &mut merged.include_ports_cgroup_ids,
        &prior.include_ports_cgroup_ids,
    );
    extend_unique_cgroup_ids(
        &mut merged.workload_identity_cgroup_ids,
        &prior.workload_identity_cgroup_ids,
    );
    for port in &prior.node_probe_ports {
        if !merged.node_probe_ports.contains(port) {
            merged.node_probe_ports.push(*port);
        }
    }
    // Union the redirect scope the same way: a prior partial attempt may have
    // installed inbound-redirect entries this attempt's spec no longer declares,
    // and dropping them from the cleanup baseline would leave those
    // `(pod address, port)` pairs permanently redirect-eligible.
    for port in &prior.inbound_redirect_ports {
        if !merged.inbound_redirect_ports.contains(port) {
            merged.inbound_redirect_ports.push(*port);
        }
    }
    merged.pod_ip = merged.pod_ip.or(prior.pod_ip);
    merged.pod_ip6 = merged.pod_ip6.or(prior.pod_ip6);
    if merged.cgroup_path.is_none() {
        merged.cgroup_path.clone_from(&prior.cgroup_path);
    }
    if merged.veth_iface.is_none() {
        merged.veth_iface.clone_from(&prior.veth_iface);
    }
    if merged.include_ports_policy.is_none() {
        merged.include_ports_policy = prior.include_ports_policy;
    }
    merged.attached |= prior.attached;
    merged
}

fn remember_failed_pod_enrollment_with_merged_cleanup_state(
    state_key: &str,
    signature: PodEnrollmentAttemptSignature,
    snapshot: RetryablePodEnrollment,
    prior_cleanup_state: Option<&PodAttachmentState>,
    cleanup_state: &PodAttachmentState,
) {
    FAILED_POD_ENROLLMENT_ATTEMPTS.insert(
        state_key.to_string(),
        FailedPodEnrollmentAttempt {
            signature,
            last_attempt: Instant::now(),
            snapshot: Some(snapshot),
            cleanup_state: Some(merge_failed_enrollment_cleanup_state(
                prior_cleanup_state,
                cleanup_state,
            )),
        },
    );
}

fn forget_failed_pod_enrollment(state_key: &str) {
    FAILED_POD_ENROLLMENT_ATTEMPTS.remove(state_key);
}

fn has_failed_pod_enrollment_attempt(state_key: &str) -> bool {
    FAILED_POD_ENROLLMENT_ATTEMPTS.contains_key(state_key)
}

/// Re-drive enrollment for every pod that failed transiently and whose backoff
/// window has elapsed.
///
/// Failed enrollments are remembered in `FAILED_POD_ENROLLMENT_ATTEMPTS` and
/// suppressed for `POD_ENROLLMENT_RETRY_BACKOFF` so we don't churn on every
/// Apply (issue #1733). But failed pods are never inserted into `pod_states`
/// (insertion only happens once `state.attached` is true), so nothing
/// reconciles them from `pod_states`. Before this loop, a transient eBPF
/// attach/map failure that struck *after* the cgroup and veth resolved became
/// an indefinite capture gap if no further pod/CNI event arrived for that pod.
///
/// This helper closes that gap. It collects the eligible `(state_key,
/// snapshot)` pairs *first* (an owned `Vec`) so we never mutate
/// `FAILED_POD_ENROLLMENT_ATTEMPTS` while iterating it, then replays each
/// snapshot through the backoff-bypassing entry point. That entry point captures
/// retained cleanup evidence before removing the stale attempt, so a repeated
/// pre-mutation failure cannot erase keys written by an earlier partial attempt.
/// On repeated failure it re-remembers with a fresh `last_attempt`, so the pod
/// keeps retrying roughly every `POD_ENROLLMENT_RETRY_BACKOFF` until it enrolls,
/// is removed, or no longer matches enrollment criteria — strictly
/// better-bounded than the pre-#1733 every-Apply churn.
///
/// `force` bypasses the elapsed-time gate; production passes `false`. Tests pass
/// `true` to exercise the replay deterministically without real sleeps (the
/// 30-second window is otherwise unreachable without wall-clock time).
fn retry_backed_off_pod_enrollments(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    config: &NodeAgentConfig,
    metrics: &NodeAgentMetrics,
    force: bool,
) {
    if FAILED_POD_ENROLLMENT_ATTEMPTS.is_empty() {
        return;
    }

    // Only re-drive records owned by *this* `pod_states`. The map is a global
    // static, so without scoping a node-agent runtime (or a sibling test) would
    // replay another runtime's pods against the wrong state map.
    let key_prefix = pod_state_key_prefix(pod_states);

    // Collect (state_key, snapshot) first so we never hold DashMap shard guards
    // across the replay (which itself mutates FAILED_POD_ENROLLMENT_ATTEMPTS via
    // handle_pod_added). `force` bypasses the elapsed gate for tests.
    let due: Vec<(String, RetryablePodEnrollment)> = FAILED_POD_ENROLLMENT_ATTEMPTS
        .iter()
        .filter(|entry| entry.key().starts_with(&key_prefix))
        .filter(|entry| {
            force || entry.value().last_attempt.elapsed() >= POD_ENROLLMENT_RETRY_BACKOFF
        })
        .filter_map(|entry| {
            entry
                .value()
                .snapshot
                .clone()
                .map(|snapshot| (entry.key().clone(), snapshot))
        })
        .collect();

    for (_state_key, snapshot) in due {
        let event = snapshot.as_event();
        debug!(
            pod_uid = %crate::startup::sanitize_k8s_identifier(event.pod_uid),
            pod_name = %crate::startup::sanitize_k8s_identifier(event.pod_name),
            namespace = %crate::startup::sanitize_k8s_identifier(event.namespace),
            "Re-driving backed-off pod enrollment after retry window"
        );
        handle_pod_added_after_backoff(backend, pod_states, config, metrics, &event);
    }
}

fn pending_pod_ip_removal_failures(
    pod_states: &DashMap<String, PodAttachmentState>,
) -> Vec<(String, String, std::net::IpAddr)> {
    pending_capture_failures_in_scope(pod_states, |op| match op {
        CaptureFailureOp::PodIpRemove(ip) => Some(*ip),
        _ => None,
    })
}

fn pending_pod_detach_failures(
    pod_states: &DashMap<String, PodAttachmentState>,
) -> Vec<(String, String)> {
    pending_capture_failures_in_scope(pod_states, |op| {
        matches!(op, CaptureFailureOp::PodDetach).then_some(())
    })
    .into_iter()
    .map(|(state_key, pod_uid, ())| (state_key, pod_uid))
    .collect()
}

fn pending_node_probe_port_removal_failures(
    pod_states: &DashMap<String, PodAttachmentState>,
) -> Vec<(String, String, (std::net::IpAddr, u16))> {
    pending_capture_failures_in_scope(pod_states, |op| match op {
        CaptureFailureOp::NodeProbePortRemove { ip, port } => Some((*ip, *port)),
        _ => None,
    })
}

/// Which cgroup-keyed map a pending cgroup removal targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CgroupMapRemoval {
    IncludePorts,
    WorkloadIdentity,
}

impl CgroupMapRemoval {
    fn failure(self, cgroup_id: u64) -> CaptureFailureOp {
        match self {
            Self::IncludePorts => CaptureFailureOp::IncludePortsRemove { cgroup_id },
            Self::WorkloadIdentity => CaptureFailureOp::WorkloadIdentityRemove { cgroup_id },
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::IncludePorts => "include_ports_remove",
            Self::WorkloadIdentity => "workload_identity_remove",
        }
    }
}

fn pending_cgroup_map_removal_failures(
    pod_states: &DashMap<String, PodAttachmentState>,
    removal: CgroupMapRemoval,
) -> Vec<(String, String, u64)> {
    pending_capture_failures_in_scope(pod_states, |op| match (removal, op) {
        (CgroupMapRemoval::IncludePorts, CaptureFailureOp::IncludePortsRemove { cgroup_id })
        | (
            CgroupMapRemoval::WorkloadIdentity,
            CaptureFailureOp::WorkloadIdentityRemove { cgroup_id },
        ) => Some(*cgroup_id),
        _ => None,
    })
}

fn pending_node_probe_port_update_failures(
    pod_states: &DashMap<String, PodAttachmentState>,
) -> Vec<(String, String, Vec<u16>)> {
    pending_capture_failures_in_scope(pod_states, |op| match op {
        CaptureFailureOp::NodeProbePortUpdate { desired_ports } => Some(desired_ports.clone()),
        _ => None,
    })
}

fn retry_pending_node_probe_port_updates(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    metrics: &NodeAgentMetrics,
) {
    let pending = pending_node_probe_port_update_failures(pod_states);
    if pending.is_empty() {
        return;
    }

    for (state_key, pod_uid, desired_ports) in pending {
        let failure = CaptureFailureOp::NodeProbePortUpdate {
            desired_ports: desired_ports.clone(),
        };
        if !has_capture_failure(&state_key, &failure) {
            continue;
        }
        let Some(mut state) = pod_states.get_mut(&pod_uid) else {
            forget_capture_failure(&state_key, &failure);
            debug!(
                pod_uid = %crate::startup::sanitize_k8s_identifier(&pod_uid),
                "Cleared pending node probe-port update because the pod is no longer tracked"
            );
            continue;
        };

        let previous_ports = state.node_probe_ports.clone();
        let mut desired_state = state.clone();
        desired_state.node_probe_ports = desired_ports.clone();
        match apply_node_probe_ports_collecting(backend, &pod_uid, &desired_state) {
            Ok(_) => {
                state.node_probe_ports = desired_ports.clone();
                let stale_ports: Vec<u16> = previous_ports
                    .iter()
                    .copied()
                    .filter(|port| !desired_ports.contains(port))
                    .collect();
                let pod_ip = state.pod_ip;
                let pod_ip6 = state.pod_ip6;
                drop(state);

                forget_capture_failure(&state_key, &failure);
                if let Some(ip) = pod_ip {
                    remove_node_probe_ports_for_ip(
                        backend,
                        pod_states,
                        metrics,
                        &pod_uid,
                        std::net::IpAddr::V4(ip),
                        &stale_ports,
                        "probe ports update retry",
                    );
                }
                if let Some(ip) = pod_ip6 {
                    remove_node_probe_ports_for_ip(
                        backend,
                        pod_states,
                        metrics,
                        &pod_uid,
                        std::net::IpAddr::V6(ip),
                        &stale_ports,
                        "probe ports update retry",
                    );
                }
                forget_pending_node_probe_port_update_failures_for_state(&state_key);
                debug!(
                    pod_uid = %crate::startup::sanitize_k8s_identifier(&pod_uid),
                    desired_ports = %crate::startup::sanitize_startup_scalar(format_args!("{:?}", desired_ports)),
                    "Recovered pending node probe-port map update failure"
                );
            }
            Err(e) => {
                for port in e.applied_ports {
                    remember_applied_node_probe_port(&mut state.node_probe_ports, port);
                }
                warn!(
                    pod_uid = %crate::startup::sanitize_k8s_identifier(&pod_uid),
                    error = %crate::startup::sanitize_startup_scalar(&e.message),
                    "Retrying pending node probe-port map update failed; keeping capture state degraded"
                );
            }
        }
    }

    clear_partial_capture_state_if_recovered(pod_states, metrics);
}

fn retry_pending_node_probe_port_removals(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    config: &NodeAgentConfig,
    metrics: &NodeAgentMetrics,
) {
    let pending = pending_node_probe_port_removal_failures(pod_states);
    if pending.is_empty() {
        return;
    }

    for (state_key, pod_uid, (ip, port)) in pending {
        let failure = CaptureFailureOp::NodeProbePortRemove { ip, port };
        if let Some(owner_pod_uid) = pod_owning_probe_port_addr(pod_states, ip, port) {
            forget_capture_failure(&state_key, &failure);
            debug!(
                owner_pod_uid = %crate::startup::sanitize_k8s_identifier(&owner_pod_uid),
                ip = %crate::startup::sanitize_k8s_identifier(ip),
                port = %crate::startup::sanitize_startup_scalar(port),
                "Cleared pending node probe-port removal because another tracked pod owns the key"
            );
            complete_removed_udp_close_handoff(pod_states, config, &state_key, &pod_uid);
            continue;
        }

        let result = match ip {
            std::net::IpAddr::V4(ip) => backend.remove_node_probe_port(ip, port),
            std::net::IpAddr::V6(ip) => backend.remove_node_probe_port6(ip, port),
        };
        match result {
            Ok(()) => {
                forget_capture_failure(&state_key, &failure);
                debug!(ip = %crate::startup::sanitize_k8s_identifier(ip), port = %crate::startup::sanitize_startup_scalar(port), "Recovered pending node probe-port map removal failure");
                complete_removed_udp_close_handoff(pod_states, config, &state_key, &pod_uid);
            }
            Err(e) => {
                warn!(
                    ip = %crate::startup::sanitize_k8s_identifier(ip),
                    port = %crate::startup::sanitize_startup_scalar(port),
                    error = %crate::startup::sanitize_startup_scalar(&e),
                    "Retrying pending node probe-port map removal failed; keeping capture state degraded"
                );
            }
        }
    }

    clear_partial_capture_state_if_recovered(pod_states, metrics);
}

fn retry_pending_cgroup_map_removals(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    config: &NodeAgentConfig,
    metrics: &NodeAgentMetrics,
) {
    for removal in [
        CgroupMapRemoval::IncludePorts,
        CgroupMapRemoval::WorkloadIdentity,
    ] {
        let operation = removal.as_str();
        for (state_key, pod_uid, cgroup_id) in
            pending_cgroup_map_removal_failures(pod_states, removal)
        {
            let failure = removal.failure(cgroup_id);
            let live_owner = pod_states.iter().find_map(|entry| {
                let owns_key = if removal == CgroupMapRemoval::IncludePorts {
                    entry.value().include_ports_cgroup_ids.contains(&cgroup_id)
                } else {
                    entry
                        .value()
                        .workload_identity_cgroup_ids
                        .contains(&cgroup_id)
                };
                owns_key.then(|| entry.key().clone())
            });
            if let Some(owner_pod_uid) = live_owner {
                forget_capture_failure(&state_key, &failure);
                debug!(
                    pod_uid = %crate::startup::sanitize_k8s_identifier(&pod_uid),
                    owner_pod_uid = %crate::startup::sanitize_k8s_identifier(&owner_pod_uid),
                    cgroup_id,
                    operation,
                    "Cleared stale cgroup map removal because a tracked pod owns the key"
                );
                complete_removed_udp_close_handoff(pod_states, config, &state_key, &pod_uid);
                continue;
            }
            let result = if removal == CgroupMapRemoval::IncludePorts {
                backend.remove_pod_include_ports(cgroup_id)
            } else {
                backend.remove_workload_identity(cgroup_id)
            };
            match result {
                Ok(()) => {
                    forget_capture_failure(&state_key, &failure);
                    debug!(
                        pod_uid = %crate::startup::sanitize_k8s_identifier(&pod_uid),
                        cgroup_id, operation, "Recovered pending cgroup map removal failure"
                    );
                    complete_removed_udp_close_handoff(pod_states, config, &state_key, &pod_uid);
                }
                Err(e) => {
                    warn!(
                        pod_uid = %crate::startup::sanitize_k8s_identifier(&pod_uid),
                        cgroup_id,
                        operation,
                        error = %crate::startup::sanitize_startup_scalar(&e),
                        "Retrying pending cgroup map removal failed; keeping capture state degraded"
                    );
                }
            }
        }
    }

    clear_partial_capture_state_if_recovered(pod_states, metrics);
}

fn retry_pending_pod_ip_removals(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    config: &NodeAgentConfig,
    metrics: &NodeAgentMetrics,
) {
    let pending = pending_pod_ip_removal_failures(pod_states);
    if pending.is_empty() {
        return;
    }

    for (state_key, pod_uid, ip) in pending {
        let failure = CaptureFailureOp::PodIpRemove(ip);
        if let Some(owner_pod_uid) = pod_owning_ip_addr(pod_states, ip) {
            forget_capture_failure(&state_key, &failure);
            debug!(
                owner_pod_uid = %crate::startup::sanitize_k8s_identifier(&owner_pod_uid),
                ip = %crate::startup::sanitize_k8s_identifier(ip),
                "Cleared pending pod IP removal failure because another tracked pod owns the IP"
            );
            complete_removed_udp_close_handoff(pod_states, config, &state_key, &pod_uid);
            continue;
        }

        // Re-run the full removal contract: delete (or tolerate already-absent)
        // the pod-IP entry first, then clear the family scope. Completing the
        // handoff after only the map delete would permanently leak bounded
        // `(pod, port)` scope keys when clear failed earlier.
        let remove_result = match ip {
            std::net::IpAddr::V4(ip) => backend.remove_pod_ip(ip),
            std::net::IpAddr::V6(ip) => backend.remove_pod_ip6(ip),
        };
        if let Err(e) = remove_result {
            warn!(
                ip = %crate::startup::sanitize_k8s_identifier(ip),
                error = %crate::startup::sanitize_startup_scalar(&e),
                "Retrying pending pod IP map removal failed; keeping capture state degraded"
            );
            continue;
        }
        let clear_result = match ip {
            std::net::IpAddr::V4(ip) => backend.clear_pod_inbound_ports(ip),
            std::net::IpAddr::V6(ip) => backend.clear_pod_inbound_ports6(ip),
        };
        match clear_result {
            Ok(()) => {
                forget_capture_failure(&state_key, &failure);
                debug!(ip = %crate::startup::sanitize_k8s_identifier(ip), "Recovered pending pod IP map removal and inbound redirect scope clear");
                complete_removed_udp_close_handoff(pod_states, config, &state_key, &pod_uid);
            }
            Err(e) => {
                warn!(
                    ip = %crate::startup::sanitize_k8s_identifier(ip),
                    error = %crate::startup::sanitize_startup_scalar(&e),
                    "Retrying pending inbound redirect scope clear after pod IP removal failed; \
                     keeping capture state degraded"
                );
            }
        }
    }

    clear_partial_capture_state_if_recovered(pod_states, metrics);
}

fn retry_pending_pod_detaches(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    config: &NodeAgentConfig,
    metrics: &NodeAgentMetrics,
) {
    let pending = pending_pod_detach_failures(pod_states);
    if pending.is_empty() {
        return;
    }

    for (state_key, pod_uid) in pending {
        // A same-UID pod that is live again may own newly-attached links. Do not
        // let a stale removal retry detach the current enrollment.
        if pod_states.contains_key(&pod_uid) {
            continue;
        }
        match backend.detach_pod(&pod_uid) {
            Ok(()) => {
                forget_capture_failure(&state_key, &CaptureFailureOp::PodDetach);
                debug!(pod_uid = %crate::startup::sanitize_k8s_identifier(&pod_uid), "Recovered pending pod BPF detach failure");
                complete_removed_udp_close_handoff(pod_states, config, &state_key, &pod_uid);
            }
            Err(e) => {
                warn!(
                    pod_uid = %crate::startup::sanitize_k8s_identifier(&pod_uid),
                    error = %crate::startup::sanitize_startup_scalar(&e),
                    "Retrying pending pod BPF detach failed; keeping capture state degraded"
                );
            }
        }
    }

    clear_partial_capture_state_if_recovered(pod_states, metrics);
}

/// Reject a `pod_uid` that could escape the registry directory or is not a
/// canonical registry leaf. A pod UID is a Kubernetes-assigned value; treating
/// it as a path component without checks would let an empty, slash-,
/// backslash-, whitespace-, control-character, or `..`-bearing value write or
/// delete files outside `dir`. Returns `true` when the UID is unsafe to use as
/// a leaf filename.
fn pod_registry_uid_is_unsafe(pod_uid: &str) -> bool {
    !crate::modes::mesh::node_waypoint::is_safe_pod_registry_uid(pod_uid)
}

/// Best-effort durable publication of a single pod's registry entry. The file
/// is synced before its same-directory atomic rename, then the directory is
/// synced. Consequently a later migration marker needs only validate entries
/// and sync the directory once; it never has to reopen and fsync every pod.
/// Never panics and returns `false` on any unsafe UID or I/O failure so the
/// caller retains retry state instead of reporting a converged registry.
/// The leaf-name guard is [`crate::modes::mesh::node_waypoint::is_safe_pod_registry_uid`]:
/// the same canonical grammar strict consumers require.
fn publish_pod_registry(
    dir: &std::path::Path,
    pod_uid: &str,
    cgroup_path: &str,
    pod_source_ips: PodSourceIps,
    source_identity: Option<&crate::identity::SpiffeId>,
) -> bool {
    if pod_registry_uid_is_unsafe(pod_uid) {
        warn!(
            pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
            "Refusing to publish node-waypoint pod registry entry: pod UID is empty or contains \
             path separators / '..'"
        );
        return false;
    }
    if let Err(e) = std::fs::create_dir_all(dir) {
        warn!(
            pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
            dir = %crate::startup::sanitize_startup_scalar(dir.display()),
            error = %crate::startup::sanitize_startup_scalar(&e),
            "Failed to create node-waypoint pod registry directory"
        );
        return false;
    }
    let path = dir.join(pod_uid);
    // Line 1: pod cgroup path. Optional keyed lines: same-family source pod IPs
    // the mesh proxy uses to override the loopback peer of in-netns capture
    // connections so authz/logs/IP-keyed plugins see the real pod IP.
    let mut contents = format!("{cgroup_path}\n");
    if let Some(identity) = source_identity {
        contents.push_str(&format!("spiffe_id={identity}\n"));
    }
    if let Some(ip) = pod_source_ips.ipv4 {
        contents.push_str(&format!("ipv4={ip}\n"));
    }
    if let Some(ip) = pod_source_ips.ipv6 {
        contents.push_str(&format!("ipv6={ip}\n"));
    }
    let mut temporary = match tempfile::Builder::new()
        .prefix(".pod-registry-entry.tmp.")
        .tempfile_in(dir)
    {
        Ok(temporary) => temporary,
        Err(e) => {
            warn!(pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid), path = %crate::startup::sanitize_startup_scalar(path.display()), error = %crate::startup::sanitize_startup_scalar(&e), "Failed to create node-waypoint pod registry temporary file");
            return false;
        }
    };
    let publication_path = path.clone();
    let publication = (move || -> Result<(), String> {
        temporary
            .write_all(contents.as_bytes())
            .map_err(|error| error.to_string())?;
        temporary
            .as_file()
            .sync_all()
            .map_err(|error| error.to_string())?;
        temporary
            .persist(&publication_path)
            .map_err(|error| error.error.to_string())?;
        std::fs::File::open(dir)
            .and_then(|directory| directory.sync_all())
            .map_err(|error| error.to_string())?;
        Ok(())
    })();
    if let Err(e) = publication {
        warn!(
            pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
            path = %crate::startup::sanitize_startup_scalar(path.display()),
            error = %crate::startup::sanitize_startup_scalar(&e),
            "Failed to write node-waypoint pod registry entry"
        );
        return false;
    }
    true
}

/// Best-effort durable removal of a single pod's registry entry (`dir/<pod_uid>`).
/// A missing file is treated as success (the entry was never published or was
/// already cleaned up); any other I/O error (or an unsafe `pod_uid`) is logged
/// at `warn!` and swallowed.
fn remove_pod_registry(dir: &std::path::Path, pod_uid: &str) {
    if pod_registry_uid_is_unsafe(pod_uid) {
        warn!(
            pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
            "Refusing to remove node-waypoint pod registry entry: pod UID is empty or contains \
             path separators / '..'"
        );
        return;
    }
    let path = dir.join(pod_uid);
    match std::fs::remove_file(&path) {
        Ok(()) => {
            if let Err(e) = std::fs::File::open(dir).and_then(|directory| directory.sync_all()) {
                warn!(
                    pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
                    path = %crate::startup::sanitize_startup_scalar(path.display()),
                    error = %crate::startup::sanitize_startup_scalar(&e),
                    "Failed to sync node-waypoint pod registry removal"
                );
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            warn!(
                pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
                path = %crate::startup::sanitize_startup_scalar(path.display()),
                error = %crate::startup::sanitize_startup_scalar(&e),
                "Failed to remove node-waypoint pod registry entry"
            );
        }
    }
}

/// Remove the mesh proxy's readiness markers on pod teardown. The proxy also
/// removes them when its in-netns listeners close, but doing it here too closes
/// the window where a same-UID re-enroll could observe stale readiness for the
/// torn-down listeners. Returns whether every marker is absent so enrollment
/// can fail closed; teardown callers may deliberately use it best-effort.
fn remove_pod_ready_marker(dir: &std::path::Path, pod_uid: &str) -> bool {
    if pod_registry_uid_is_unsafe(pod_uid) {
        return false;
    }
    let mut removed = true;
    for marker_dir in [".ready4", ".ready6", ".udp-ready", ".udp-not-ready"] {
        let path = dir.join(marker_dir).join(pod_uid);
        if let Err(e) = std::fs::remove_file(&path)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            removed = false;
            warn!(
                pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
                path = %crate::startup::sanitize_startup_scalar(path.display()),
                error = %crate::startup::sanitize_startup_scalar(&e),
                "Failed to remove node-waypoint readiness marker"
            );
        }
    }
    removed
}

fn write_udp_not_ready_ack(dir: &std::path::Path, pod_uid: &str) {
    if pod_registry_uid_is_unsafe(pod_uid) {
        return;
    }
    let ack_dir = dir.join(".udp-not-ready");
    if let Err(error) = std::fs::create_dir_all(&ack_dir) {
        warn!(pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid), error = %crate::startup::sanitize_startup_scalar(&error), "Failed to create Ambient UDP not-ready acknowledgement dir");
        return;
    }
    if let Err(error) = std::fs::write(ack_dir.join(pod_uid), b"") {
        warn!(pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid), error = %crate::startup::sanitize_startup_scalar(&error), "Failed to publish Ambient UDP not-ready acknowledgement");
    }
}

fn remove_udp_not_ready_ack(dir: &std::path::Path, pod_uid: &str) {
    if pod_registry_uid_is_unsafe(pod_uid) {
        return;
    }
    if let Err(error) = std::fs::remove_file(dir.join(".udp-not-ready").join(pod_uid))
        && error.kind() != std::io::ErrorKind::NotFound
    {
        warn!(pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid), error = %crate::startup::sanitize_startup_scalar(&error), "Failed to remove Ambient UDP not-ready acknowledgement");
    }
}

/// Remove a live pod's `.udp-ack-required` marker only once it is old enough
/// to be restart residue. The producer's close handshake persists the request
/// BEFORE retracting `.udp-ready` (separate process), so a reconcile tick can
/// observe (ready, request present) mid-close; deleting that fresh request
/// would forfeit the durable restart-recovery insurance if the node-agent
/// crashed before acking and the pod was removed during the outage. Residue
/// left by a node-agent restart is by definition older than the orphan grace.
fn remove_udp_ack_requirement_older_than(
    dir: &std::path::Path,
    pod_uid: &str,
    min_age: std::time::Duration,
) {
    if pod_registry_uid_is_unsafe(pod_uid) {
        return;
    }
    let path = dir.join(".udp-ack-required").join(pod_uid);
    let old_enough = std::fs::metadata(&path)
        .and_then(|metadata| metadata.modified())
        .and_then(|modified| modified.elapsed().map_err(std::io::Error::other))
        .is_ok_and(|age| age >= min_age);
    if !old_enough {
        return;
    }
    if let Err(error) = std::fs::remove_file(&path)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        warn!(pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid), error = %crate::startup::sanitize_startup_scalar(&error), "Failed to remove stale Ambient UDP close request");
    }
}

fn udp_gate_cleaned_proof_path(dir: &std::path::Path, pod_uid: &str) -> Option<std::path::PathBuf> {
    (!pod_registry_uid_is_unsafe(pod_uid)).then(|| dir.join(".udp-gate-cleaned").join(pod_uid))
}

/// Persist node-agent-owned evidence that pod removal completed both classifier
/// detach and pod-IP map cleanup. The close-ack responder accepts an absent UID
/// only with this proof; `.udp-ack-required` alone is proxy-authored and is not
/// evidence that the host gate is closed.
fn write_udp_gate_cleaned_proof(dir: &std::path::Path, pod_uid: &str) -> bool {
    let Some(path) = udp_gate_cleaned_proof_path(dir, pod_uid) else {
        return false;
    };
    let Some(proof_dir) = path.parent() else {
        return false;
    };
    if let Err(error) = std::fs::create_dir_all(proof_dir) {
        warn!(pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid), error = %crate::startup::sanitize_startup_scalar(&error), "Failed to create Ambient UDP cleaned-gate proof dir");
        return false;
    }
    if let Err(error) = std::fs::write(&path, b"") {
        warn!(pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid), path = %crate::startup::sanitize_startup_scalar(path.display()), error = %crate::startup::sanitize_startup_scalar(&error), "Failed to persist Ambient UDP cleaned-gate proof");
        return false;
    }
    true
}

fn remove_udp_gate_cleaned_proof(dir: &std::path::Path, pod_uid: &str) -> bool {
    let Some(path) = udp_gate_cleaned_proof_path(dir, pod_uid) else {
        return false;
    };
    match std::fs::remove_file(&path) {
        Ok(()) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
        Err(error) => {
            warn!(pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid), path = %crate::startup::sanitize_startup_scalar(path.display()), error = %crate::startup::sanitize_startup_scalar(&error), "Failed to remove Ambient UDP cleaned-gate proof");
            false
        }
    }
}

fn has_pending_removal_blocking_failure(state_key: &str) -> bool {
    PENDING_CAPTURE_FAILURES
        .get(state_key)
        .is_some_and(|record| record.iter().any(CaptureFailureOp::blocks_removal))
}

/// Complete a removed pod's durable UDP close handoff after all removal-blocking
/// cleanup retries succeed. Live-pod retries must never mint removal proof, and
/// detach plus every recorded partial map entry must all recover first.
fn complete_removed_udp_close_handoff(
    pod_states: &DashMap<String, PodAttachmentState>,
    config: &NodeAgentConfig,
    state_key: &str,
    pod_uid: &str,
) {
    if !udp_readiness_reconcile_enabled(config)
        || pod_states.contains_key(pod_uid)
        || has_failed_pod_enrollment_attempt(state_key)
        || has_pending_removal_blocking_failure(state_key)
    {
        return;
    }
    let Some(dir) = &config.node_waypoint_pod_registry_dir else {
        return;
    };
    if write_udp_gate_cleaned_proof(dir, pod_uid) {
        write_udp_not_ready_ack(dir, pod_uid);
    } else {
        warn!(
            pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
            "Withholding Ambient UDP not-ready acknowledgement because durable cleaned-gate proof could not be persisted after removal cleanup retry"
        );
    }
}

/// Answer durable producer close requests for pods that have already left
/// `pod_states`. A node-agent restart loses the in-memory removal result, so the
/// node-agent-owned cleaned-gate proof is the authority. Initial pod sync must
/// complete first: until then an absent UID may simply not have been relisted.
fn reconcile_removed_udp_close_acknowledgements(
    dir: &std::path::Path,
    pod_states: &DashMap<String, PodAttachmentState>,
    initial_pod_sync_complete: bool,
) {
    if !initial_pod_sync_complete {
        return;
    }
    const MAX_ACKS_PER_PASS: usize = 256;
    let required_dir = dir.join(".udp-ack-required");
    let entries = match std::fs::read_dir(&required_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
        Err(error) => {
            warn!(path = %crate::startup::sanitize_startup_scalar(required_dir.display()), error = %crate::startup::sanitize_startup_scalar(&error), "Failed to scan Ambient UDP close requests");
            return;
        }
    };
    let mut answered = 0usize;
    for entry in entries.flatten() {
        if answered >= MAX_ACKS_PER_PASS {
            break;
        }
        let Ok(uid) = entry.file_name().into_string() else {
            continue;
        };
        if pod_registry_uid_is_unsafe(&uid) || pod_states.contains_key(&uid) {
            continue;
        }
        let state_key = pod_state_key(pod_states, &uid);
        // Failed enrollments are live pods even though they have no
        // `pod_states` entry. A stale proof surviving re-enrollment cleanup
        // must not authorize their producer to drop its fail-closed guard.
        // Genuine removal consumes that record before cleanup retries finish,
        // so pending removal failures must independently keep the responder
        // closed until a retry mints fresh proof and acknowledgement.
        if has_failed_pod_enrollment_attempt(&state_key)
            || has_pending_removal_blocking_failure(&state_key)
        {
            continue;
        }
        if dir.join(".udp-not-ready").join(&uid).is_file() {
            continue;
        }
        let gate_cleaned =
            udp_gate_cleaned_proof_path(dir, &uid).is_some_and(|path| path.is_file());
        if !gate_cleaned {
            debug!(
                pod_uid = %crate::startup::sanitize_k8s_identifier(uid.as_str()),
                "Withholding Ambient UDP close acknowledgement for unknown pod without verified cleaned-gate proof"
            );
            continue;
        }
        write_udp_not_ready_ack(dir, &uid);
        answered += 1;
    }
}

/// Reap orphaned UDP handshake markers whose pod is no longer tracked.
///
/// Kubernetes pod UIDs are unique per pod lifetime, so an enroll→remove cycle
/// writes `.udp-not-ready/<uid>`, while a producer whose stop acknowledgement
/// times out can leave `.udp-ack-required/<uid>` after the registry entry is
/// gone. Left unswept these files accumulate one inode per pod ever seen on the
/// node. The grace below gives the proxy time to consume a late acknowledgement;
/// after that, inactive marker sets are safe to remove. A verified handoff with
/// an outstanding ack requirement gets a wider, bounded restart/consumption
/// window before it is also considered orphaned.
/// The scan is bounded per directory per call so a large backlog drains over
/// several reconcile ticks.
fn reap_orphaned_udp_not_ready_acks(
    dir: &std::path::Path,
    pod_states: &DashMap<String, PodAttachmentState>,
    initial_pod_sync_complete: bool,
) {
    // The proxy polls the registry every ~2s. Keep a much wider grace so a
    // freshly-published pod-removal ack cannot be reaped before the producer
    // observes the registry removal and consumes it.
    let minimum_age = UDP_HANDSHAKE_ORPHAN_GRACE;
    // Drain verified handshakes proof+request first. The proof pass refreshes
    // an extant ack once at the TTL boundary, preserving the ordinary grace
    // for producer consumption without rewriting it on every reconcile tick.
    for marker_dir in [".udp-gate-cleaned", ".udp-ack-required", ".udp-not-ready"] {
        reap_orphaned_udp_handshake_markers_older_than(
            dir,
            marker_dir,
            pod_states,
            initial_pod_sync_complete,
            minimum_age,
        );
    }
}

fn reap_orphaned_udp_handshake_markers_older_than(
    dir: &std::path::Path,
    marker_dir: &str,
    pod_states: &DashMap<String, PodAttachmentState>,
    initial_pod_sync_complete: bool,
    minimum_age: std::time::Duration,
) {
    // Until the initial watcher relist completes, absence from `pod_states` is
    // unknown rather than orphaned. Preserve both sides of the durable handoff
    // so a restart cannot drop the producer guard before the node-agent has
    // re-established authoritative pod state and emitted a fresh close ack.
    if !initial_pod_sync_complete {
        return;
    }
    const MAX_REAP_PER_PASS: usize = 256;
    let ack_dir = dir.join(marker_dir);
    let entries = match std::fs::read_dir(&ack_dir) {
        Ok(entries) => entries,
        Err(error) => {
            if error.kind() != std::io::ErrorKind::NotFound {
                warn!(
                    path = %crate::startup::sanitize_startup_scalar(ack_dir.display()),
                    marker_dir,
                    error = %crate::startup::sanitize_startup_scalar(&error),
                    "Failed to scan Ambient UDP handshake dir for orphan cleanup"
                );
            }
            return;
        }
    };
    let mut reaped = 0usize;
    for entry in entries.flatten() {
        if reaped >= MAX_REAP_PER_PASS {
            break;
        }
        let Ok(uid) = entry.file_name().into_string() else {
            continue;
        };
        if pod_registry_uid_is_unsafe(&uid) || pod_states.contains_key(&uid) {
            continue;
        }
        let ack_required = dir.join(".udp-ack-required").join(&uid).is_file();
        let gate_cleaned =
            udp_gate_cleaned_proof_path(dir, &uid).is_some_and(|path| path.is_file());
        // Only a VERIFIED durable handoff — a producer `.udp-ack-required`
        // request paired with the node-agent-owned `.udp-gate-cleaned` proof —
        // gets the wider retention window. That lets restart recovery publish
        // and preserve an ack long enough for a producer to consume it, while
        // eventually reaping all three records when the producer died after an
        // ack timeout. An `.udp-ack-required` request WITHOUT proof is
        // unverified: it is not evidence the host gate closed, so it must NOT
        // preserve its companion `.udp-not-ready` ack beyond the ordinary
        // orphan grace. Reaping remains fail-closed: a late producer must write
        // a fresh request and retain its guard if no cleanup proof remains.
        let verified_handshake = ack_required && gate_cleaned;
        let retention = if verified_handshake {
            minimum_age.saturating_mul(VERIFIED_UDP_HANDSHAKE_RETENTION_MULTIPLIER)
        } else {
            minimum_age
        };
        let old_enough = entry
            .metadata()
            .and_then(|metadata| metadata.modified())
            .and_then(|modified| modified.elapsed().map_err(std::io::Error::other))
            .is_ok_and(|age| age >= retention);
        if !old_enough {
            continue;
        }
        if verified_handshake && matches!(marker_dir, ".udp-gate-cleaned" | ".udp-ack-required") {
            let ack_path = dir.join(".udp-not-ready").join(&uid);
            if ack_path.is_file()
                && let Err(error) = std::fs::write(&ack_path, b"")
            {
                warn!(
                    pod_uid = %crate::startup::sanitize_k8s_identifier(uid.as_str()),
                    path = %crate::startup::sanitize_startup_scalar(ack_path.display()),
                    error = %crate::startup::sanitize_startup_scalar(&error),
                    "Failed to refresh Ambient UDP acknowledgement for TTL drain"
                );
                continue;
            }
        }
        if let Err(error) = std::fs::remove_file(entry.path())
            && error.kind() != std::io::ErrorKind::NotFound
        {
            warn!(
                pod_uid = %crate::startup::sanitize_k8s_identifier(uid.as_str()),
                marker_dir,
                error = %crate::startup::sanitize_startup_scalar(&error),
                "Failed to reap orphaned Ambient UDP handshake marker"
            );
            continue;
        }
        reaped += 1;
    }
}

/// Whether this node-agent should apply the mesh proxy's NodeWaypoint UDP/DTLS
/// reply-source generations into the BPF authorization maps (issue #3286).
///
/// NodeWaypoint-only: the generation authorizes the source-pinned replies of a
/// NodeWaypoint UDP/DTLS relay, and only that topology has one. Without a
/// registry directory there is no channel the proxy could have published on.
pub fn node_waypoint_udp_reply_source_reconcile_enabled(config: &NodeAgentConfig) -> bool {
    config.capture_contract.proxy_mode == NodeAgentProxyMode::NodeWaypoint
        && config.node_waypoint_pod_registry_dir.is_some()
}

/// What this node-agent has proven about the reply-source authorization maps.
#[derive(Debug, Default)]
pub struct NodeWaypointUdpReplySourceState {
    /// The set last successfully written to BOTH map families and enabled by
    /// the shared gate, so a quiet poll issues no map calls. `None` means
    /// unknown or fenced — the next pass must rewrite before acknowledging.
    applied: Option<Vec<(std::net::IpAddr, u16)>>,
    /// The relay cgroup-v2 ids last successfully written to
    /// `FERRUM_UDP_RELAY_CGROUPS` under the same fenced sequence. Tracked
    /// beside [`Self::applied`] and compared with it, so a quiet poll can only
    /// short-circuit when BOTH halves of the conjunction the classifier
    /// evaluates are known live — never when the source proof converged and the
    /// sender proof did not.
    applied_relay_cgroups: Option<Vec<u64>>,
    /// The generation this agent has acknowledged on the channel. Only ever set
    /// after [`Self::applied`] holds that generation's complete, gated set.
    acknowledged: Option<ReplySourceGeneration>,
    /// Closed-set reason for the last refusal, so a 250 ms poll cannot turn a
    /// persistent fault into a log flood: the warning fires only on transition.
    last_diagnostic: Option<&'static str>,
}

impl NodeWaypointUdpReplySourceState {
    /// Emit `reason` once per transition. Reasons are `&'static str` from a
    /// closed set — never a claim value, a path, or an address.
    fn report(&mut self, reason: Option<&'static str>, detail: Option<&str>) {
        if self.last_diagnostic == reason {
            return;
        }
        self.last_diagnostic = reason;
        match (reason, detail) {
            (Some("authorization_gate_disable_failed"), Some(detail)) => warn!(
                reason = "authorization_gate_disable_failed",
                detail = %crate::startup::sanitize_startup_scalar(detail),
                "NodeWaypoint UDP/DTLS reply-source authorization could not be fenced; the \
                 prior gate state is unknown, no successor map mutation or acknowledgement was \
                 attempted, and the hard residual will be retried"
            ),
            (Some(reason), Some(detail)) => warn!(
                reason,
                detail = %crate::startup::sanitize_startup_scalar(detail),
                "NodeWaypoint UDP/DTLS reply-source authorization refused; the generation stays \
                 unacknowledged and the shared BPF gate stays closed, so stale or partial map \
                 entries are inert until the exact generation converges"
            ),
            (Some(reason), None) => warn!(
                reason,
                "NodeWaypoint UDP/DTLS reply-source authorization refused; the generation stays \
                 unacknowledged and the shared BPF gate stays closed, so stale or partial map \
                 entries are inert until the exact generation converges"
            ),
            (None, _) => debug!("NodeWaypoint UDP/DTLS reply-source authorization converged"),
        }
    }
}

/// Apply the proxy's published generation into `FERRUM_UDP_REPLY_SOURCES` /
/// `FERRUM_UDP_REPLY_SOURCES6` **and** `FERRUM_UDP_RELAY_CGROUPS`, and
/// acknowledge it only once the COMPLETE IPv4 + IPv6 source set and the
/// resolved relay-cgroup set are live in all three.
///
/// The relay-cgroup half is the non-forgeable sender proof the tc UDP arms
/// require before either source lane (issues #3956, #3957). It rides the same
/// generation, the same gate, and the same acknowledgement precisely so the two
/// halves of the classifier's conjunction can never be applied independently:
/// a source tuple live without a sender proof is the replayable admission, and
/// a sender proof live without its sources is a black hole.
///
/// The generation is a whole-set statement owned by the serving proxy, so this
/// is a whole-set replacement: a proxy crash, restart, or missed retraction
/// converges without the node-agent carrying an enumerated removal list.
///
/// Fail-closed at every step through TWO ordered gates. The file acknowledgement
/// is RETRACTED first so the proxy cannot install steering, then one BPF-visible
/// gate shared by both tc classifier families is disabled before either map is
/// touched. The gate is enabled only after both family maps are complete and
/// the exact desired manifest has been revalidated; only then is the file
/// acknowledgement written. An absent, unreadable,
/// over-bound, or malformed generation authorizes nothing rather than retaining
/// the previous set (an inability to prove a claim is not evidence for it); a
/// set over the map bound refuses ENTIRELY rather than truncating to an
/// arbitrary subset; and a generation naming an ENROLLED POD ADDRESS is refused
/// WHOLE — never narrowed and acknowledged, which would tell the proxy a set it
/// never published is live — so the relay can never authorize itself to answer
/// as one of the workloads this guard protects.
pub fn reconcile_node_waypoint_udp_reply_sources(
    backend: &mut dyn EbpfBackend,
    config: &NodeAgentConfig,
    pod_states: &DashMap<String, PodAttachmentState>,
    state: &mut NodeWaypointUdpReplySourceState,
) {
    use crate::proxy::node_waypoint_udp_reply_source as channel;

    let Some(registry_dir) = config.node_waypoint_pod_registry_dir.as_deref() else {
        return;
    };

    let desired = match channel::read_desired_generation(registry_dir) {
        Ok(Some(desired)) => desired,
        Ok(None) => {
            // Nothing is published. There is no generation to acknowledge, so
            // revoke everything and leave no acknowledgement behind.
            refuse_node_waypoint_udp_reply_sources(backend, registry_dir, state, None);
            return;
        }
        Err(error) => {
            // Withdraw rather than retain: a channel this agent cannot read (or
            // cannot parse in full) is not evidence that anything is serving.
            refuse_node_waypoint_udp_reply_sources(
                backend,
                registry_dir,
                state,
                Some(("desired_generation_unreadable", Some(error.as_str()))),
            );
            return;
        }
    };

    let mut enrolled_pod_addrs: HashSet<std::net::IpAddr> = HashSet::new();
    for entry in pod_states.iter() {
        if let Some(ip) = entry.value().pod_ip {
            enrolled_pod_addrs.insert(std::net::IpAddr::V4(ip));
        }
        if let Some(ip) = entry.value().pod_ip6 {
            enrolled_pod_addrs.insert(std::net::IpAddr::V6(ip));
        }
    }
    if desired
        .sources
        .iter()
        .any(|source| enrolled_pod_addrs.contains(&source.ip))
    {
        refuse_node_waypoint_udp_reply_sources(
            backend,
            registry_dir,
            state,
            Some(("generation_names_enrolled_pod_address", None)),
        );
        return;
    }

    // Resolve the NON-FORGEABLE half of the classifier's UDP conjunction
    // (issues #3956, #3957). The manifest names a pod; this node-agent — not
    // the publisher — decides which cgroup ids that pod actually owns, and
    // refuses outright if the pod is one of the enrolled workloads this guard
    // exists to protect.
    let relay_cgroups = match resolve_node_waypoint_relay_cgroups(config, pod_states, &desired) {
        Ok(cgroups) => cgroups,
        Err(reason) => {
            refuse_node_waypoint_udp_reply_sources(
                backend,
                registry_dir,
                state,
                Some((reason, None)),
            );
            return;
        }
    };

    if desired.sources.len() > ferrum_ebpf_common::UDP_REPLY_SOURCE_MAX_ENTRIES as usize {
        // Refuse the whole set: truncating would authorize an arbitrary subset
        // and silently black-hole the rest.
        refuse_node_waypoint_udp_reply_sources(
            backend,
            registry_dir,
            state,
            Some(("generation_exceeds_map_bound", None)),
        );
        return;
    }

    let sources: Vec<(std::net::IpAddr, u16)> = desired
        .sources
        .iter()
        .map(|source| (source.ip, source.port))
        .collect();

    let converged = state.applied.as_deref() == Some(sources.as_slice())
        && state.applied_relay_cgroups.as_deref() == Some(relay_cgroups.as_slice())
        && state.acknowledged.as_ref() == Some(&desired.generation);
    if converged {
        // Quiet poll. Still confirm the acknowledgement is on disk: a wiped
        // scratch directory would otherwise leave the proxy waiting forever for
        // a proof this agent believes it already gave.
        match channel::read_acknowledgement(registry_dir) {
            Ok(Some(acknowledged)) if acknowledged == desired.generation => {
                if revalidate_node_waypoint_udp_reply_source_generation(
                    backend,
                    registry_dir,
                    state,
                    &desired,
                ) {
                    state.report(None, None);
                }
                return;
            }
            // Missing or stale acknowledgement is not authorization evidence.
            // Fall through to the full close-replace-revalidate-open sequence.
            Ok(_) => {}
            Err(error) => {
                refuse_node_waypoint_udp_reply_sources(
                    backend,
                    registry_dir,
                    state,
                    Some(("acknowledgement_unreadable", Some(error.as_str()))),
                );
                return;
            }
        }
    }

    // A generation being applied must never be covered by a predecessor's
    // acknowledgement. Retraction comes before the BPF gate for availability:
    // the proxy first stops installing steering. Even when unlink fails, close
    // the BPF lane; the failure remains retryable and no map is mutated.
    if let Err(error) = channel::clear_acknowledgement(registry_dir) {
        state.acknowledged = None;
        state.applied = None;
        state.applied_relay_cgroups = None;
        match backend.set_udp_reply_sources_enabled(false) {
            Ok(()) => state.report(
                Some("acknowledgement_retraction_failed"),
                Some(error.as_str()),
            ),
            Err(gate_error) => state.report(
                Some("authorization_gate_disable_failed"),
                Some(gate_error.as_str()),
            ),
        }
        return;
    }
    state.acknowledged = None;
    state.applied = None;
    state.applied_relay_cgroups = None;

    // This is the coherence boundary. Once closed, stale IPv6 entries left by
    // a later IPv4-success/IPv6-failure (or any scan/remove/insert failure) are
    // present only as inert storage and cannot authorize a marked workload.
    if let Err(error) = backend.set_udp_reply_sources_enabled(false) {
        state.report(
            Some("authorization_gate_disable_failed"),
            Some(error.as_str()),
        );
        return;
    }

    // One fresh whole-set replacement covering EVERY family for every
    // unacknowledged generation, even when its content matches the last set.
    //
    // The SENDER proof goes in first. Both orders are safe while the gate is
    // closed, but this one keeps the failure modes honest: if the relay-cgroup
    // write fails we return before any source tuple is written, so the maps
    // never hold a source set whose sender proof was never applied.
    match backend.replace_udp_relay_cgroups(&relay_cgroups) {
        Ok(()) => state.applied_relay_cgroups = Some(relay_cgroups),
        Err(error) => {
            state.applied_relay_cgroups = None;
            state.report(Some("relay_cgroup_write_failed"), Some(error.as_str()));
            return;
        }
    }
    match backend.replace_udp_reply_sources(&sources) {
        Ok(()) => state.applied = Some(sources),
        Err(error) => {
            state.applied = None;
            state.report(Some("map_write_failed"), Some(error.as_str()));
            return;
        }
    }

    // `desired` can be atomically replaced while the two map families are being
    // scanned/removed/inserted. Re-read it before publishing proof: otherwise a
    // late acknowledgement for a predecessor could appear after a successor's
    // manifest is already current. A mismatch revokes the just-applied set and
    // leaves no acknowledgement; the next ordinary poll applies the successor.
    if !revalidate_node_waypoint_udp_reply_source_generation(backend, registry_dir, state, &desired)
    {
        return;
    }

    // An inactive generation proves a withdrawal: both maps are empty and the
    // shared gate stays closed. Only an active generation may reopen the lane.
    if desired.generation.active()
        && let Err(error) = backend.set_udp_reply_sources_enabled(true)
    {
        state.applied = None;
        state.applied_relay_cgroups = None;
        // A failed update is not assumed atomic. Re-drive disabled once; if
        // that too fails, surface the hard residual instead of claiming the
        // entries are inert.
        match backend.set_udp_reply_sources_enabled(false) {
            Ok(()) => state.report(
                Some("authorization_gate_enable_failed"),
                Some(error.as_str()),
            ),
            Err(gate_error) => state.report(
                Some("authorization_gate_disable_failed"),
                Some(gate_error.as_str()),
            ),
        }
        return;
    }

    let written = channel::write_acknowledgement(registry_dir, &desired.generation);
    match written {
        Ok(()) => {
            state.acknowledged = Some(desired.generation);
            state.report(None, None);
        }
        Err(error) => {
            // The gate was opened only after exact revalidation, but a
            // generation without its exact acknowledgement is not allowed to
            // remain authorized. Refusal closes the BPF lane and clears the
            // map contents before the next retry.
            refuse_node_waypoint_udp_reply_sources(
                backend,
                registry_dir,
                state,
                Some(("acknowledgement_write_failed", Some(error.as_str()))),
            );
        }
    }
}

/// Resolve the relay pod named by `desired` into the exact cgroup-v2 ids the tc
/// UDP arms must see on `bpf_skb_cgroup_id()` (issues #3956, #3957).
///
/// Host-side and independent by design. The manifest supplies a NAME; every
/// authorization decision below is made from this node's own cgroup hierarchy
/// and its own enrolled-pod inventory, so a publisher cannot widen the sender
/// proof by asserting an id.
///
/// Refusals, all whole-generation and all returning a closed-set reason:
///
/// * an INACTIVE generation resolves to an EMPTY relay set — a withdrawal
///   authorizes nothing and needs no identity (the manifest parser already
///   refuses inactive-with-identity and inactive-with-sources);
/// * an ACTIVE generation, including one with zero ClusterIP sources, resolves
///   the named relay pod's complete cgroup subtree so the direct-node lane
///   stays usable without authorizing any ClusterIP tuple;
/// * a pod UID that is one of THIS node's enrolled workloads: the relay may
///   answer for a Service address, never as one of the pods this guard
///   protects, and the same rule already governs reply-source addresses;
/// * a pod UID with no resolvable cgroup path, or a path whose bounded tree
///   walk yields nothing — an unresolvable identity is not evidence of one;
/// * a resolved id that also belongs to an enrolled pod's cgroup subtree.
///   `resolve_pod_cgroup_path` matches on UID-derived directory names, so a
///   hostile or malformed UID that resolved onto a workload's tree is caught
///   here even though the UID itself was not in the enrolled set;
/// * a bounded tree walk that is not complete — more unique directory inodes
///   than the map bound, deeper than the walk's depth bound, or a descendant
///   that cannot be fully enumerated. Refused whole, never truncated, because
///   a truncated set silently black-holes whichever container leaf fell off the
///   end, including the leaf `bpf_skb_cgroup_id` reports for the active relay
///   container.
fn resolve_node_waypoint_relay_cgroups(
    config: &NodeAgentConfig,
    pod_states: &DashMap<String, PodAttachmentState>,
    desired: &crate::proxy::node_waypoint_udp_reply_source::DesiredReplySources,
) -> Result<Vec<u64>, &'static str> {
    if !desired.generation.active() {
        return Ok(Vec::new());
    }
    let Some(pod_uid) = desired.relay_pod_uid.as_deref() else {
        // Parser already refuses active-without-identity; fail closed if a
        // caller constructs the struct by hand.
        return Err("relay_identity_missing");
    };
    if pod_states.contains_key(pod_uid) {
        return Err("relay_identity_names_enrolled_pod");
    }

    // Cached resolver: this runs on the `UDP_CAPTURE_READINESS_POLL` timer for
    // the same relay pod, and the uncached one falls through to a bounded but
    // unconditional 4096-directory walk on the kubeadm/kind `kubelet.slice`
    // layout. The subtree walk below is NOT cached, so a container leaf that
    // moves within the pod is still detected every poll.
    let Some(cgroup_path) = cgroup::resolve_pod_cgroup_path_cached(&config.cgroup_root, pod_uid)
    else {
        return Err("relay_cgroup_unresolved");
    };
    let walk = cgroup::collect_cgroup_tree(&cgroup_path);
    if walk.inodes.is_empty() {
        return Err("relay_cgroup_unresolved");
    }
    // Completeness is decided by the walk, not by `len() > map bound` after a
    // collector that already stops at that bound: a 257th unique directory must
    // be distinguishable from a complete 256-inode tree, and a depth or
    // enumeration failure must not look like a full sender-proof set.
    match walk.status {
        cgroup::CgroupTreeWalkStatus::Complete => {}
        cgroup::CgroupTreeWalkStatus::ExceededEntryBound => {
            return Err("relay_cgroup_set_exceeds_map_bound");
        }
        cgroup::CgroupTreeWalkStatus::ExceededDepthBound => {
            return Err("relay_cgroup_tree_exceeds_depth_bound");
        }
        cgroup::CgroupTreeWalkStatus::IncompleteEnumeration => {
            return Err("relay_cgroup_tree_incomplete");
        }
    }
    let mut cgroups = walk.inodes;
    // Canonical order so an unchanged tree produces an unchanged applied set and
    // a quiet poll stays quiet.
    cgroups.sort_unstable();
    cgroups.dedup();

    let mut enrolled_cgroups: HashSet<u64> = HashSet::new();
    for entry in pod_states.iter() {
        enrolled_cgroups.extend(entry.value().workload_identity_cgroup_ids.iter().copied());
        enrolled_cgroups.extend(entry.value().include_ports_cgroup_ids.iter().copied());
    }
    if cgroups.iter().any(|id| enrolled_cgroups.contains(id)) {
        return Err("relay_cgroup_names_enrolled_pod");
    }

    if cgroups.len() > ferrum_ebpf_common::UDP_RELAY_CGROUP_MAX_ENTRIES as usize {
        return Err("relay_cgroup_set_exceeds_map_bound");
    }
    Ok(cgroups)
}

/// Confirm that the exact manifest read before map application is still the
/// proxy's current whole-set request before acknowledging it.
fn revalidate_node_waypoint_udp_reply_source_generation(
    backend: &mut dyn EbpfBackend,
    registry_dir: &std::path::Path,
    state: &mut NodeWaypointUdpReplySourceState,
    desired: &crate::proxy::node_waypoint_udp_reply_source::DesiredReplySources,
) -> bool {
    use crate::proxy::node_waypoint_udp_reply_source as channel;

    match channel::read_desired_generation(registry_dir) {
        Ok(Some(current)) if current == *desired => true,
        Ok(_) => {
            refuse_node_waypoint_udp_reply_sources(
                backend,
                registry_dir,
                state,
                Some(("desired_generation_superseded_during_apply", None)),
            );
            false
        }
        Err(error) => {
            refuse_node_waypoint_udp_reply_sources(
                backend,
                registry_dir,
                state,
                Some(("desired_generation_recheck_failed", Some(error.as_str()))),
            );
            false
        }
    }
}

/// Refuse the published generation: retract the acknowledgement FIRST, close
/// the shared BPF gate regardless of unlink failure, then clear map storage.
///
/// Ordered that way because the acknowledgement is what the proxy steers on. A
/// refusal that revoked the maps while leaving an acknowledgement in place would
/// hand the proxy proof for a set that is no longer live — exactly the steered
/// black hole this channel exists to close. `reason` is `None` for the ordinary
/// "nothing is published" state, which is a posture rather than a fault.
fn refuse_node_waypoint_udp_reply_sources(
    backend: &mut dyn EbpfBackend,
    registry_dir: &std::path::Path,
    state: &mut NodeWaypointUdpReplySourceState,
    reason: Option<(&'static str, Option<&str>)>,
) {
    use crate::proxy::node_waypoint_udp_reply_source as channel;

    let acknowledgement_error = channel::clear_acknowledgement(registry_dir).err();
    state.acknowledged = None;

    if let Err(error) = backend.set_udp_reply_sources_enabled(false) {
        state.applied = None;
        state.applied_relay_cgroups = None;
        state.report(
            Some("authorization_gate_disable_failed"),
            Some(error.as_str()),
        );
        return;
    }

    if let Some(error) = acknowledgement_error {
        state.applied = None;
        state.applied_relay_cgroups = None;
        state.report(
            Some("acknowledgement_retraction_failed"),
            Some(error.as_str()),
        );
        return;
    }

    // Revoke the sender proof as well. Closing the gate already made every
    // entry inert, but leaving a dead relay's cgroup id in the map would let a
    // LATER generation open the gate over a stale sender set, so the withdrawal
    // has to be real and not merely fenced.
    let relay_already_revoked = state
        .applied_relay_cgroups
        .as_deref()
        .is_some_and(|applied| applied.is_empty());
    if !relay_already_revoked {
        match backend.replace_udp_relay_cgroups(&[]) {
            Ok(()) => state.applied_relay_cgroups = Some(Vec::new()),
            Err(error) => {
                state.applied_relay_cgroups = None;
                state.report(Some("relay_cgroup_write_failed"), Some(error.as_str()));
                return;
            }
        }
    }

    let already_revoked = state
        .applied
        .as_deref()
        .is_some_and(|applied| applied.is_empty());
    if !already_revoked {
        match backend.replace_udp_reply_sources(&[]) {
            Ok(()) => state.applied = Some(Vec::new()),
            Err(error) => {
                // The map contents are now unknown, so forget the applied set
                // and rewrite from scratch on the next pass.
                state.applied = None;
                state.report(Some("map_write_failed"), Some(error.as_str()));
                return;
            }
        }
    }

    match reason {
        Some((reason, detail)) => state.report(Some(reason), detail),
        None => state.report(None, None),
    }
}

fn udp_ready_marker_exists(config: &NodeAgentConfig, pod_uid: &str) -> bool {
    config
        .node_waypoint_pod_registry_dir
        .as_ref()
        .filter(|_| !pod_registry_uid_is_unsafe(pod_uid))
        .is_some_and(|dir| dir.join(".udp-ready").join(pod_uid).is_file())
}

fn pod_map_info(config: &NodeAgentConfig, udp_ready: bool) -> PodInfo {
    PodInfo::for_capture(
        config.capture_config.outbound_port,
        config.capture_config.udp_capture_enabled,
        udp_ready,
    )
}

/// The inbound-redirect flag for ONE address family, derived from the scope
/// that family can actually have published.
///
/// The flag and the `(pod address, port)` scope must agree per family: the
/// classifier drops an in-scope packet whose family has no capture listener, so
/// an IPv4-only capture bind (`0.0.0.0`) must never advertise a true IPv6 flag —
/// `bpf_sk_assign`'s wildcard socket lookup is per-family, so there is no v6
/// listener for it to resolve. IPv4 always tracks the tracked scope.
fn pod_inbound_redirect_flag(
    config: &NodeAgentConfig,
    state: &PodAttachmentState,
    ipv6: bool,
) -> bool {
    if state.inbound_redirect_ports.is_empty() {
        return false;
    }
    !ipv6 || config.capture_contract.ingress_capture_supports_ipv6
}

fn udp_readiness_reconcile_enabled(config: &NodeAgentConfig) -> bool {
    config.capture_config.udp_capture_enabled
        || (config.node_waypoint_pod_registry_dir.is_some()
            && config.capture_contract.proxy_mode == NodeAgentProxyMode::LocalPod)
}

/// Open or close the host-veth enrollment guard from producer readiness
/// markers. New pod map entries are always installed with `udp_ready=false`;
/// only the producer's post-guard/post-bind marker can transition them open.
fn reconcile_udp_capture_readiness_with_sync_state(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    config: &NodeAgentConfig,
    metrics: &NodeAgentMetrics,
    ready_uids: &mut HashSet<String>,
    initial_pod_sync_complete: bool,
) {
    if !config.capture_config.udp_capture_enabled {
        // Disabled is an intentional pass-through posture, but the stale-rule
        // cleanup manager still needs a freshly-derived acknowledgement before
        // it removes rules left by an enabled predecessor. For tracked pods,
        // re-apply the disabled pod-map flags once per live process generation;
        // for removed pods, `handle_pod_removed` persists equivalent evidence
        // only after detach and pod-IP cleanup succeed. Never treat a
        // proxy-authored request or a persisted ack alone as cleanup evidence.
        ready_uids.retain(|uid| pod_states.contains_key(uid));
        for state in pod_states.iter() {
            if !state.attached {
                continue;
            }
            let uid = state.key();
            let ack_exists = config
                .node_waypoint_pod_registry_dir
                .as_ref()
                .is_some_and(|dir| dir.join(".udp-not-ready").join(uid).is_file());
            if ready_uids.contains(uid) && ack_exists {
                continue;
            }
            let state_key = pod_state_key(pod_states, uid);
            if let Some(dir) = &config.node_waypoint_pod_registry_dir {
                remove_udp_not_ready_ack(dir, uid);
            }
            // Preserve the inbound-redirect flag across this rewrite: a UDP
            // readiness reconcile must never silently un-enroll a workload from
            // inbound capture. The flag is derived PER FAMILY so an IPv4-only
            // capture listener cannot get a true IPv6 flag reinstated here.
            let base = pod_map_info(config, false);
            let info_v4 = base
                .clone()
                .with_inbound_redirect(pod_inbound_redirect_flag(config, state.value(), false));
            let info_v6 =
                base.with_inbound_redirect(pod_inbound_redirect_flag(config, state.value(), true));
            let v4_ok = state
                .pod_ip
                .is_none_or(|ip| backend.update_pod_ip(ip, &info_v4).is_ok());
            let v6_ok = state
                .pod_ip6
                .is_none_or(|ip| backend.update_pod_ip6(ip, &info_v6).is_ok());
            if v4_ok && v6_ok {
                forget_capture_failure(&state_key, &CaptureFailureOp::UdpReadiness);
                ready_uids.insert(uid.clone());
                if let Some(dir) = &config.node_waypoint_pod_registry_dir {
                    write_udp_not_ready_ack(dir, uid);
                }
            } else {
                metrics.record_attach_error();
                remember_capture_failure(&state_key, CaptureFailureOp::UdpReadiness);
                warn!(
                    pod_uid = %crate::startup::sanitize_k8s_identifier(uid.as_str()),
                    "Failed to verify disabled Ambient UDP pod-map posture; withholding cleanup acknowledgement and retrying"
                );
            }
        }
        if let Some(dir) = &config.node_waypoint_pod_registry_dir {
            reconcile_removed_udp_close_acknowledgements(
                dir,
                pod_states,
                initial_pod_sync_complete,
            );
            reap_orphaned_udp_not_ready_acks(dir, pod_states, initial_pod_sync_complete);
        }
        clear_partial_capture_state_if_recovered(pod_states, metrics);
        return;
    }

    ready_uids.retain(|uid| pod_states.contains_key(uid));
    for state in pod_states.iter() {
        if !state.attached {
            continue;
        }
        let uid = state.key();
        // Pending-failure keys are namespaced by the `pod_states` map pointer
        // (see `pod_state_key`) so `has_pending_capture_failures` — which scans by
        // that prefix — and `handle_pod_removed`'s cleanup both find them. Using
        // the bare uid here would store an unmatched key that never gates
        // `clear_partial_capture_state_if_recovered`.
        let state_key = pod_state_key(pod_states, uid);
        let ready = udp_ready_marker_exists(config, uid);
        let not_ready_ack_exists = config
            .node_waypoint_pod_registry_dir
            .as_ref()
            .is_some_and(|dir| dir.join(".udp-not-ready").join(uid).is_file());
        // Stable ready state requires the mutually-exclusive marker posture:
        // ready => no close ack, not-ready => close ack present. If removal of a
        // stale ack failed transiently, keep reconciling until it is gone rather
        // than letting producer teardown trust it while the BPF gate is open.
        if ready_uids.contains(uid) == ready && not_ready_ack_exists != ready {
            if ready && let Some(dir) = &config.node_waypoint_pod_registry_dir {
                remove_udp_ack_requirement_older_than(dir, uid, UDP_HANDSHAKE_ORPHAN_GRACE);
            }
            continue;
        }
        if ready {
            // Invalidate the closed-state acknowledgement BEFORE either family
            // can be opened. A partial v4/v6 update must never leave a stale ack
            // that would authorize producer teardown while one family is ready.
            if let Some(dir) = &config.node_waypoint_pod_registry_dir {
                remove_udp_not_ready_ack(dir, uid);
            }
        }
        // Per-family flags: an IPv4-only capture listener never advertises an
        // IPv6 redirect, so this rewrite cannot resurrect one.
        let base = pod_map_info(config, ready);
        let info_v4 = base
            .clone()
            .with_inbound_redirect(pod_inbound_redirect_flag(config, state.value(), false));
        let info_v6 =
            base.with_inbound_redirect(pod_inbound_redirect_flag(config, state.value(), true));
        let v4_ok = state
            .pod_ip
            .is_none_or(|ip| backend.update_pod_ip(ip, &info_v4).is_ok());
        let v6_ok = state
            .pod_ip6
            .is_none_or(|ip| backend.update_pod_ip6(ip, &info_v6).is_ok());
        if v4_ok && v6_ok {
            forget_capture_failure(&state_key, &CaptureFailureOp::UdpReadiness);
            if ready {
                ready_uids.insert(uid.clone());
                if let Some(dir) = &config.node_waypoint_pod_registry_dir {
                    remove_udp_not_ready_ack(dir, uid);
                    remove_udp_ack_requirement_older_than(dir, uid, UDP_HANDSHAKE_ORPHAN_GRACE);
                }
            } else {
                ready_uids.remove(uid);
                if let Some(dir) = &config.node_waypoint_pod_registry_dir {
                    write_udp_not_ready_ack(dir, uid);
                }
            }
            debug!(
                pod_uid = %crate::startup::sanitize_k8s_identifier(uid.as_str()),
                udp_ready = ready,
                "Reconciled Ambient UDP producer readiness guard"
            );
        } else {
            metrics.record_attach_error();
            remember_capture_failure(&state_key, CaptureFailureOp::UdpReadiness);
            warn!(
                pod_uid = %crate::startup::sanitize_k8s_identifier(uid.as_str()),
                udp_ready = ready,
                "Failed to reconcile Ambient UDP producer readiness guard; will retry"
            );
        }
    }
    // Bounded sweep of not-ready acks for pods that have fully left the node so
    // the `.udp-not-ready/` dir does not grow one inode per pod ever enrolled.
    if let Some(dir) = &config.node_waypoint_pod_registry_dir {
        reconcile_removed_udp_close_acknowledgements(dir, pod_states, initial_pod_sync_complete);
        reap_orphaned_udp_not_ready_acks(dir, pod_states, initial_pod_sync_complete);
    }
    clear_partial_capture_state_if_recovered(pod_states, metrics);
}

#[cfg(test)]
fn reconcile_udp_capture_readiness(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    config: &NodeAgentConfig,
    metrics: &NodeAgentMetrics,
    ready_uids: &mut HashSet<String>,
) {
    reconcile_udp_capture_readiness_with_sync_state(
        backend, pod_states, config, metrics, ready_uids, true,
    );
}

fn handle_pod_added(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    config: &NodeAgentConfig,
    metrics: &NodeAgentMetrics,
    event: &PodEvent<'_>,
) {
    handle_pod_added_inner(backend, pod_states, config, metrics, event, false);
}

fn handle_pod_added_after_backoff(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    config: &NodeAgentConfig,
    metrics: &NodeAgentMetrics,
    event: &PodEvent<'_>,
) {
    handle_pod_added_inner(backend, pod_states, config, metrics, event, true);
}

fn handle_pod_added_inner(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    config: &NodeAgentConfig,
    metrics: &NodeAgentMetrics,
    event: &PodEvent<'_>,
    bypass_retry_backoff: bool,
) {
    let (pod_uid, pod_name, namespace) = (event.pod_uid, event.pod_name, event.namespace);
    let state_key = pod_state_key(pod_states, pod_uid);
    // Capture cleanup evidence before any elapsed/forced backoff replay forgets
    // the old attempt. Every failure below must carry it forward: a pre-BPF
    // failure preserves it unchanged, while a later BPF failure unions the
    // exact cgroup keys from both attempts. Genuine removal is the only path
    // allowed to consume this evidence without a successful enrollment.
    let prior_cleanup_state = FAILED_POD_ENROLLMENT_ATTEMPTS
        .get(&state_key)
        .and_then(|attempt| attempt.cleanup_state.clone());
    let decision = pod_watcher::evaluate_enrollment(
        event.labels,
        event.annotations,
        namespace,
        &config.excluded_namespaces,
        event.host_network,
    );
    if decision != EnrollmentDecision::Enroll {
        // Leaving the mesh is a removal transition even while the pod/netns is
        // still live. Route tracked and failed-untracked enrollments through
        // the same evidence-based cleanup and durable close handoff.
        handle_pod_removed(backend, pod_states, config, metrics, pod_uid);
        match decision {
            EnrollmentDecision::SkipHostNetwork => {
                log_host_network_enrollment_skip(
                    &state_key,
                    pod_watcher::requests_enrollment(event.labels, event.annotations),
                    pod_uid,
                    pod_name,
                    namespace,
                );
            }
            _ => {
                debug!(
                    pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
                    pod_name = %crate::startup::sanitize_k8s_identifier(pod_name), namespace = %crate::startup::sanitize_k8s_identifier(namespace), "Pod does not meet enrollment criteria"
                );
            }
        }
        return;
    }

    let pod_ip = event
        .pod_ip_str
        .and_then(pod_watcher::parse_pod_ip)
        .or(event.pod_source_ips.ipv4);
    let pod_ip6 = event.pod_source_ips.ipv6;
    let cgroup_path = cgroup::resolve_pod_cgroup_path(&config.cgroup_root, pod_uid)
        .map(|p| p.to_string_lossy().to_string());
    // Production: the kube-rs caller sets `veth_iface_override = None`. Resolve
    // from an exact `/32` or `/128` host route for the registry-published pod
    // address to a dedicated host-side peer. A pod's sysfs view is
    // workload-controlled and cannot establish veth ownership, and a shared CNI
    // device (`cni0`, `cilium_host`) would leave pod-to-pod frames unguarded, so
    // an unresolved pod is refused below rather than attached elsewhere.
    // Tests supply a synthetic name so the post-65606d87 inbound-tc invariant
    // is satisfied without a real pod / Linux kernel.
    let veth_iface = event
        .veth_iface_override
        .map(|s| s.to_string())
        .or_else(|| veth::discover_dedicated_veth_for_pod(pod_ip, pod_ip6));

    if !pod_states.contains_key(pod_uid)
        && has_failed_pod_enrollment_attempt(&state_key)
        && !cni_owned_claims_for_pod(pod_states, pod_uid).is_empty()
    {
        // A prior sandbox-replacement pass removed live state but could not
        // durably retire the old CNI claim. Re-drive that teardown before any
        // replacement enrollment can publish new state under the old
        // generation's ownership. After a restart this also matches a running
        // pod whose first re-enrollment failed (rehydrated claim plus a failed
        // attempt), so the earlier generation's pinned links are kept: only
        // this pod's own successful enrollment or a real removal releases them.
        handle_pod_removed_inner(backend, pod_states, config, metrics, pod_uid, false);
        if has_pending_removal_blocking_failure(&state_key)
            || !cni_owned_claims_for_pod(pod_states, pod_uid).is_empty()
        {
            remember_failed_pod_enrollment_preserving_cleanup(
                &state_key,
                pod_enrollment_attempt_signature(event, pod_ip, &cgroup_path, &veth_iface),
                RetryablePodEnrollment::from_event(event),
                prior_cleanup_state.as_ref(),
            );
            return;
        }
    }

    if let Some(mut state) = pod_states.get_mut(pod_uid) {
        let attachment_target_changed = state.cgroup_path != cgroup_path
            || veth_iface
                .as_ref()
                .is_some_and(|iface| state.veth_iface.as_ref() != Some(iface));
        if attachment_target_changed {
            drop(state);
            handle_pod_removed(backend, pod_states, config, metrics, pod_uid);
            if has_pending_removal_blocking_failure(&state_key)
                || !cni_owned_claims_for_pod(pod_states, pod_uid).is_empty()
            {
                // Do not enroll a replacement over durable evidence for the
                // old attachment while teardown is partial. The periodic
                // removal and enrollment retry loops converge it in that
                // order; GC remains fenced by this failed CNI-owned enrollment
                // record in the meantime.
                remember_failed_pod_enrollment_preserving_cleanup(
                    &state_key,
                    pod_enrollment_attempt_signature(event, pod_ip, &cgroup_path, &veth_iface),
                    RetryablePodEnrollment::from_event(event),
                    prior_cleanup_state.as_ref(),
                );
                return;
            }
        } else {
            let previous_node_probe_ports = state.node_probe_ports.clone();
            let pod_ip_reconcile = reconcile_existing_pod_ip(
                backend, config, metrics, &state_key, pod_uid, pod_ip, &mut state,
            );
            let had_pod_ip6 = state.pod_ip6.is_some();
            let pod_ip6_reconcile = reconcile_existing_pod_ip6(
                backend, config, metrics, &state_key, pod_uid, pod_ip6, &mut state,
            );
            if !had_pod_ip6 {
                warn_if_pod_ipv6_outside_capture_ranges(config, &state);
            }
            // Runs AFTER both pod-IP reconcilers so it works against the pod's
            // current addresses: an event that changes the pod IP *and* narrows
            // `containerPorts` moves the old scope with the address first, then
            // converges the scope itself here.
            let inbound_redirect_reconcile = reconcile_existing_pod_inbound_redirect(
                backend,
                config,
                metrics,
                &state_key,
                pod_uid,
                &event.inbound_redirect_ports,
                &mut state,
            );
            reconcile_existing_pod_include_ports(
                backend,
                metrics,
                pod_uid,
                event.annotations,
                &mut state,
            );
            reconcile_existing_pod_workload_identity(
                backend,
                config,
                pod_uid,
                namespace,
                event.service_account,
                &mut state,
            );
            let node_probe_reconcile = reconcile_existing_node_probe_ports(
                backend,
                metrics,
                &state_key,
                pod_uid,
                &event.node_probe_ports,
                &mut state,
            );
            let mut registry_publish_succeeded = true;
            if !pod_ip_reconcile.pod_ip_update_failed
                && !pod_ip6_reconcile.pod_ip_update_failed
                && let (Some(dir), Some(cgroup)) = (
                    &config.node_waypoint_pod_registry_dir,
                    state.cgroup_path.as_deref(),
                )
            {
                let source_identity = build_workload_spiffe_id(
                    namespace,
                    event.service_account.unwrap_or("default"),
                    &config.trust_domain,
                );
                registry_publish_succeeded = publish_pod_registry(
                    dir,
                    pod_uid,
                    cgroup,
                    event.pod_source_ips,
                    source_identity.as_ref(),
                );
            }
            let current_pod_ip = state.pod_ip;
            let current_pod_ip6 = state.pod_ip6;
            let stale_node_probe_ports = node_probe_reconcile.stale_probe_ports.clone();
            debug!(
                pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
                pod_name = %crate::startup::sanitize_k8s_identifier(pod_name),
                inbound_redirect_retry_pending = inbound_redirect_reconcile.update_failed,
                "Pod already enrolled, reconciled state"
            );
            drop(state);
            // Before the recovery check, so a failed removal's durable blocker
            // is visible to it.
            remove_abandoned_pod_ip_targets(
                backend,
                pod_states,
                metrics,
                pod_uid,
                &pod_ip_reconcile.abandoned_pod_ips,
                &pod_ip6_reconcile.abandoned_pod_ips,
                "abandoned pod IP move",
            );
            if pod_ip_reconcile.recovered_pending_failure
                || pod_ip6_reconcile.recovered_pending_failure
                || node_probe_reconcile.recovered_pending_failure
                || inbound_redirect_reconcile.recovered_pending_failure
            {
                clear_partial_capture_state_if_recovered(pod_states, metrics);
            }
            if let Some(ip) = pod_ip_reconcile.stale_pod_ip {
                remove_node_probe_ports_for_ip(
                    backend,
                    pod_states,
                    metrics,
                    pod_uid,
                    std::net::IpAddr::V4(ip),
                    &previous_node_probe_ports,
                    "pod IP changed",
                );
                remove_pod_ip_if_unowned(
                    backend,
                    pod_states,
                    metrics,
                    pod_uid,
                    ip,
                    "pod IP changed",
                );
            }
            if let Some(ip) = pod_ip6_reconcile.stale_pod_ip {
                remove_node_probe_ports_for_ip(
                    backend,
                    pod_states,
                    metrics,
                    pod_uid,
                    std::net::IpAddr::V6(ip),
                    &previous_node_probe_ports,
                    "pod IPv6 changed",
                );
                remove_pod_ip6_if_unowned(
                    backend,
                    pod_states,
                    metrics,
                    pod_uid,
                    ip,
                    "pod IPv6 changed",
                );
            }
            if !stale_node_probe_ports.is_empty() {
                if let Some(ip) = current_pod_ip {
                    remove_node_probe_ports_for_ip(
                        backend,
                        pod_states,
                        metrics,
                        pod_uid,
                        std::net::IpAddr::V4(ip),
                        &stale_node_probe_ports,
                        "probe ports changed",
                    );
                }
                if let Some(ip) = current_pod_ip6 {
                    remove_node_probe_ports_for_ip(
                        backend,
                        pod_states,
                        metrics,
                        pod_uid,
                        std::net::IpAddr::V6(ip),
                        &stale_node_probe_ports,
                        "probe ports changed",
                    );
                }
            }
            let cleanup_snapshot_result = refresh_cni_owned_cleanup_snapshot(pod_states, pod_uid);
            if cleanup_snapshot_result.is_ok() && registry_publish_succeeded {
                forget_failed_pod_enrollment(&state_key);
            } else {
                if let Err(error) = cleanup_snapshot_result {
                    warn!(
                        pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
                        error = %crate::startup::sanitize_startup_scalar(&error),
                        "Failed to persist refreshed CNI cleanup ownership; GC will retry after reconciliation"
                    );
                    metrics.record_attach_error();
                }
                if !registry_publish_succeeded {
                    metrics.record_attach_error();
                }
                if let Some(current_state) = pod_states.get(pod_uid) {
                    remember_failed_pod_enrollment_with_merged_cleanup_state(
                        &state_key,
                        pod_enrollment_attempt_signature(event, pod_ip, &cgroup_path, &veth_iface),
                        RetryablePodEnrollment::from_event(event),
                        prior_cleanup_state.as_ref(),
                        current_state.value(),
                    );
                }
            }
            return;
        }
    }

    let attempt_signature =
        pod_enrollment_attempt_signature(event, pod_ip, &cgroup_path, &veth_iface);
    if !bypass_retry_backoff && recently_failed_pod_enrollment(&state_key, &attempt_signature) {
        debug!(
            pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
            pod_name = %crate::startup::sanitize_k8s_identifier(pod_name), namespace = %crate::startup::sanitize_k8s_identifier(namespace), "Skipping repeated pod enrollment attempt during retry backoff"
        );
        return;
    }
    if bypass_retry_backoff {
        forget_failed_pod_enrollment(&state_key);
    }

    // Owned event snapshot stored alongside the failed-enrollment record so the
    // periodic retry loop in `run_with_pod_stream` can re-drive this enrollment
    // once the backoff window expires, even if no further pod/CNI event arrives
    // for this pod. Cheap to build but only needed on the cold failure paths
    // below, so each `remember_failed_pod_enrollment` call clones it.
    let enrollment_snapshot = RetryablePodEnrollment::from_event(event);

    if config.capture_config.udp_capture_enabled && pod_ip.is_none() && pod_ip6.is_none() {
        warn!(
            pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
            pod_name = %crate::startup::sanitize_k8s_identifier(pod_name),
            namespace = %crate::startup::sanitize_k8s_identifier(namespace),
            "Ambient UDP enrollment has no pod source IP yet; deferring until the readiness guard can be keyed"
        );
        metrics.record_attach_error();
        remember_failed_pod_enrollment_preserving_cleanup(
            &state_key,
            attempt_signature,
            enrollment_snapshot,
            prior_cleanup_state.as_ref(),
        );
        return;
    }

    let mut state = PodAttachmentState {
        pod_uid: pod_uid.to_string(),
        pod_name: pod_name.to_string(),
        namespace: namespace.to_string(),
        pod_ip,
        pod_ip6,
        cgroup_path: cgroup_path.clone(),
        veth_iface: veth_iface.clone(),
        attached: false,
        include_ports_cgroup_ids: Vec::new(),
        include_ports_policy: None,
        workload_identity_cgroup_ids: Vec::new(),
        node_probe_ports: event.node_probe_ports.clone(),
        inbound_redirect_ports: Vec::new(),
    };

    // A same-UID sandbox replacement must never inherit the old producer's
    // readiness. Close the BPF UDP gate before publishing the new registry
    // entry; the producer will publish a fresh marker only after its guard and
    // TPROXY socket/rules are live.
    if udp_readiness_reconcile_enabled(config)
        && let Some(dir) = &config.node_waypoint_pod_registry_dir
    {
        if !remove_pod_ready_marker(dir, pod_uid) {
            metrics.record_attach_error();
            remember_failed_pod_enrollment_preserving_cleanup(
                &state_key,
                attempt_signature,
                enrollment_snapshot,
                prior_cleanup_state.as_ref(),
            );
            return;
        }
        // A live pod can leave and later re-enter mesh enrollment with the same
        // Kubernetes UID. It must not inherit the prior removal's durable proof,
        // which would let an old proxy request authorize teardown after this
        // enrollment opens the host gate again.
        if !remove_udp_gate_cleaned_proof(dir, pod_uid) {
            metrics.record_attach_error();
            remember_failed_pod_enrollment_preserving_cleanup(
                &state_key,
                attempt_signature,
                enrollment_snapshot,
                prior_cleanup_state.as_ref(),
            );
            return;
        }
    }

    if let Some(ref cgroup) = cgroup_path {
        // Seed per-cgroup policy maps before connect hooks can run. Otherwise
        // the first connection from an annotated pod can observe missing
        // `includeOutboundPorts` policy and fall back to the node-wide capture
        // shape before the enrollment path writes the pod-specific map entry.
        if let Some(applied) =
            apply_include_outbound_ports(backend, pod_uid, cgroup, event.annotations)
        {
            state.include_ports_cgroup_ids = applied.cgroup_ids;
            state.include_ports_policy = Some(applied.policy);
        }
        state.workload_identity_cgroup_ids = apply_workload_identity(
            backend,
            config,
            pod_uid,
            namespace,
            event.service_account,
            cgroup,
        );

        // Attach cgroup programs before marking the pod enrolled. When outbound
        // capture is disabled (FERRUM_MESH_OUTBOUND_LISTEN_ADDR port 0), the
        // connect hooks are intentionally omitted and egress flows normally.
        // Otherwise attach both connect hooks up front, including NodeWaypoint
        // in-netns mode: delaying them until the mesh proxy listener is ready
        // would leave a startup window where egress bypasses mesh_authz entirely.
        // Attaching immediately is fail-closed until the proxy opens the
        // pod-loopback listener (connects may be refused, but they cannot bypass
        // policy).
        //
        // The bind hooks go first: once a connect hook redirects to the capture
        // port, no process of the pod may still be able to take that port. They
        // have nothing to guard when outbound capture is off.
        let outbound_enabled = config.capture_config.outbound_capture_enabled;
        let programs: &[&str] = if !outbound_enabled {
            &["ferrum_getpeername4", "ferrum_getpeername6"]
        } else {
            &[
                "ferrum_bind4",
                "ferrum_bind6",
                "ferrum_connect4",
                "ferrum_connect6",
                "ferrum_getpeername4",
                "ferrum_getpeername6",
            ]
        };
        let mut attach_ok = true;
        for prog in programs {
            if let Err(e) = backend.attach_cgroup(pod_uid, cgroup, prog) {
                warn!(pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid), program = prog, error = %crate::startup::sanitize_startup_scalar(&e), "Failed to attach cgroup program");
                metrics.record_attach_error();
                attach_ok = false;
                break;
            }
        }
        if attach_ok {
            // Seed the source-IP lifecycle flags BEFORE attaching tc. Once the
            // classifier is live its lookup therefore cannot miss and allow a
            // pre-producer UDP datagram through.
            if config.capture_config.udp_capture_enabled {
                let info = pod_map_info(config, false);
                if let Some(ip) = pod_ip
                    && let Err(e) = backend.update_pod_ip(ip, &info)
                {
                    warn!(pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid), ip = %crate::startup::sanitize_k8s_identifier(ip), error = %crate::startup::sanitize_startup_scalar(&e), "Failed to arm UDP enrollment guard");
                    metrics.record_attach_error();
                    cleanup_partial_pod_enrollment(backend, pod_states, metrics, pod_uid, &state);
                    remember_failed_pod_enrollment_with_merged_cleanup_state(
                        &state_key,
                        attempt_signature,
                        enrollment_snapshot.clone(),
                        prior_cleanup_state.as_ref(),
                        &state,
                    );
                    return;
                }
                if let Some(ip) = pod_ip6
                    && let Err(e) = backend.update_pod_ip6(ip, &info)
                {
                    warn!(pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid), ip = %crate::startup::sanitize_k8s_identifier(ip), error = %crate::startup::sanitize_startup_scalar(&e), "Failed to arm IPv6 UDP enrollment guard");
                    metrics.record_attach_error();
                    cleanup_partial_pod_enrollment(backend, pod_states, metrics, pod_uid, &state);
                    remember_failed_pod_enrollment_with_merged_cleanup_state(
                        &state_key,
                        attempt_signature,
                        enrollment_snapshot.clone(),
                        prior_cleanup_state.as_ref(),
                        &state,
                    );
                    return;
                }
            }
            let Some(ref iface) = veth_iface else {
                warn!(
                    pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
                    pod_name = %crate::startup::sanitize_k8s_identifier(pod_name),
                    namespace = %crate::startup::sanitize_k8s_identifier(namespace),
                    "Could not resolve pod veth interface, skipping attachment"
                );
                metrics.record_attach_error();
                cleanup_partial_pod_enrollment(backend, pod_states, metrics, pod_uid, &state);
                remember_failed_pod_enrollment_with_merged_cleanup_state(
                    &state_key,
                    attempt_signature,
                    enrollment_snapshot.clone(),
                    prior_cleanup_state.as_ref(),
                    &state,
                );
                return;
            };

            for direction in [TcAttachDirection::Ingress, TcAttachDirection::Egress] {
                if let Err(e) = backend.attach_tc(pod_uid, iface, "ferrum_tc_inbound", direction) {
                    warn!(
                        pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
                        iface = %crate::startup::sanitize_interface_name(iface),
                        direction = direction.as_str(),
                        error = %crate::startup::sanitize_startup_scalar(&e),
                        "Failed to attach tc program"
                    );
                    metrics.record_attach_error();
                    cleanup_partial_pod_enrollment(backend, pod_states, metrics, pod_uid, &state);
                    remember_failed_pod_enrollment_with_merged_cleanup_state(
                        &state_key,
                        attempt_signature,
                        enrollment_snapshot.clone(),
                        prior_cleanup_state.as_ref(),
                        &state,
                    );
                    return;
                }
            }
            // NodeWaypoint inbound relay dials this pod from a node-local source
            // address, so an enrolled pod whose address family has no trusted
            // node source IP would have its relay dial silently dropped by the
            // source-bound guard. Surface that per family so a dual-stack install
            // that configured only one family's source IP reports degraded rather
            // than black-holing the other family. (The all-empty case already
            // fails closed at startup in `initialize_backend`.)
            if config.capture_contract.proxy_mode == NodeAgentProxyMode::NodeWaypoint {
                if pod_ip.is_some() && !backend.has_node_source_ipv4() {
                    warn!(
                        pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
                        "NodeWaypoint enrolled an IPv4 pod but no trusted IPv4 node source IP is \
                         configured (FERRUM_NODE_AGENT_NODE_IP / FERRUM_NODE_AGENT_NODE_IPS); the \
                         inbound relay dial to this pod will be dropped until an IPv4 node source \
                         IP is added"
                    );
                    metrics.set_topology_degraded("node_waypoint_node_source_ipv4_missing");
                }
                if pod_ip6.is_some() && !backend.has_node_source_ipv6() {
                    warn!(
                        pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
                        "NodeWaypoint enrolled an IPv6 pod but no trusted IPv6 node source IP is \
                         configured (FERRUM_NODE_AGENT_NODE_IP / FERRUM_NODE_AGENT_NODE_IPS); the \
                         inbound relay dial to this pod will be dropped until an IPv6 node source \
                         IP is added"
                    );
                    metrics.set_topology_degraded("node_waypoint_node_source_ipv6_missing");
                }
            }
            // Inbound tc ingress redirect scope (issue #3287). The
            // `(pod address, port)` entries MUST land before the pod-IP map
            // entry carries the redirect flag: the classifier requires both,
            // and flagging first would open a window where in-scope traffic
            // fails closed (dropped) because no port entry exists yet.
            //
            // A pod that declares no inbound TCP port is deliberately NOT
            // flagged — there is nothing for the relay to terminate, so the
            // pre-existing direct-pod guard stays its only inbound control.
            let redirect_ports = if config.capture_contract.ingress_redirect_enabled() {
                event.inbound_redirect_ports.as_slice()
            } else {
                &[][..]
            };
            // IPv6 scope is published only when the capture listener can
            // actually accept IPv6 (a `[::]` bind). Under an IPv4-only
            // `0.0.0.0` bind the classifier's v6 wildcard lookup can never
            // resolve the listener, so an in-scope v6 packet would be
            // dropped fail-closed; leaving v6 out of scope keeps it on the
            // pre-existing direct-pod guard instead.
            //
            // The two families therefore get INDEPENDENT flags below: a shared
            // boolean would pair an IPv4-only scope with a true IPv6 flag, and
            // a pinned-map entry left by a prior dual-stack configuration would
            // then combine that flag with stale v6 scope and black-hole IPv6.
            let redirect_pod_v4 = !redirect_ports.is_empty();
            let redirect_pod_v6 =
                redirect_pod_v4 && config.capture_contract.ingress_capture_supports_ipv6;
            if redirect_pod_v4 {
                let mut scope_result = Ok(());
                if let Some(ip) = pod_ip {
                    scope_result = backend.update_pod_inbound_ports(ip, redirect_ports);
                }
                if scope_result.is_ok()
                    && let Some(ip) = pod_ip6
                {
                    scope_result = if redirect_pod_v6 {
                        backend.update_pod_inbound_ports6(ip, redirect_ports)
                    } else {
                        // Explicitly clear rather than skip: the scope map is
                        // pinned, so a prior dual-stack generation's entries for
                        // this address would otherwise survive into an IPv4-only
                        // configuration.
                        backend.clear_pod_inbound_ports6(ip)
                    };
                }
                if let Err(e) = scope_result {
                    warn!(
                        pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
                        redirect_ports = %crate::startup::sanitize_startup_scalar(format_args!("{:?}", redirect_ports)),
                        error = %crate::startup::sanitize_startup_scalar(&e),
                        "Failed to write the inbound redirect scope; the pod is not enrolled for \
                         inbound capture"
                    );
                    metrics.record_attach_error();
                    cleanup_partial_pod_enrollment(backend, pod_states, metrics, pod_uid, &state);
                    remember_failed_pod_enrollment_with_merged_cleanup_state(
                        &state_key,
                        attempt_signature,
                        enrollment_snapshot.clone(),
                        prior_cleanup_state.as_ref(),
                        &state,
                    );
                    return;
                }
            } else {
                // Converge a pod that USED to declare inbound ports (or that
                // lost the redirect on reload) back to un-redirected, so a
                // narrowed spec never leaves a stale redirectable port.
                if let Some(ip) = pod_ip
                    && let Err(e) = backend.clear_pod_inbound_ports(ip)
                {
                    warn!(pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid), ip = %crate::startup::sanitize_k8s_identifier(ip), error = %crate::startup::sanitize_startup_scalar(&e), "Failed to clear stale inbound redirect scope");
                }
                if let Some(ip) = pod_ip6
                    && let Err(e) = backend.clear_pod_inbound_ports6(ip)
                {
                    warn!(pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid), ip = %crate::startup::sanitize_k8s_identifier(ip), error = %crate::startup::sanitize_startup_scalar(&e), "Failed to clear stale IPv6 inbound redirect scope");
                }
            }

            // Record the scope on the tracked state: every later rewrite of the
            // pod-IP map entry restores the flag from here, and teardown uses it
            // as the removal baseline.
            state.inbound_redirect_ports = redirect_ports.to_vec();
            if let Some(ip) = pod_ip {
                let info = pod_map_info(config, false).with_inbound_redirect(redirect_pod_v4);
                if let Err(e) = backend.update_pod_ip(ip, &info) {
                    warn!(pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid), ip = %crate::startup::sanitize_k8s_identifier(ip), error = %crate::startup::sanitize_startup_scalar(&e), "Failed to update pod IP map");
                    metrics.record_attach_error();
                    cleanup_partial_pod_enrollment(backend, pod_states, metrics, pod_uid, &state);
                    remember_failed_pod_enrollment_with_merged_cleanup_state(
                        &state_key,
                        attempt_signature,
                        enrollment_snapshot.clone(),
                        prior_cleanup_state.as_ref(),
                        &state,
                    );
                    return;
                }
            }
            if let Some(ip) = pod_ip6 {
                let info = pod_map_info(config, false).with_inbound_redirect(redirect_pod_v6);
                if let Err(e) = backend.update_pod_ip6(ip, &info) {
                    warn!(pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid), ip = %crate::startup::sanitize_k8s_identifier(ip), error = %crate::startup::sanitize_startup_scalar(&e), "Failed to update pod IPv6 map");
                    metrics.record_attach_error();
                    cleanup_partial_pod_enrollment(backend, pod_states, metrics, pod_uid, &state);
                    remember_failed_pod_enrollment_with_merged_cleanup_state(
                        &state_key,
                        attempt_signature,
                        enrollment_snapshot.clone(),
                        prior_cleanup_state.as_ref(),
                        &state,
                    );
                    return;
                }
            }
            if let Err(e) = apply_node_probe_ports(backend, pod_uid, &state) {
                warn!(pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid), error = %crate::startup::sanitize_startup_scalar(&e), "Failed to update node probe-port maps");
                metrics.record_attach_error();
                cleanup_partial_pod_enrollment(backend, pod_states, metrics, pod_uid, &state);
                remember_failed_pod_enrollment_with_merged_cleanup_state(
                    &state_key,
                    attempt_signature,
                    enrollment_snapshot.clone(),
                    prior_cleanup_state.as_ref(),
                    &state,
                );
                return;
            }
            state.attached = true;
            metrics.pods_enrolled.fetch_add(1, Ordering::Relaxed);
            info!(
                pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
                pod_name = %crate::startup::sanitize_k8s_identifier(pod_name),
                namespace = %crate::startup::sanitize_k8s_identifier(namespace),
                pod_ip = %crate::startup::sanitize_k8s_identifier(pod_ip.map_or_else(|| "none".to_string(), |ip| ip.to_string())),
                pod_ip6 = %crate::startup::sanitize_k8s_identifier(pod_ip6.map_or_else(|| "none".to_string(), |ip| ip.to_string())),
                include_ports_cgroups = state.include_ports_cgroup_ids.len(),
                workload_identity_cgroups = state.workload_identity_cgroup_ids.len(),
                "Pod enrolled for eBPF capture"
            );
            warn_if_pod_ipv6_outside_capture_ranges(config, &state);
        } else {
            cleanup_partial_pod_enrollment(backend, pod_states, metrics, pod_uid, &state);
            remember_failed_pod_enrollment_with_merged_cleanup_state(
                &state_key,
                attempt_signature,
                enrollment_snapshot,
                prior_cleanup_state.as_ref(),
                &state,
            );
        }
    } else {
        warn!(
            pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
            pod_name = %crate::startup::sanitize_k8s_identifier(pod_name), "Could not resolve cgroup path, skipping attachment"
        );
        metrics.record_attach_error();
        remember_failed_pod_enrollment_preserving_cleanup(
            &state_key,
            attempt_signature,
            enrollment_snapshot,
            prior_cleanup_state.as_ref(),
        );
        return;
    }

    if state.attached {
        forget_failed_pod_enrollment(&state_key);
        if forget_capture_failure(&state_key, &CaptureFailureOp::PodDetach) {
            debug!(
                pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
                "Cleared superseded detach failure after same-UID pod re-enrollment"
            );
        }
        if let Some(ip) = pod_ip {
            forget_pending_pod_ip_remove_failures_for_ip(pod_states, ip);
        }
        if let Some(ip) = pod_ip6 {
            forget_pending_pod_ip_remove_failures_for_ip(pod_states, ip);
        }
        clear_partial_capture_state_if_recovered(pod_states, metrics);
        pod_states.insert(pod_uid.to_string(), state);
        // This generation's own capture hooks, guard, and pod maps are live,
        // so the links an earlier generation pinned to keep the pod enforced
        // across the restart can go (GHSA-7q68-vc4h-r27x).
        release_adopted_pod_links(backend, metrics, pod_uid, "pod re-enrolled");
        if let Err(error) = refresh_cni_owned_cleanup_snapshot(pod_states, pod_uid) {
            warn!(
                pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
                error = %crate::startup::sanitize_startup_scalar(&error),
                "Failed to persist refreshed CNI cleanup ownership; GC will retry after reconciliation"
            );
            metrics.record_attach_error();
            if let Some(current_state) = pod_states.get(pod_uid) {
                remember_failed_pod_enrollment_with_merged_cleanup_state(
                    &state_key,
                    pod_enrollment_attempt_signature(event, pod_ip, &cgroup_path, &veth_iface),
                    RetryablePodEnrollment::from_event(event),
                    prior_cleanup_state.as_ref(),
                    current_state.value(),
                );
            }
        }
        // Publish to the in-netns capture registry only AFTER enrollment fully
        // succeeded (programs attached, pod-IP + identity written), so a failed
        // or partial enrollment never leaves a stale entry that would make the
        // mesh proxy open a listener for a pod that was never captured. Removal
        // is handled by `handle_pod_removed`. Gated on the registry being
        // configured (in-netns listeners + NodeWaypoint topology).
        let mut registry_publish_succeeded = true;
        if let (Some(dir), Some(cgroup_path_value)) = (
            &config.node_waypoint_pod_registry_dir,
            cgroup_path.as_deref(),
        ) {
            let source_identity = build_workload_spiffe_id(
                namespace,
                event.service_account.unwrap_or("default"),
                &config.trust_domain,
            );
            registry_publish_succeeded = publish_pod_registry(
                dir,
                pod_uid,
                cgroup_path_value,
                event.pod_source_ips,
                source_identity.as_ref(),
            );
        }
        if !registry_publish_succeeded {
            metrics.record_attach_error();
            if let Some(current_state) = pod_states.get(pod_uid) {
                remember_failed_pod_enrollment_with_merged_cleanup_state(
                    &state_key,
                    pod_enrollment_attempt_signature(event, pod_ip, &cgroup_path, &veth_iface),
                    RetryablePodEnrollment::from_event(event),
                    prior_cleanup_state.as_ref(),
                    current_state.value(),
                );
            }
        }
    }
}

#[derive(Debug)]
struct PodIpReconcileResult<Ip> {
    stale_pod_ip: Option<Ip>,
    /// Targets of earlier failed moves that the converged address superseded.
    /// Their scope (and any pod-IP entry) may have been written, so the caller
    /// removes them once it no longer holds the pod's state guard.
    abandoned_pod_ips: Vec<Ip>,
    recovered_pending_failure: bool,
    pod_ip_update_failed: bool,
}

impl<Ip> Default for PodIpReconcileResult<Ip> {
    fn default() -> Self {
        Self {
            stale_pod_ip: None,
            abandoned_pod_ips: Vec::new(),
            recovered_pending_failure: false,
            pod_ip_update_failed: false,
        }
    }
}

/// IPv4 targets of pending failed pod-IP moves for one pod-state identity.
fn pending_pod_ip_update_targets(state_key: &str) -> Vec<std::net::Ipv4Addr> {
    PENDING_CAPTURE_FAILURES
        .get(state_key)
        .map(|record| {
            record
                .iter()
                .filter_map(|op| match op {
                    CaptureFailureOp::PodIpUpdate(ip) => Some(*ip),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

/// IPv6 targets of pending failed pod-IP moves for one pod-state identity.
fn pending_pod_ip6_update_targets(state_key: &str) -> Vec<std::net::Ipv6Addr> {
    PENDING_CAPTURE_FAILURES
        .get(state_key)
        .map(|record| {
            record
                .iter()
                .filter_map(|op| match op {
                    CaptureFailureOp::PodIp6Update(ip) => Some(*ip),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Remove the pod-IP entry and redirect scope a failed pod-IP move may have
/// written at addresses the pod no longer moves to. Ownership by another
/// tracked pod is respected, and a failed removal is queued as a durable
/// `PodIpRemove` blocker by the removal helpers. Must be called without
/// holding a `pod_states` guard.
fn remove_abandoned_pod_ip_targets(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    metrics: &NodeAgentMetrics,
    pod_uid: &str,
    abandoned_v4: &[std::net::Ipv4Addr],
    abandoned_v6: &[std::net::Ipv6Addr],
    removal_reason: &'static str,
) {
    for ip in abandoned_v4 {
        remove_pod_ip_if_unowned(backend, pod_states, metrics, pod_uid, *ip, removal_reason);
    }
    for ip in abandoned_v6 {
        remove_pod_ip6_if_unowned(backend, pod_states, metrics, pod_uid, *ip, removal_reason);
    }
}

#[derive(Debug, Default)]
struct NodeProbePortReconcileResult {
    recovered_pending_failure: bool,
    stale_probe_ports: Vec<u16>,
}

fn reconcile_existing_node_probe_ports(
    backend: &mut dyn EbpfBackend,
    metrics: &NodeAgentMetrics,
    state_key: &str,
    pod_uid: &str,
    desired_ports: &[u16],
    state: &mut PodAttachmentState,
) -> NodeProbePortReconcileResult {
    let stale_probe_ports: Vec<u16> = state
        .node_probe_ports
        .iter()
        .copied()
        .filter(|port| !desired_ports.contains(port))
        .collect();
    let mut desired_state = state.clone();
    desired_state.node_probe_ports = desired_ports.to_vec();
    if let Err(e) = apply_node_probe_ports_collecting(backend, pod_uid, &desired_state) {
        for port in e.applied_ports {
            remember_applied_node_probe_port(&mut state.node_probe_ports, port);
        }
        warn!(
            pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
            error = %crate::startup::sanitize_startup_scalar(&e.message),
            "Failed to reconcile node probe-port maps for existing pod"
        );
        metrics.record_attach_error();
        forget_pending_node_probe_port_update_failures_for_state(state_key);
        remember_capture_failure(
            state_key,
            CaptureFailureOp::NodeProbePortUpdate {
                desired_ports: normalized_node_probe_ports(desired_ports),
            },
        );
        return NodeProbePortReconcileResult {
            recovered_pending_failure: false,
            stale_probe_ports: Vec::new(),
        };
    }

    let recovered_pending_failure =
        forget_pending_node_probe_port_update_failures_for_state(state_key) > 0;
    state.node_probe_ports = desired_ports.to_vec();
    NodeProbePortReconcileResult {
        recovered_pending_failure,
        stale_probe_ports,
    }
}

fn reconcile_existing_pod_ip(
    backend: &mut dyn EbpfBackend,
    config: &NodeAgentConfig,
    metrics: &NodeAgentMetrics,
    state_key: &str,
    pod_uid: &str,
    pod_ip: Option<std::net::Ipv4Addr>,
    state: &mut PodAttachmentState,
) -> PodIpReconcileResult<std::net::Ipv4Addr> {
    let Some(new_ip) = pod_ip else {
        return PodIpReconcileResult::default();
    };
    // A failed move may have written scope (and the pod-IP entry) at its
    // target while the tracked address stayed put. While any such record is
    // pending, an event naming the tracked address must not return early: it
    // re-converges that address and retires the abandoned target (#7025).
    let pending_targets = pending_pod_ip_update_targets(state_key);
    if state.pod_ip == Some(new_ip) && pending_targets.is_empty() {
        return PodIpReconcileResult::default();
    }

    // A pod IP change moves the redirect scope with it: the scope map is keyed
    // by address, so the entries must be re-created under `new_ip` before the
    // pod-IP entry advertises the flag, and the old address cleared afterwards.
    let redirect_ports = state.inbound_redirect_ports.clone();
    if !redirect_ports.is_empty()
        && let Err(e) = backend.update_pod_inbound_ports(new_ip, &redirect_ports)
    {
        warn!(
            pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
            new_ip = %crate::startup::sanitize_k8s_identifier(new_ip),
            error = %crate::startup::sanitize_startup_scalar(&e),
            "Failed to move the inbound redirect scope to the pod's new IP"
        );
        metrics.record_attach_error();
        remember_capture_failure(state_key, CaptureFailureOp::PodIpUpdate(new_ip));
        return PodIpReconcileResult {
            pod_ip_update_failed: true,
            ..PodIpReconcileResult::default()
        };
    }
    let info = pod_map_info(config, udp_ready_marker_exists(config, pod_uid))
        .with_inbound_redirect(!redirect_ports.is_empty());
    if let Err(e) = backend.update_pod_ip(new_ip, &info) {
        warn!(pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid), new_ip = %crate::startup::sanitize_k8s_identifier(new_ip), error = %crate::startup::sanitize_startup_scalar(&e), "Failed to update pod IP map for existing pod");
        metrics.record_attach_error();
        remember_capture_failure(state_key, CaptureFailureOp::PodIpUpdate(new_ip));
        return PodIpReconcileResult {
            pod_ip_update_failed: true,
            ..PodIpReconcileResult::default()
        };
    }
    forget_capture_failures_matching(state_key, |op| {
        matches!(op, CaptureFailureOp::PodIpUpdate(_))
    });
    let old_ip = state.pod_ip;
    state.pod_ip = Some(new_ip);
    let abandoned_pod_ips = pending_targets
        .into_iter()
        .filter(|ip| *ip != new_ip && Some(*ip) != old_ip)
        .collect();
    PodIpReconcileResult {
        stale_pod_ip: old_ip.filter(|ip| *ip != new_ip),
        abandoned_pod_ips,
        recovered_pending_failure: true,
        pod_ip_update_failed: false,
    }
}

fn reconcile_existing_pod_ip6(
    backend: &mut dyn EbpfBackend,
    config: &NodeAgentConfig,
    metrics: &NodeAgentMetrics,
    state_key: &str,
    pod_uid: &str,
    pod_ip: Option<std::net::Ipv6Addr>,
    state: &mut PodAttachmentState,
) -> PodIpReconcileResult<std::net::Ipv6Addr> {
    let Some(new_ip) = pod_ip else {
        return PodIpReconcileResult::default();
    };
    // Same pending-move contract as the IPv4 reconcile (#7025).
    let pending_targets = pending_pod_ip6_update_targets(state_key);
    if state.pod_ip6 == Some(new_ip) && pending_targets.is_empty() {
        return PodIpReconcileResult::default();
    }

    // Gated on the capture listener's family for the same reason enrollment is:
    // an IPv4-only bind is invisible to the classifier's IPv6 wildcard lookup.
    let redirect_ports = if config.capture_contract.ingress_capture_supports_ipv6 {
        state.inbound_redirect_ports.clone()
    } else {
        Vec::new()
    };
    if !redirect_ports.is_empty()
        && let Err(e) = backend.update_pod_inbound_ports6(new_ip, &redirect_ports)
    {
        warn!(
            pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
            new_ip = %crate::startup::sanitize_k8s_identifier(new_ip),
            error = %crate::startup::sanitize_startup_scalar(&e),
            "Failed to move the IPv6 inbound redirect scope to the pod's new IP"
        );
        metrics.record_attach_error();
        remember_capture_failure(state_key, CaptureFailureOp::PodIp6Update(new_ip));
        return PodIpReconcileResult {
            pod_ip_update_failed: true,
            ..PodIpReconcileResult::default()
        };
    }
    let info = pod_map_info(config, udp_ready_marker_exists(config, pod_uid))
        .with_inbound_redirect(!redirect_ports.is_empty());
    if let Err(e) = backend.update_pod_ip6(new_ip, &info) {
        warn!(pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid), new_ip = %crate::startup::sanitize_k8s_identifier(new_ip), error = %crate::startup::sanitize_startup_scalar(&e), "Failed to update pod IPv6 map for existing pod");
        metrics.record_attach_error();
        remember_capture_failure(state_key, CaptureFailureOp::PodIp6Update(new_ip));
        return PodIpReconcileResult {
            pod_ip_update_failed: true,
            ..PodIpReconcileResult::default()
        };
    }
    forget_capture_failures_matching(state_key, |op| {
        matches!(op, CaptureFailureOp::PodIp6Update(_))
    });
    let old_ip = state.pod_ip6;
    state.pod_ip6 = Some(new_ip);
    let abandoned_pod_ips = pending_targets
        .into_iter()
        .filter(|ip| *ip != new_ip && Some(*ip) != old_ip)
        .collect();
    PodIpReconcileResult {
        stale_pod_ip: old_ip.filter(|ip| *ip != new_ip),
        abandoned_pod_ips,
        recovered_pending_failure: true,
        pod_ip_update_failed: false,
    }
}

#[derive(Debug, Default)]
struct InboundRedirectReconcileResult {
    /// A deterministic map or pod-IP write failed. The tracked scope is left
    /// unchanged so the next event re-derives the same delta and retries.
    update_failed: bool,
    recovered_pending_failure: bool,
}

/// Bring ONE address family's redirect scope and flag to `desired`.
///
/// The two orderings are not interchangeable, and both exist to avoid a window
/// where a true flag is paired with scope the classifier cannot honour (that
/// combination is a fail-closed DROP, not a pass-through):
///
/// - widening/installing: write the `(pod address, port)` scope FIRST, raise the
///   flag second, so in-scope traffic always finds its port entry;
/// - narrowing to nothing: lower the flag FIRST, clear the scope second.
///
/// A pure narrowing between two non-empty sets is one replacing scope write
/// (the map write replaces the address's whole entry set), so a removed port
/// simply stops matching while the flag stays legitimately true.
fn apply_pod_inbound_redirect_v4(
    backend: &mut dyn EbpfBackend,
    base: PodInfo,
    ip: std::net::Ipv4Addr,
    desired: &[u16],
) -> Result<(), String> {
    if desired.is_empty() {
        backend.update_pod_ip(ip, &base.with_inbound_redirect(false))?;
        backend.clear_pod_inbound_ports(ip)
    } else {
        backend.update_pod_inbound_ports(ip, desired)?;
        backend.update_pod_ip(ip, &base.with_inbound_redirect(true))
    }
}

/// IPv6 counterpart of [`apply_pod_inbound_redirect_v4`], with the same
/// ordering contract.
fn apply_pod_inbound_redirect_v6(
    backend: &mut dyn EbpfBackend,
    base: PodInfo,
    ip: std::net::Ipv6Addr,
    desired: &[u16],
) -> Result<(), String> {
    if desired.is_empty() {
        backend.update_pod_ip6(ip, &base.with_inbound_redirect(false))?;
        backend.clear_pod_inbound_ports6(ip)
    } else {
        backend.update_pod_inbound_ports6(ip, desired)?;
        backend.update_pod_ip6(ip, &base.with_inbound_redirect(true))
    }
}

/// Re-evaluate an already-enrolled pod's inbound tc redirect scope (issue
/// #3287). Kubernetes `Apply` events conflate "added" and "modified", so a
/// spec edit that adds, narrows, or removes `containerPorts` arrives on the
/// already-enrolled path — without this hook the pod would keep the redirect
/// scope it was enrolled with until it was recreated, leaving withdrawn
/// `(pod address, port)` pairs redirect-eligible.
///
/// This is deliberately narrow: it reconciles scope + flags only, never
/// re-attaches programs (the attachment target is unchanged on this path, which
/// is what put us in the already-enrolled branch at all).
///
/// The families are reconciled INDEPENDENTLY: IPv6 desired scope is empty
/// whenever the capture listener cannot accept IPv6, so a v4-only bind both
/// clears any stale v6 scope and keeps the v6 flag false.
///
/// A failed write is a visible, retryable capture failure: the tracked scope is
/// NOT advanced and a pending capture failure is recorded rather than silently
/// claiming success. While that record is pending, the next event rewrites the
/// full scope even if its ports equal the tracked set, because the BPF-written
/// scope may have diverged from it part-way through the failed write.
fn reconcile_existing_pod_inbound_redirect(
    backend: &mut dyn EbpfBackend,
    config: &NodeAgentConfig,
    metrics: &NodeAgentMetrics,
    state_key: &str,
    pod_uid: &str,
    event_ports: &[u16],
    state: &mut PodAttachmentState,
) -> InboundRedirectReconcileResult {
    // Desired scope comes from the NEW event, and only while the redirect is
    // enabled at all: with the feature off the desired scope is empty, so a
    // disabled reload converges an already-enrolled pod back to un-redirected.
    let desired: Vec<u16> = if config.capture_contract.ingress_redirect_enabled() {
        let mut ports = event_ports.to_vec();
        ports.sort_unstable();
        ports.dedup();
        ports
    } else {
        Vec::new()
    };
    // The tracked set is only the last scope known to be FULLY written. While a
    // redirect write is pending, the BPF-written scope is unknown: a failure
    // after `update_pod_inbound_ports` succeeded (pod-IP flag write, or the
    // other family) can leave a port the pod never had tracked — and has
    // since withdrawn — redirect-eligible. Converge the written scope on every
    // event until a full write succeeds, even when `desired` equals the
    // tracked set (#7025).
    let written_scope_uncertain =
        has_capture_failure(state_key, &CaptureFailureOp::InboundRedirectUpdate);
    if desired == state.inbound_redirect_ports && !written_scope_uncertain {
        return InboundRedirectReconcileResult::default();
    }
    let desired_v6: &[u16] = if config.capture_contract.ingress_capture_supports_ipv6 {
        &desired
    } else {
        &[]
    };

    // Preserve the pod's UDP readiness bit across these rewrites, exactly as
    // the pod-IP reconcilers do: the redirect flag is the only bit we own here.
    let base = pod_map_info(config, udp_ready_marker_exists(config, pod_uid));
    let mut failed = false;
    if let Some(ip) = state.pod_ip
        && let Err(e) = apply_pod_inbound_redirect_v4(backend, base.clone(), ip, &desired)
    {
        warn!(
            pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
            ip = %crate::startup::sanitize_k8s_identifier(ip),
            desired = %crate::startup::sanitize_startup_scalar(format_args!("{:?}", desired)),
            error = %crate::startup::sanitize_startup_scalar(&e),
            "Failed to reconcile the inbound redirect scope for an existing pod; will retry"
        );
        failed = true;
    }
    if let Some(ip) = state.pod_ip6
        && let Err(e) = apply_pod_inbound_redirect_v6(backend, base, ip, desired_v6)
    {
        warn!(
            pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
            ip = %crate::startup::sanitize_k8s_identifier(ip),
            desired = %crate::startup::sanitize_startup_scalar(format_args!("{:?}", desired_v6)),
            error = %crate::startup::sanitize_startup_scalar(&e),
            "Failed to reconcile the IPv6 inbound redirect scope for an existing pod; will retry"
        );
        failed = true;
    }

    if failed {
        metrics.record_attach_error();
        remember_capture_failure(state_key, CaptureFailureOp::InboundRedirectUpdate);
        return InboundRedirectReconcileResult {
            update_failed: true,
            recovered_pending_failure: false,
        };
    }

    state.inbound_redirect_ports = desired;
    let recovered_pending_failure =
        forget_capture_failure(state_key, &CaptureFailureOp::InboundRedirectUpdate);
    InboundRedirectReconcileResult {
        update_failed: false,
        recovered_pending_failure,
    }
}

fn remove_pod_ip_if_unowned(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    metrics: &NodeAgentMetrics,
    pod_uid: &str,
    ip: std::net::Ipv4Addr,
    removal_reason: &'static str,
) {
    if let Some(owner_pod_uid) = other_pod_owning_ip(pod_states, pod_uid, ip) {
        debug!(
            pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
            owner_pod_uid = %crate::startup::sanitize_k8s_identifier(&owner_pod_uid),
            ip = %crate::startup::sanitize_k8s_identifier(ip),
            removal_reason,
            "Skipping pod IP map removal; IP is owned by another tracked pod"
        );
        let state_key = pod_state_key(pod_states, pod_uid);
        forget_capture_failure(
            &state_key,
            &CaptureFailureOp::PodIpRemove(std::net::IpAddr::from(ip)),
        );
        forget_pending_pod_ip_remove_failures_for_ip(pod_states, ip);
        clear_partial_capture_state_if_recovered(pod_states, metrics);
        return;
    }
    let state_key = pod_state_key(pod_states, pod_uid);
    if let Err(e) = backend.remove_pod_ip(ip) {
        warn!(pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid), ip = %crate::startup::sanitize_k8s_identifier(ip), error = %crate::startup::sanitize_startup_scalar(&e), removal_reason, "Failed to remove pod IP from map");
        metrics.record_attach_error();
        remember_capture_failure(
            &state_key,
            CaptureFailureOp::PodIpRemove(std::net::IpAddr::from(ip)),
        );
        return;
    }
    // The pod-IP entry is gone, so the classifier already refuses to redirect
    // for this address; clearing the now-unreachable scope entries afterwards
    // keeps the bounded scope map from accumulating across pod churn. Ordered
    // after the pod-IP removal on purpose: scope-first would briefly leave a
    // flagged pod with no reachable port, which fails closed (drops) rather
    // than passing through. Scope clear is part of the durable removal key —
    // a transient clear failure must stay pending/retryable, not complete the
    // handoff while unreachable `(pod, port)` keys remain.
    finish_pod_ip_removal_scope_clear(
        backend,
        pod_states,
        metrics,
        &state_key,
        pod_uid,
        std::net::IpAddr::V4(ip),
        removal_reason,
        false,
    );
}

fn remove_pod_ip6_if_unowned(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    metrics: &NodeAgentMetrics,
    pod_uid: &str,
    ip: std::net::Ipv6Addr,
    removal_reason: &'static str,
) {
    if let Some(owner_pod_uid) = other_pod_owning_ip6(pod_states, pod_uid, ip) {
        debug!(
            pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
            owner_pod_uid = %crate::startup::sanitize_k8s_identifier(&owner_pod_uid),
            ip = %crate::startup::sanitize_k8s_identifier(ip),
            removal_reason,
            "Skipping pod IPv6 map removal; IP is owned by another tracked pod"
        );
        let state_key = pod_state_key(pod_states, pod_uid);
        forget_capture_failure(
            &state_key,
            &CaptureFailureOp::PodIpRemove(std::net::IpAddr::from(ip)),
        );
        forget_pending_pod_ip_remove_failures_for_ip(pod_states, ip);
        clear_partial_capture_state_if_recovered(pod_states, metrics);
        return;
    }
    let state_key = pod_state_key(pod_states, pod_uid);
    if let Err(e) = backend.remove_pod_ip6(ip) {
        warn!(pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid), ip = %crate::startup::sanitize_k8s_identifier(ip), error = %crate::startup::sanitize_startup_scalar(&e), removal_reason, "Failed to remove pod IPv6 from map");
        metrics.record_attach_error();
        remember_capture_failure(
            &state_key,
            CaptureFailureOp::PodIpRemove(std::net::IpAddr::from(ip)),
        );
        return;
    }
    finish_pod_ip_removal_scope_clear(
        backend,
        pod_states,
        metrics,
        &state_key,
        pod_uid,
        std::net::IpAddr::V6(ip),
        removal_reason,
        false,
    );
}

fn other_pod_owning_ip(
    pod_states: &DashMap<String, PodAttachmentState>,
    pod_uid: &str,
    ip: std::net::Ipv4Addr,
) -> Option<String> {
    pod_states.iter().find_map(|entry| {
        (entry.key().as_str() != pod_uid && entry.value().pod_ip == Some(ip))
            .then(|| entry.key().clone())
    })
}

fn other_pod_owning_ip6(
    pod_states: &DashMap<String, PodAttachmentState>,
    pod_uid: &str,
    ip: std::net::Ipv6Addr,
) -> Option<String> {
    pod_states.iter().find_map(|entry| {
        (entry.key().as_str() != pod_uid && entry.value().pod_ip6 == Some(ip))
            .then(|| entry.key().clone())
    })
}

fn other_pod_owning_probe_port_addr(
    pod_states: &DashMap<String, PodAttachmentState>,
    pod_uid: &str,
    ip: std::net::IpAddr,
    port: u16,
) -> Option<String> {
    pod_states.iter().find_map(|entry| {
        (entry.key().as_str() != pod_uid
            && entry.value().node_probe_ports.contains(&port)
            && match ip {
                std::net::IpAddr::V4(ip) => entry.value().pod_ip == Some(ip),
                std::net::IpAddr::V6(ip) => entry.value().pod_ip6 == Some(ip),
            })
        .then(|| entry.key().clone())
    })
}

fn pod_owning_ip(
    pod_states: &DashMap<String, PodAttachmentState>,
    ip: std::net::Ipv4Addr,
) -> Option<String> {
    pod_states
        .iter()
        .find_map(|entry| (entry.value().pod_ip == Some(ip)).then(|| entry.key().clone()))
}

fn pod_owning_ip6(
    pod_states: &DashMap<String, PodAttachmentState>,
    ip: std::net::Ipv6Addr,
) -> Option<String> {
    pod_states
        .iter()
        .find_map(|entry| (entry.value().pod_ip6 == Some(ip)).then(|| entry.key().clone()))
}

fn pod_owning_ip_addr(
    pod_states: &DashMap<String, PodAttachmentState>,
    ip: std::net::IpAddr,
) -> Option<String> {
    match ip {
        std::net::IpAddr::V4(ip) => pod_owning_ip(pod_states, ip),
        std::net::IpAddr::V6(ip) => pod_owning_ip6(pod_states, ip),
    }
}

fn pod_owning_probe_port_addr(
    pod_states: &DashMap<String, PodAttachmentState>,
    ip: std::net::IpAddr,
    port: u16,
) -> Option<String> {
    pod_states.iter().find_map(|entry| {
        (entry.value().node_probe_ports.contains(&port)
            && match ip {
                std::net::IpAddr::V4(ip) => entry.value().pod_ip == Some(ip),
                std::net::IpAddr::V6(ip) => entry.value().pod_ip6 == Some(ip),
            })
        .then(|| entry.key().clone())
    })
}

fn remove_pre_enrollment_pod_ip_if_unowned(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    metrics: &NodeAgentMetrics,
    pod_uid: &str,
    ip: std::net::Ipv4Addr,
    removal_reason: &'static str,
) {
    let state_key = pod_state_key(pod_states, pod_uid);
    if let Some(owner_pod_uid) = other_pod_owning_ip(pod_states, pod_uid, ip) {
        debug!(
            pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
            owner_pod_uid = %crate::startup::sanitize_k8s_identifier(&owner_pod_uid),
            ip = %crate::startup::sanitize_k8s_identifier(ip),
            removal_reason,
            "Skipping pre-enrollment pod IP map removal; IP is owned by another tracked pod"
        );
        forget_capture_failure(
            &state_key,
            &CaptureFailureOp::PodIpRemove(std::net::IpAddr::from(ip)),
        );
        forget_pending_pod_ip_remove_failures_for_ip(pod_states, ip);
        return;
    }
    if let Err(e) = backend.remove_pod_ip(ip) {
        warn!(
            pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
            ip = %crate::startup::sanitize_k8s_identifier(ip),
            error = %crate::startup::sanitize_startup_scalar(&e),
            removal_reason,
            "Failed to remove pre-enrollment pod IP from map"
        );
        metrics.record_attach_error();
        remember_capture_failure(
            &state_key,
            CaptureFailureOp::PodIpRemove(std::net::IpAddr::from(ip)),
        );
        return;
    }
    // A partially-enrolled pod may already have had its inbound-redirect scope
    // written (scope lands before the pod-IP flag), so the same after-the-IP
    // clear the enrolled teardown does is needed here or those
    // `(pod address, port)` pairs accumulate in the bounded scope map.
    finish_pod_ip_removal_scope_clear(
        backend,
        pod_states,
        metrics,
        &state_key,
        pod_uid,
        std::net::IpAddr::V4(ip),
        removal_reason,
        true,
    );
}

fn remove_pre_enrollment_pod_ip6_if_unowned(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    metrics: &NodeAgentMetrics,
    pod_uid: &str,
    ip: std::net::Ipv6Addr,
    removal_reason: &'static str,
) {
    let state_key = pod_state_key(pod_states, pod_uid);
    if let Some(owner_pod_uid) = other_pod_owning_ip6(pod_states, pod_uid, ip) {
        debug!(
            pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
            owner_pod_uid = %crate::startup::sanitize_k8s_identifier(&owner_pod_uid),
            ip = %crate::startup::sanitize_k8s_identifier(ip),
            removal_reason,
            "Skipping pre-enrollment pod IPv6 map removal; IP is owned by another tracked pod"
        );
        forget_capture_failure(
            &state_key,
            &CaptureFailureOp::PodIpRemove(std::net::IpAddr::from(ip)),
        );
        forget_pending_pod_ip_remove_failures_for_ip(pod_states, ip);
        return;
    }
    if let Err(e) = backend.remove_pod_ip6(ip) {
        warn!(
            pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
            ip = %crate::startup::sanitize_k8s_identifier(ip),
            error = %crate::startup::sanitize_startup_scalar(&e),
            removal_reason,
            "Failed to remove pre-enrollment pod IPv6 from map"
        );
        metrics.record_attach_error();
        remember_capture_failure(
            &state_key,
            CaptureFailureOp::PodIpRemove(std::net::IpAddr::from(ip)),
        );
        return;
    }
    finish_pod_ip_removal_scope_clear(
        backend,
        pod_states,
        metrics,
        &state_key,
        pod_uid,
        std::net::IpAddr::V6(ip),
        removal_reason,
        true,
    );
}

/// After a successful (or already-absent) pod-IP map delete, clear the family
/// scope and only then drop the durable `pod_ip_remove` failure. A clear
/// failure keeps the same pending key so periodic retry re-runs both steps.
#[allow(clippy::too_many_arguments)]
fn finish_pod_ip_removal_scope_clear(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    metrics: &NodeAgentMetrics,
    state_key: &str,
    pod_uid: &str,
    ip: std::net::IpAddr,
    removal_reason: &'static str,
    pre_enrollment: bool,
) -> bool {
    let clear_result = match ip {
        std::net::IpAddr::V4(ip) => backend.clear_pod_inbound_ports(ip),
        std::net::IpAddr::V6(ip) => backend.clear_pod_inbound_ports6(ip),
    };
    if let Err(e) = clear_result {
        let scope_label = if pre_enrollment {
            if ip.is_ipv6() {
                "Failed to clear pre-enrollment IPv6 inbound redirect scope after pod IP removal"
            } else {
                "Failed to clear pre-enrollment inbound redirect scope after pod IP removal"
            }
        } else if ip.is_ipv6() {
            "Failed to clear IPv6 inbound redirect scope after pod IP removal"
        } else {
            "Failed to clear inbound redirect scope after pod IP removal"
        };
        warn!(
            pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
            ip = %crate::startup::sanitize_k8s_identifier(ip),
            error = %crate::startup::sanitize_startup_scalar(&e),
            removal_reason,
            "{scope_label}"
        );
        metrics.record_attach_error();
        remember_capture_failure(state_key, CaptureFailureOp::PodIpRemove(ip));
        return false;
    }
    forget_capture_failure(state_key, &CaptureFailureOp::PodIpRemove(ip));
    if !pre_enrollment {
        clear_partial_capture_state_if_recovered(pod_states, metrics);
    }
    true
}

/// Re-evaluate the `includeOutboundPorts` annotations of an already-enrolled
/// pod (Kubernetes `Apply` events conflate "added" and "modified"), and
/// reprogram the BPF map if and only if the parsed policy differs from
/// the baseline stashed at enrollment time.
///
/// This is the GAP-2K mid-life update gap: prior to this hook, changing
/// `traffic.sidecar.istio.io/includeOutboundPorts` (or its Ferrum-native
/// alias) on a live pod was a no-op until the pod restarted, because the
/// node-agent only wrote the BPF map on first enrollment. With this hook,
/// a `kubectl annotate pod ...` reconciles within the watcher's normal
/// debounce window.
///
/// Diff-skip is load-bearing: pods receive `Modified` events for many
/// reasons (status updates, container restarts, condition flips). Writing
/// the BPF map on every Modified event would burn syscalls and produce
/// log noise. We compare the *parsed* policy (post-merge of Istio +
/// Ferrum aliases, post-sort, post-dedupe), not the raw annotation
/// strings — so re-ordering ports in the annotation is correctly a no-op.
///
/// Long-lived flow caveat: the BPF `connect4` / `connect6` programs run
/// on `connect(2)`, so the new policy takes effect only for *new* outbound
/// connections issued by the pod after this hook runs. Already-established
/// flows continue with the redirect their original connect saw — closing
/// them is a userspace concern outside this module.
fn reconcile_existing_pod_include_ports(
    backend: &mut dyn EbpfBackend,
    metrics: &NodeAgentMetrics,
    pod_uid: &str,
    annotations: &HashMap<String, String>,
    state: &mut PodAttachmentState,
) {
    // Compute the desired policy (or None for absent annotation).
    let desired = match parse_pod_include_outbound_ports(annotations) {
        Ok(Some(include)) => Some(include_outbound_ports_to_policy(pod_uid, &include)),
        Ok(None) => None,
        Err(e) => {
            warn!(
                pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
                error = %crate::startup::sanitize_startup_scalar(&e),
                "Mid-life pod annotation update failed to parse; keeping previous includeOutboundPorts policy"
            );
            metrics
                .pod_annotation_updates_failed
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
    };

    // Cheap fast path for unannotated pods (the common case): no policy now and
    // none before → nothing to reconcile, and crucially no cgroup-tree walk.
    // Most Modified events (status updates, restart counts) hit this.
    if desired.is_none() && state.include_ports_policy.is_none() {
        return;
    }

    match desired {
        Some(new_policy) => {
            // Re-walk the whole pod cgroup subtree on every event (not just on a
            // policy change): the `connect4`/`connect6` gate keys
            // `FERRUM_INCLUDE_PORTS` by the container *leaf* cgroup, and
            // container leaves start (and restart under fresh inodes) after the
            // initial pod event — so a leaf that appears later must still pick up
            // the policy or narrowing silently never engages for it. (The
            // workload-identity reconcile re-walks for the same reason; here the
            // per-event read_dir is paid only for annotated pods.)
            let current = state
                .cgroup_path
                .as_deref()
                .map(|path| cgroup::collect_cgroup_tree_inodes(std::path::Path::new(path)))
                .unwrap_or_default();
            if current.is_empty() {
                // No readable cgroup inode yet (the Pod object reached the
                // watcher before kubelet created the cgroup). Skip and let a
                // future event retry; operationally normal, not a failure.
                debug!(
                    pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
                    "Mid-life includeOutboundPorts update deferred: no cgroup inode available"
                );
                return;
            }
            let current_set: HashSet<u64> = current.iter().copied().collect();
            let enrolled_set: HashSet<u64> =
                state.include_ports_cgroup_ids.iter().copied().collect();
            // Diff-skip: same policy AND same enrolled cgroup set → no map work.
            if state.include_ports_policy.as_ref() == Some(&new_policy)
                && current_set == enrolled_set
            {
                return;
            }
            // Drop entries for inodes that left the tree (a restarted
            // container's old leaf) so they don't linger in the fixed-size map.
            for cgroup_id in &state.include_ports_cgroup_ids {
                if !current_set.contains(cgroup_id)
                    && let Err(e) = backend.remove_pod_include_ports(*cgroup_id)
                {
                    warn!(
                        pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
                        cgroup_id = *cgroup_id,
                        error = %crate::startup::sanitize_startup_scalar(&e),
                        "Failed to remove stale includeOutboundPorts entry for a departed cgroup inode"
                    );
                }
            }
            let mut written = Vec::with_capacity(current.len());
            for cgroup_id in current {
                match backend.update_pod_include_ports(cgroup_id, &new_policy) {
                    Ok(()) => written.push(cgroup_id),
                    Err(e) => warn!(
                        pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
                        cgroup_id,
                        error = %crate::startup::sanitize_startup_scalar(&e),
                        "Failed to write mid-life includeOutboundPorts update for a cgroup inode"
                    ),
                }
            }
            if written.is_empty() {
                metrics
                    .pod_annotation_updates_failed
                    .fetch_add(1, Ordering::Relaxed);
                return;
            }
            let prev_summary = describe_policy(state.include_ports_policy.as_ref());
            let new_summary = describe_policy(Some(&new_policy));
            info!(
                pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
                cgroup_ids = written.len(),
                prev_policy = %crate::startup::sanitize_startup_scalar(&prev_summary),
                new_policy = %crate::startup::sanitize_startup_scalar(&new_summary),
                "Re-applied mid-life pod includeOutboundPorts annotation update across cgroup tree"
            );
            state.include_ports_cgroup_ids = written;
            state.include_ports_policy = Some(new_policy);
            metrics
                .pod_annotation_updates_applied
                .fetch_add(1, Ordering::Relaxed);
        }
        None => {
            // The pod removed its annotation entirely → drop every entry so the
            // gate fail-opens back to "capture everything" for this pod. Use the
            // stashed ids (the cgroup tree may already be gone); ENOENT-tolerant.
            if state.include_ports_cgroup_ids.is_empty() {
                // Nothing was written (e.g. enrolled before the cgroup existed)
                // but the baseline disagreed; just clear it for future diffs.
                state.include_ports_policy = None;
                return;
            }
            for cgroup_id in &state.include_ports_cgroup_ids {
                if let Err(e) = backend.remove_pod_include_ports(*cgroup_id) {
                    warn!(
                        pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
                        cgroup_id = *cgroup_id,
                        error = %crate::startup::sanitize_startup_scalar(&e),
                        "Failed to drop mid-life pod includeOutboundPorts BPF entry"
                    );
                }
            }
            let prev_summary = describe_policy(state.include_ports_policy.as_ref());
            info!(
                pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
                cgroup_ids = state.include_ports_cgroup_ids.len(),
                prev_policy = %crate::startup::sanitize_startup_scalar(&prev_summary),
                "Mid-life pod removed includeOutboundPorts annotation; dropped BPF map entries"
            );
            state.include_ports_cgroup_ids.clear();
            state.include_ports_policy = None;
            metrics
                .pod_annotation_updates_applied
                .fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Re-walk an already-enrolled pod's cgroup tree on reconcile and reconcile the
/// `FERRUM_WORKLOAD_IDENTITY` entries against it: write the source workload
/// identity under newly-observed cgroup inodes and drop entries for inodes that
/// have left the tree.
///
/// Container cgroups appear *after* the pod cgroup (containers start once the
/// pod object exists) and rotate to fresh inodes on restart, so the leaf
/// cgroups the connect hook reads via `bpf_get_current_cgroup_id()` may not
/// have existed at initial enrollment. Kubernetes emits many Modified events
/// over a pod's lifecycle (readiness, container statuses, IP), so re-walking
/// here enrolls a newly-started container's cgroup within seconds.
///
/// A restarted container's old leaf `.scope` is deleted and recreated under a
/// fresh inode, so this also removes entries whose inode has left the tree —
/// otherwise every restart would leak one entry into the fixed-size (4096)
/// `FERRUM_WORKLOAD_IDENTITY` map until pod deletion, eventually exhausting it
/// and failing identity writes (hence node-waypoint resolution) for other pods.
/// An empty walk means the pod cgroup itself is gone (pod teardown); leave that
/// to `handle_pod_removed` rather than flushing live entries on a transient or
/// teardown read. Best-effort: failures log and continue.
fn reconcile_existing_pod_workload_identity(
    backend: &mut dyn EbpfBackend,
    config: &NodeAgentConfig,
    pod_uid: &str,
    namespace: &str,
    service_account: Option<&str>,
    state: &mut PodAttachmentState,
) {
    let Some(cgroup_path) = state.cgroup_path.clone() else {
        return;
    };
    let current = cgroup::collect_cgroup_tree_inodes(std::path::Path::new(&cgroup_path));
    if current.is_empty() {
        return;
    }
    let current_set: HashSet<u64> = current.iter().copied().collect();

    // Fast path: skip the SVID build + per-leaf map churn when the observed
    // cgroup tree exactly matches what we have already written. We compare the
    // full descendant inode set (the same depth-bounded BFS the writes use),
    // not a shallow direct-children fingerprint, so deeply-nested container
    // cgroup churn is still observed; and we compare against the *written* set
    // (`workload_identity_cgroup_ids`, which only holds ids the backend
    // accepted), not a separately-seeded baseline, so an earlier partial write
    // is retried instead of being permanently skipped. The tree walk above is
    // retained deliberately: a cheaper signal cannot detect either case
    // without failing closed for an un-enrolled container cgroup.
    if current_set.len() == state.workload_identity_cgroup_ids.len()
        && state
            .workload_identity_cgroup_ids
            .iter()
            .all(|cgroup_id| current_set.contains(cgroup_id))
    {
        return;
    }

    // Drop entries no longer present in the tree (e.g. a restarted container's
    // old leaf cgroup) from both the BPF map and our tracking set.
    state.workload_identity_cgroup_ids.retain(|cgroup_id| {
        if current_set.contains(cgroup_id) {
            return true;
        }
        match backend.remove_workload_identity(*cgroup_id) {
            Ok(()) => debug!(
                pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
                cgroup_id = *cgroup_id,
                "Removed stale (restarted-container) cgroup inode from FERRUM_WORKLOAD_IDENTITY"
            ),
            Err(e) => warn!(
                pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
                cgroup_id = *cgroup_id,
                error = %crate::startup::sanitize_startup_scalar(&e),
                "Failed to remove stale pod cgroup inode from FERRUM_WORKLOAD_IDENTITY"
            ),
        }
        false
    });

    // Write the identity for newly-observed leaves.
    let Some(identity) = build_workload_identity(
        pod_uid,
        namespace,
        service_account.unwrap_or("default"),
        &config.trust_domain,
    ) else {
        return;
    };
    for cgroup_id in current {
        if state.workload_identity_cgroup_ids.contains(&cgroup_id) {
            continue;
        }
        match backend.update_workload_identity(cgroup_id, &identity) {
            Ok(()) => {
                debug!(
                    pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
                    cgroup_id,
                    "Enrolled newly-observed pod cgroup inode into FERRUM_WORKLOAD_IDENTITY"
                );
                state.workload_identity_cgroup_ids.push(cgroup_id);
            }
            Err(e) => {
                warn!(
                    pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
                    cgroup_id,
                    error = %crate::startup::sanitize_startup_scalar(&e),
                    "Failed to write FERRUM_WORKLOAD_IDENTITY for a newly-observed pod cgroup inode"
                );
            }
        }
    }
}

/// Render an `Option<&IncludePortsPolicy>` as a short structured string
/// for logging. Only invoked from the success/error arms of
/// `reconcile_existing_pod_include_ports` — never on the diff-skip
/// no-op path, which returns early before any formatting work runs.
fn describe_policy(policy: Option<&IncludePortsPolicy>) -> String {
    match policy {
        None => "none".to_string(),
        Some(p) if p.is_all_ports() => "all".to_string(),
        Some(p) => {
            let count = p.port_count as usize;
            let bounded = count.min(p.ports.len());
            format!("ports={:?}", &p.ports[..bounded])
        }
    }
}

fn record_removed_pod_detach_result(
    state_key: &str,
    pod_uid: &str,
    result: Result<(), String>,
    metrics: &NodeAgentMetrics,
) -> bool {
    match result {
        Ok(()) => {
            forget_capture_failure(state_key, &CaptureFailureOp::PodDetach);
            true
        }
        Err(e) => {
            warn!(pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid), error = %crate::startup::sanitize_startup_scalar(&e), "Failed to detach BPF programs");
            metrics.record_attach_error();
            remember_capture_failure(state_key, CaptureFailureOp::PodDetach);
            false
        }
    }
}

fn remove_pod_cgroup_maps_recording_failures(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    metrics: &NodeAgentMetrics,
    state_key: &str,
    pod_uid: &str,
    state: &PodAttachmentState,
) {
    for cgroup_id in &state.include_ports_cgroup_ids {
        let failure = CaptureFailureOp::IncludePortsRemove {
            cgroup_id: *cgroup_id,
        };
        if pod_states.iter().any(|entry| {
            entry.key().as_str() != pod_uid
                && entry.value().include_ports_cgroup_ids.contains(cgroup_id)
        }) {
            forget_capture_failure(state_key, &failure);
            continue;
        }
        match backend.remove_pod_include_ports(*cgroup_id) {
            Ok(()) => {
                forget_capture_failure(state_key, &failure);
            }
            Err(e) => {
                warn!(
                    pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
                    cgroup_id = *cgroup_id,
                    error = %crate::startup::sanitize_startup_scalar(&e),
                    "Failed to remove pod includeOutboundPorts entry"
                );
                metrics.record_attach_error();
                remember_capture_failure(state_key, failure);
            }
        }
    }
    for cgroup_id in &state.workload_identity_cgroup_ids {
        let failure = CaptureFailureOp::WorkloadIdentityRemove {
            cgroup_id: *cgroup_id,
        };
        if pod_states.iter().any(|entry| {
            entry.key().as_str() != pod_uid
                && entry
                    .value()
                    .workload_identity_cgroup_ids
                    .contains(cgroup_id)
        }) {
            forget_capture_failure(state_key, &failure);
            continue;
        }
        match backend.remove_workload_identity(*cgroup_id) {
            Ok(()) => {
                forget_capture_failure(state_key, &failure);
            }
            Err(e) => {
                warn!(
                    pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
                    cgroup_id = *cgroup_id,
                    error = %crate::startup::sanitize_startup_scalar(&e),
                    "Failed to remove pod workload-identity entry"
                );
                metrics.record_attach_error();
                remember_capture_failure(state_key, failure);
            }
        }
    }
}

fn verify_failed_enrollment_cleanup_on_removal(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    metrics: &NodeAgentMetrics,
    state_key: &str,
    pod_uid: &str,
    state: &PodAttachmentState,
) -> bool {
    // The failed attempt reached the BPF mutation phase. Any subset of the
    // cgroup/tc attaches may have succeeded, so a successful detach is required
    // even though the pod never became tracked.
    let mut cleanup_succeeded =
        record_removed_pod_detach_result(state_key, pod_uid, backend.detach_pod(pod_uid), metrics);
    cleanup_node_probe_ports(backend, pod_states, metrics, pod_uid, state);
    if let Some(ip) = state.pod_ip {
        remove_pod_ip_if_unowned(
            backend,
            pod_states,
            metrics,
            pod_uid,
            ip,
            "failed enrollment pod removed",
        );
    }
    if let Some(ip) = state.pod_ip6 {
        remove_pod_ip6_if_unowned(
            backend,
            pod_states,
            metrics,
            pod_uid,
            ip,
            "failed enrollment pod removed",
        );
    }
    remove_pod_cgroup_maps_recording_failures(
        backend, pod_states, metrics, state_key, pod_uid, state,
    );
    cleanup_succeeded &= !has_pending_removal_blocking_failure(state_key);
    cleanup_succeeded
}

/// Remove a tracked pod and clean up its eBPF enrollment state.
///
/// When the registry-backed UDP handshake reconciler is active, successful BPF
/// detach plus removal of every recorded gate-related map entry is sufficient
/// node-agent-owned evidence to persist the cleaned-gate proof and close
/// acknowledgement. This includes
/// UDP-disabled Ambient cleanup after an enabled-to-disabled rollout: the
/// disabled reconciler independently verifies the same closed pod-map posture,
/// so removed pods must not lose their producer close handoff solely because
/// the current process is no longer arming UDP capture.
/// Release the per-pod links an earlier node-agent generation pinned for
/// `pod_uid` (GHSA-7q68-vc4h-r27x). A failure keeps them attached — the pod
/// stays captured and guarded by the previous generation's programs — and is
/// counted; the backend keeps the adoption and the retry tick retries it
/// (`retry_adopted_pod_link_releases`).
fn release_adopted_pod_links(
    backend: &mut dyn EbpfBackend,
    metrics: &NodeAgentMetrics,
    pod_uid: &str,
    context: &'static str,
) {
    let result = backend.release_adopted_pod_links(pod_uid);
    if result.is_ok() {
        ADOPTED_POD_LINK_RELEASES_PENDING.remove(pod_uid);
    } else {
        ADOPTED_POD_LINK_RELEASES_PENDING.insert(pod_uid.to_string(), ());
    }
    if let Err(e) = result {
        warn!(
            pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
            error = %crate::startup::sanitize_startup_scalar(&e),
            context,
            "Failed to release the previous node-agent generation's pinned links for pod"
        );
        metrics.record_attach_error();
    }
}

/// The authoritative relist named every pod on this node. Links an earlier
/// generation pinned for any OTHER pod belong to a pod deleted while no
/// node-agent ran, so they are released (GHSA-7q68-vc4h-r27x). Pods that are
/// present but not yet re-enrolled (a failing enrollment keeps retrying) keep
/// their adopted enforcement.
fn release_adopted_pod_links_absent_from_relist(
    backend: &mut dyn EbpfBackend,
    metrics: &NodeAgentMetrics,
    seen: &HashSet<String>,
) {
    for pod_uid in backend.adopted_pod_uids() {
        if !seen.contains(&pod_uid) {
            release_adopted_pod_links(backend, metrics, &pod_uid, "pod absent from relist");
        }
    }
}

/// Retry releasing the earlier generation's pinned links of every pod this
/// generation has already re-enrolled (its own guard is attached), and of
/// every pod whose release was decided but failed (removed, or absent from the
/// relist). Without this, a failed release would never be retried: later
/// updates of an unchanged pod are no-ops, a removed pod has no state left,
/// and the relist sweep runs once per relist. Both generations' capture hooks
/// would stay stacked and break the pod's outbound connects. Pods neither
/// re-enrolled nor removed keep their adopted enforcement.
fn retry_adopted_pod_link_releases(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    metrics: &NodeAgentMetrics,
) {
    for pod_uid in backend.adopted_pod_uids() {
        if ADOPTED_POD_LINK_RELEASES_PENDING.contains_key(&pod_uid)
            || pod_states.get(&pod_uid).is_some_and(|state| state.attached)
        {
            release_adopted_pod_links(backend, metrics, &pod_uid, "retry after failed release");
        }
    }
}

pub fn handle_pod_removed(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    config: &NodeAgentConfig,
    metrics: &NodeAgentMetrics,
    pod_uid: &str,
) {
    handle_pod_removed_inner(backend, pod_states, config, metrics, pod_uid, true);
}

/// `release_adopted_links: false` is for a teardown that is NOT evidence the
/// pod is gone (re-driving an unconfirmed sandbox-replacement teardown before
/// re-enrolling the same, still-running pod): the links an earlier generation
/// pinned keep enforcing until this generation's own enrollment succeeds or a
/// real removal arrives (GHSA-7q68-vc4h-r27x).
fn handle_pod_removed_inner(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    config: &NodeAgentConfig,
    metrics: &NodeAgentMetrics,
    pod_uid: &str,
    release_adopted_links: bool,
) {
    let state_key = pod_state_key(pod_states, pod_uid);
    // Snapshot before teardown: a failed attempt may have written partial
    // BPF state without ever entering `pod_states`.
    let failed_attempt = FAILED_POD_ENROLLMENT_ATTEMPTS
        .get(&state_key)
        .map(|attempt| attempt.value().clone());
    // Every live-pod record (pod-IP, probe-port, UDP-readiness and inbound
    // redirect updates, plus any future non-removal operation) describes a
    // pod that no longer exists. Leaving one would keep the node
    // PARTIALLY_ATTACHED forever and make every retry tick re-retract the
    // Ambient UDP registry proof (#7025). Removal blockers survive: teardown
    // below and the periodic retries own them. A failed pod-IP move may have
    // written scope at its target, so those targets are snapshotted first and
    // removed below (as durable removal blockers when that fails).
    let abandoned_v4 = pending_pod_ip_update_targets(&state_key);
    let abandoned_v6 = pending_pod_ip6_update_targets(&state_key);
    forget_live_pod_capture_failures(&state_key);
    // Teardown below uses the live state, not the snapshot that did not fit.
    CNI_OWNERSHIP_OVER_LIMIT.remove(&state_key);
    // Drop this pod's per-pod registry entry (if publishing is enabled) so the
    // mesh proxy's in-netns capture listeners stop discovering a torn-down pod.
    // Best-effort and independent of whether the pod was actually attached: a
    // pod that failed to fully enroll may still have a stale registry file.
    if let Some(dir) = &config.node_waypoint_pod_registry_dir {
        remove_pod_registry(dir, pod_uid);
        // Also drop the proxy's readiness marker so a same-UID re-enroll within
        // the proxy's ~2s reconcile window cannot observe a stale `ready` for the
        // torn-down listener.
        remove_pod_ready_marker(dir, pod_uid);
    }
    // A removal (pod deleted, left the mesh, sandbox replaced, or absent from
    // the relist) also ends the enforcement an earlier node-agent generation
    // pinned for this pod and this generation never re-enrolled.
    if release_adopted_links {
        release_adopted_pod_links(backend, metrics, pod_uid, "pod removed");
    }

    let removed = pod_states.remove(pod_uid);
    // Teardown below owns the tracked addresses (and their removal order);
    // only addresses the pod never converged to are retired here.
    let (tracked_v4, tracked_v6) = removed
        .as_ref()
        .map_or((None, None), |(_, state)| (state.pod_ip, state.pod_ip6));
    let abandoned_v4: Vec<std::net::Ipv4Addr> = abandoned_v4
        .into_iter()
        .filter(|ip| Some(*ip) != tracked_v4)
        .collect();
    let abandoned_v6: Vec<std::net::Ipv6Addr> = abandoned_v6
        .into_iter()
        .filter(|ip| Some(*ip) != tracked_v6)
        .collect();
    remove_abandoned_pod_ip_targets(
        backend,
        pod_states,
        metrics,
        pod_uid,
        &abandoned_v4,
        &abandoned_v6,
        "abandoned pod IP move on pod removal",
    );
    let Some((_, state)) = removed else {
        if let Some(failed_attempt) = failed_attempt {
            // `None` proves the attempt failed before the BPF mutation phase;
            // `Some` retains every exact key that may have been applied. Use
            // that evidence before lifting failed-enrollment suppression,
            // regardless of whether this process currently publishes UDP
            // readiness handoffs.
            let cleanup_succeeded = failed_attempt.cleanup_state.as_ref().is_none_or(|state| {
                verify_failed_enrollment_cleanup_on_removal(
                    backend, pod_states, metrics, &state_key, pod_uid, state,
                )
            });
            forget_failed_pod_enrollment(&state_key);
            // Pod events, retry ticks, and responder ticks share this select!
            // task, so the responder cannot observe suppression lifted between
            // the pending-failure writes above and this completion attempt.
            if cleanup_succeeded {
                complete_removed_udp_close_handoff(pod_states, config, &state_key, pod_uid);
            } else {
                warn!(
                    pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
                    "Withholding Ambient UDP not-ready acknowledgement because failed-enrollment BPF cleanup is incomplete"
                );
            }
        } else if let Some(cleanup_state) = cni_owned_cleanup_state_for(pod_states, pod_uid) {
            // Process restart / missed DEL: durable ownership rehydrated without
            // live `pod_states`. Drive the same Ferrum-owned teardown using the
            // persisted cleanup snapshot before ownership may clear.
            forget_failed_pod_enrollment(&state_key);
            unenroll_pod_attachment_state(
                backend,
                pod_states,
                config,
                metrics,
                &state_key,
                pod_uid,
                &cleanup_state,
            );
        } else if !cni_owned_claims_for_pod(pod_states, pod_uid).is_empty() {
            // Ownership without a usable cleanup snapshot must never report
            // success merely because live `pod_states` is empty. Plant a
            // removal blocker so GC retains ownership and retries.
            warn!(
                pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
                "Retaining Ferrum CNI ownership because rehydrated attachment lacks a cleanup snapshot"
            );
            remember_capture_failure(&state_key, CaptureFailureOp::PodDetach);
            forget_failed_pod_enrollment(&state_key);
            clear_partial_capture_state_if_recovered(pod_states, metrics);
            return;
        } else {
            forget_failed_pod_enrollment(&state_key);
        }
        clear_partial_capture_state_if_recovered(pod_states, metrics);
        let _ = forget_cni_owned_attachments_if_removal_complete(pod_states, pod_uid);
        return;
    };

    forget_failed_pod_enrollment(&state_key);
    unenroll_pod_attachment_state(
        backend, pod_states, config, metrics, &state_key, pod_uid, &state,
    );
    clear_partial_capture_state_if_recovered(pod_states, metrics);
    let _ = forget_cni_owned_attachments_if_removal_complete(pod_states, pod_uid);
}

/// Shared Ferrum-owned attachment teardown used by live removal and rehydrated
/// durable cleanup snapshots.
fn unenroll_pod_attachment_state(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    config: &NodeAgentConfig,
    metrics: &NodeAgentMetrics,
    state_key: &str,
    pod_uid: &str,
    state: &PodAttachmentState,
) {
    let mut udp_gate_cleanup_succeeded = true;
    if state.attached {
        let detach_result = backend.detach_pod(pod_uid);
        udp_gate_cleanup_succeeded &=
            record_removed_pod_detach_result(state_key, pod_uid, detach_result, metrics);
        cleanup_node_probe_ports(backend, pod_states, metrics, pod_uid, state);
        if let Some(ip) = state.pod_ip {
            remove_pod_ip_if_unowned(backend, pod_states, metrics, pod_uid, ip, "pod removed");
        }
        if let Some(ip) = state.pod_ip6 {
            remove_pod_ip6_if_unowned(backend, pod_states, metrics, pod_uid, ip, "pod removed");
        }
        // Pair with the enrollment writes using the stashed pod + descendant
        // cgroup inode keys. Failures are removal blockers just like detach and
        // pod-IP failures: retries must clear them before proof/ack is minted.
        remove_pod_cgroup_maps_recording_failures(
            backend, pod_states, metrics, state_key, pod_uid, state,
        );
        metrics.pods_unenrolled.fetch_add(1, Ordering::Relaxed);
        info!(pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid), pod_name = %crate::startup::sanitize_k8s_identifier(&state.pod_name), "Pod unenrolled from eBPF capture");
        udp_gate_cleanup_succeeded &= !has_pending_removal_blocking_failure(state_key);
    }
    if udp_readiness_reconcile_enabled(config) {
        if udp_gate_cleanup_succeeded {
            if let Some(dir) = &config.node_waypoint_pod_registry_dir {
                if write_udp_gate_cleaned_proof(dir, pod_uid) {
                    write_udp_not_ready_ack(dir, pod_uid);
                } else {
                    warn!(
                        pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
                        "Withholding Ambient UDP not-ready acknowledgement because durable cleaned-gate proof could not be persisted"
                    );
                }
            }
        } else {
            warn!(
                pod_uid = %crate::startup::sanitize_k8s_identifier(pod_uid),
                "Withholding Ambient UDP not-ready acknowledgement because BPF gate cleanup is incomplete"
            );
        }
    }
}

async fn execute_owned_iptables_commands(
    commands: Vec<String>,
    phase: &'static str,
) -> Result<(), anyhow::Error> {
    execute_iptables_commands(&commands, phase).await
}

/// Exact, best-effort removal of the Ferrum host capture rules that the
/// iptables fallback of releases before issue #7851 installed. The shutdown
/// cleanup of those releases removed them, so only an agent that crashed while
/// in the fallback leaves them behind. `run` calls this FIRST on every start
/// with `FERRUM_NODE_AGENT_FALLBACK_MODE=iptables`, before the admin listeners
/// and the kernel probe, so neither a startup error nor a recovered probe can
/// skip it.
///
/// Always includes IPv6: an earlier process/config may have created ip6tables
/// chains even when the current config has none. Every command deletes exact
/// Ferrum-owned state; nothing is installed. The TCP nat jumps are what cut a
/// node off, so the TCP batch (a batch stops at its first failure) opens with
/// [`stale_fallback_jumps_removal_script`], which removes and verifies them
/// under every iptables backend the image ships; the `|| true` chain deletions
/// of the selected backend follow.
async fn remove_stale_fallback_host_rules<F, Fut>(execute: &mut F)
where
    F: FnMut(Vec<String>, &'static str) -> Fut,
    Fut: std::future::Future<Output = Result<(), anyhow::Error>>,
{
    let include_v6_cleanup = true;
    let mut tcp_cleanup = vec![stale_fallback_jumps_removal_script().to_string()];
    tcp_cleanup.extend(cleanup_commands_for_plan(include_v6_cleanup));
    for (commands, phase) in [
        (tcp_cleanup, "stale TCP rule cleanup"),
        (
            udp_pre_setup_teardown_commands(include_v6_cleanup),
            "stale UDP rule cleanup",
        ),
    ] {
        if let Err(cleanup_err) = execute(commands, phase).await {
            warn!(
                error = %crate::startup::sanitize_startup_scalar(&cleanup_err),
                phase,
                "Failed to remove stale Ferrum host iptables capture rules; remove them \
                 by hand if an earlier node-agent release ran the iptables fallback on \
                 this node"
            );
        }
    }
}

/// Removes the two host TCP jumps the old fallback installed
/// (`nat OUTPUT -p tcp -j FERRUM_MESH_OUTBOUND` and
/// `nat PREROUTING -p tcp -j FERRUM_MESH_INBOUND`) under EVERY iptables
/// backend present: `iptables`/`ip6tables` and their `-legacy`/`-nft`
/// variants. A release that ran the fallback from another image may have
/// installed them under a backend other than the one the current image
/// selects, and those rules stay live in the kernel.
///
/// Each jump is deleted while `-C` finds it, and absence is accepted only
/// from an unambiguous `-C` answer: exit 1 (no such rule), exit 2 naming
/// the Ferrum chain (the jump target does not exist, so no jump can), or
/// exit 3 saying the table does not exist (a backend whose kernel side is
/// absent). Anything else, such as exit 4 for a held xtables lock or a
/// permission error, fails the script, as do a failed delete, a jump that
/// survives 16 deletions, and a family (`iptables` or `ip6tables`) with no
/// tool at all, since its rules then cannot be checked.
fn stale_fallback_jumps_removal_script() -> &'static str {
    r#"remove_jump() {
  n=0
  while :; do
    out=$("$1" -t nat -w 5 -C "$2" -p tcp -j "$3" 2>&1)
    rc=$?
    absent=0
    case "$rc" in
      1) absent=1 ;;
      2) case "$out" in *"$3"*) absent=1 ;; esac ;;
      3) case "$out" in *"does not exist"*) absent=1 ;; esac ;;
    esac
    [ "$absent" = 1 ] && return 0
    if [ "$rc" != 0 ]; then
      echo "$1: cannot verify the Ferrum host capture jump in nat $2 (exit $rc)" >&2
      return 1
    fi
    n=$((n + 1))
    if [ "$n" -gt 16 ]; then
      echo "$1: a Ferrum host capture jump is still installed in nat $2" >&2
      return 1
    fi
    "$1" -t nat -w 5 -D "$2" -p tcp -j "$3" >/dev/null 2>&1 || {
      echo "$1: failed to delete the Ferrum host capture jump in nat $2" >&2
      return 1
    }
  done
}
status=0
for family in iptables ip6tables; do
  found=0
  for tool in "$family" "$family-legacy" "$family-nft"; do
    command -v "$tool" >/dev/null 2>&1 || continue
    found=1
    remove_jump "$tool" OUTPUT FERRUM_MESH_OUTBOUND || status=1
    remove_jump "$tool" PREROUTING FERRUM_MESH_INBOUND || status=1
  done
  if [ "$found" != 1 ]; then
    echo "$family not found; cannot check for stale Ferrum host capture rules" >&2
    status=1
  fi
done
exit "$status""#
}

/// Both fallback modes refuse startup on a node that failed the kernel probe
/// (issue #7851). `iptables` used to install the injector's pod-netns TCP
/// capture chains in the node-agent's HOST network namespace (the DaemonSet runs
/// `hostNetwork: true`): `nat OUTPUT` sent every host-originated connection
/// (kubelet, container runtime, loopback, the agent's own probes) to `:15001`
/// and `nat PREROUTING` sent every inbound connection to `:15006`. No
/// host-netns listener serves either port in any topology, and pod traffic
/// never traverses the host `OUTPUT` chain, so those rules captured nothing the
/// mesh could serve and cut the node off. `iptables` now refuses like `fail`;
/// `run` has already removed the exact Ferrum-owned host chains an earlier
/// release's fallback may have left behind (a crash skips the shutdown
/// cleanup), see [`remove_stale_fallback_host_rules`].
async fn handle_fallback(
    config: &NodeAgentConfig,
    probe: &KernelProbeResult,
    metrics: &NodeAgentMetrics,
) -> Result<(), anyhow::Error> {
    // Stamp the degradation reason on the shared metrics handle BEFORE the
    // refusal so /metrics reports `1` for the exact reason while the process
    // is exiting. `degradation_reason()` is `None` only when supports_ebpf() is
    // true — but we only reach this function when supports_ebpf() is false,
    // so the unwrap-or-fallback branch is purely defensive (e.g., a future
    // caller that probes more capability bits than the helper checks).
    let reason = probe.degradation_reason().unwrap_or("unknown");
    metrics.set_topology_degraded(reason);
    metrics.set_capture_state(NODE_AGENT_CAPTURE_STATE_UNAVAILABLE);

    match config.fallback_mode {
        FallbackMode::Iptables => {
            error!(
                kernel_release = %crate::startup::sanitize_startup_scalar(&probe.kernel_release),
                meets_version = probe.meets_version_requirement,
                cgroup_v2 = probe.cgroup_v2_available,
                bpf_fs = probe.bpf_fs_available,
                degradation_reason = reason,
                "Kernel does not support eBPF capture; FERRUM_NODE_AGENT_FALLBACK_MODE=iptables \
                 no longer installs node-global host iptables capture (it redirected every host \
                 TCP connection to ports no host-netns listener serves) and now refuses startup \
                 like fallback_mode=fail. Startup already tried to remove any Ferrum host \
                 capture rules an earlier release left behind (a failure is logged as a \
                 warning). Remediation: upgrade the node to kernel >= 5.7 with \
                 cgroup v2 + bpffs mounted. The injector applies one cluster-wide capture mode, \
                 so keep workloads that require capture off this node (for example with node \
                 affinity) until it is upgraded."
            );

            anyhow::bail!(
                "eBPF capture requires kernel >= 5.7 with cgroup v2 and bpffs. \
                 Detected: kernel={}, cgroup_v2={}, bpf_fs={}, reason={}. \
                 FERRUM_NODE_AGENT_FALLBACK_MODE=iptables no longer installs node-global host \
                 iptables capture and refuses startup like fallback_mode=fail; upgrade the node \
                 and keep workloads that require capture off it until then.",
                probe.kernel_release,
                probe.cgroup_v2_available,
                probe.bpf_fs_available,
                reason,
            );
        }
        FallbackMode::Fail => {
            error!(
                kernel_release = %crate::startup::sanitize_startup_scalar(&probe.kernel_release),
                meets_version = probe.meets_version_requirement,
                cgroup_v2 = probe.cgroup_v2_available,
                bpf_fs = probe.bpf_fs_available,
                degradation_reason = reason,
                "Kernel does not support eBPF capture and fallback_mode=fail"
            );
            anyhow::bail!(
                "eBPF capture requires kernel >= 5.7 with cgroup v2 and bpffs. \
                 Detected: kernel={}, cgroup_v2={}, bpf_fs={}, reason={}. \
                 Upgrade the node, and keep workloads that require capture off it until then.",
                probe.kernel_release,
                probe.cgroup_v2_available,
                probe.bpf_fs_available,
                reason,
            );
        }
    }
}

/// Exact removal of the host TCP nat chains and jumps that the iptables
/// fallback of releases before issue #7851 installed. Stale UDP state is reaped
/// by [`udp_pre_setup_teardown_commands`].
fn cleanup_commands_for_plan(include_v6: bool) -> Vec<String> {
    let v4 = IptablesPlan::cleanup_split();
    let mut commands = v4.iptables;
    commands.extend(v4.ip_routing);
    if include_v6 {
        let v6 = IptablesPlan::cleanup_v6_split();
        // The ip6tables-TABLE teardown is guarded behind an `ip6tables`
        // availability probe — stale v6 chains from an earlier config should not
        // make node-agent fallback cleanup fail when `ip6tables` is absent.
        commands.extend(
            v6.iptables
                .iter()
                .map(|cmd| ip6tables_best_effort_wrapped_command(cmd)),
        );
        commands.extend(v6.ip_routing);
    }
    commands
}

/// The UNCONDITIONAL pre-setup teardown of the EXACT Ferrum-owned UDP TPROXY
/// state, regardless of the current `udp_capture_enabled` (codex r4). Mirrors
/// [`cleanup_commands_for_plan`]'s ip6tables-guard discipline, but composes ONLY
/// the UDP teardown (mangle chains + fwmark rule by stable priority + local
/// route) — never the TCP nat chains, which setup is about to rebuild — so it can
/// run before setup to reap stale UDP state from a prior UDP-enabled-then-crashed
/// run without disturbing TCP capture. The IPv6 table half is guarded behind the
/// `ip6tables` probe, which checks the **mangle** table (where the UDP TPROXY
/// chains live — probing `nat` would wrongly skip the mangle teardown on a host
/// with mangle but no nat table, codex r10); the raw `ip`/`ip -6` routing halves
/// are emitted unconditionally (they do not depend on `ip6tables` and must not
/// leak the fwmark rule/route when it is absent). Every command is
/// idempotent/best-effort.
fn udp_pre_setup_teardown_commands(include_v6: bool) -> Vec<String> {
    let v4 = IptablesPlan::udp_teardown_split();
    let mut commands = v4.iptables;
    commands.extend(v4.ip_routing);
    if include_v6 {
        let v6 = IptablesPlan::udp_teardown_v6_split();
        commands.extend(
            v6.iptables
                .iter()
                .map(|cmd| ip6tables_best_effort_wrapped_udp_command(cmd)),
        );
        commands.extend(v6.ip_routing);
    }
    commands
}

fn ip6tables_best_effort_wrapped_command(cmd: &str) -> String {
    // TCP mesh capture lives in the `nat` table, so the availability probe checks
    // `nat` for the setup/cleanup paths that wrap nat (and mixed nat+mangle) rules.
    ip6tables_best_effort_wrapped_command_for_table(cmd, "nat")
}

/// The UDP TPROXY teardown operates on the `mangle` table, so it must probe
/// `mangle` — NOT `nat` — for ip6tables availability: a host with `mangle`
/// support but no `nat` table would otherwise wrongly skip the mangle UDP
/// teardown behind a `nat` probe (codex r10).
fn ip6tables_best_effort_wrapped_udp_command(cmd: &str) -> String {
    ip6tables_best_effort_wrapped_command_for_table(cmd, "mangle")
}

fn ip6tables_best_effort_wrapped_command_for_table(cmd: &str, table: &str) -> String {
    // Shared with the Ambient per-pod-netns UDP producer's teardown so the probe
    // shape can never drift between the node-agent fallback cleanup and the
    // producer (`IptablesPlan::udp_teardown_script`).
    crate::capture::ip6tables_probe_guard(cmd, table)
}

/// Execute a list of shell commands (iptables/ip6tables cleanup) sequentially.
///
/// Each command is run via `sh -c` so that shell operators (`||`, `2>/dev/null`)
/// are interpreted correctly. Execution stops on the first command failure.
/// Commands include their own best-effort `|| true` guards where continuing
/// after an absent chain is safe.
///
/// Only invoked through [`remove_stale_fallback_host_rules`], which `run` calls
/// at startup with `FERRUM_NODE_AGENT_FALLBACK_MODE=iptables`. The commands are
/// the fixed, exact deletions from [`cleanup_commands_for_plan`] and
/// [`udp_pre_setup_teardown_commands`]; no operator input reaches them.
async fn execute_iptables_commands(
    commands: &[String],
    phase: &'static str,
) -> Result<(), anyhow::Error> {
    execute_iptables_commands_with(commands, phase, |cmd| {
        let mut command = tokio::process::Command::new("sh");
        command.arg("-c").arg(cmd);
        async move { command.output().await }
    })
    .await
}

async fn execute_iptables_commands_with<F, Fut>(
    commands: &[String],
    phase: &'static str,
    mut execute: F,
) -> Result<(), anyhow::Error>
where
    F: FnMut(&str) -> Fut,
    Fut: std::future::Future<Output = std::io::Result<std::process::Output>>,
{
    for cmd in commands {
        debug!(command = %crate::startup::sanitize_startup_scalar(cmd), phase, "Executing iptables command");
        match execute(cmd).await {
            Ok(output) => {
                if output.status.success() {
                    debug!(command = %crate::startup::sanitize_startup_scalar(cmd), phase, "iptables command succeeded");
                } else {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    let exit_code = output.status.code();
                    error!(
                        command = %crate::startup::sanitize_startup_scalar(cmd),
                        phase,
                        exit_code,
                        stderr = %crate::startup::sanitize_startup_scalar(stderr.trim()),
                        "iptables command failed"
                    );
                    anyhow::bail!(
                        "iptables {phase} command failed with {}; provider details \
                         withheld. Verify iptables/ip6tables availability and NET_ADMIN",
                        output.status
                    );
                }
            }
            Err(e) => {
                error!(
                    command = %crate::startup::sanitize_startup_scalar(cmd),
                    phase,
                    error = %crate::startup::sanitize_startup_scalar(&e),
                    "Failed to spawn iptables command"
                );
                return Err(anyhow::anyhow!(
                    "failed to spawn iptables {phase} command ({:?}); provider details withheld. \
                     Verify /bin/sh and iptables/ip6tables availability and execution permissions",
                    e.kind()
                ));
            }
        }
    }
    Ok(())
}

// Backend errors are opaque provider strings. Retaining one as an inner
// cause would bypass the safe outer diagnostic at final startup rendering.
fn backend_startup_error(operation: &'static str) -> anyhow::Error {
    anyhow::anyhow!(
        "node-agent eBPF {operation} failed (backend details withheld). Verify kernel eBPF \
         support, cgroup/bpffs mounts, and BPF permissions before retrying startup"
    )
}

fn initialize_backend(
    backend: &mut dyn EbpfBackend,
    config: &NodeAgentConfig,
    metrics: &NodeAgentMetrics,
) -> Result<(), anyhow::Error> {
    if let Err(error) = config.capture_config.validate_proxy_uid() {
        metrics.set_topology_degraded("capture_unavailable");
        metrics.set_capture_state(NODE_AGENT_CAPTURE_STATE_UNAVAILABLE);
        return Err(anyhow::Error::msg(error));
    }
    if config.capture_config.mode != CaptureMode::Ebpf {
        metrics.set_topology_degraded("capture_mode_not_ebpf");
        metrics.set_capture_state(NODE_AGENT_CAPTURE_STATE_UNAVAILABLE);
        anyhow::bail!(
            "node_agent mode requires FERRUM_MESH_CAPTURE_MODE=ebpf for the managed capture backend; \
             got {:?}. Use the explicit injector path for iptables capture.",
            config.capture_config.mode
        );
    }

    if backend.load_programs().is_err() {
        metrics.set_topology_degraded("capture_unavailable");
        metrics.set_capture_state(NODE_AGENT_CAPTURE_STATE_UNAVAILABLE);
        return Err(backend_startup_error("program load"));
    }

    // Single owner of the inbound-redirect ROUTING teardown across this
    // function. Set once the routing is installed and cleared the moment it is
    // removed, so exactly one path removes it: the in-place removal on a
    // partially-applied install (no classifier ever attached there), or the
    // rollback sweep below — which runs AFTER `cleanup_all` has retried the
    // classifier detach, because routing must never be pulled out from under a
    // classifier that may still be live.
    let routing_installed = std::cell::Cell::new(false);

    // Programs (and any bpffs pins created during load) are live. Every
    // subsequent failure must roll back via `cleanup_all` before returning so
    // a crashed/retried startup cannot leave stale Ferrum maps under
    // `/sys/fs/bpf/ferrum`. The guard also covers an unwind out of the init
    // steps. `run_with_backend` takes ownership only after this function
    // returns Ok, so exactly one of the two owners ever cleans up.
    let mut rollback = LoadedBackendRollback::new(backend, &routing_installed);
    match initialize_backend_after_load(rollback.backend_mut(), config, metrics, &routing_installed)
    {
        Ok(()) => {
            rollback.commit();
            Ok(())
        }
        Err(err) => {
            rollback.roll_back(&err);
            Err(err)
        }
    }
}

fn initialize_backend_after_load(
    backend: &mut dyn EbpfBackend,
    config: &NodeAgentConfig,
    metrics: &NodeAgentMetrics,
    routing_installed: &std::cell::Cell<bool>,
) -> Result<(), anyhow::Error> {
    let require_sock_ops = config.capture_contract.proxy_mode == NodeAgentProxyMode::NodeWaypoint;
    if backend
        .update_capture_config(
            &config
                .capture_contract
                .bpf_capture_config_for_topology(false),
        )
        .is_err()
    {
        metrics.set_topology_degraded("capture_unavailable");
        metrics.set_capture_state(NODE_AGENT_CAPTURE_STATE_UNAVAILABLE);
        return Err(backend_startup_error("capture configuration map update"));
    }

    if require_sock_ops {
        let node_source_ips = match node_agent_node_source_ips_from_env() {
            Ok(ips) => ips,
            Err(e) => {
                metrics.set_topology_degraded("capture_unavailable");
                metrics.set_capture_state(NODE_AGENT_CAPTURE_STATE_UNAVAILABLE);
                return Err(anyhow::Error::msg(e));
            }
        };
        for ip in &node_source_ips.ipv4 {
            if backend.update_node_ip(*ip).is_err() {
                metrics.set_topology_degraded("capture_unavailable");
                metrics.set_capture_state(NODE_AGENT_CAPTURE_STATE_UNAVAILABLE);
                return Err(backend_startup_error("IPv4 node source map update"));
            }
        }
        for ip in &node_source_ips.ipv6 {
            if backend.update_node_ip6(*ip).is_err() {
                metrics.set_topology_degraded("capture_unavailable");
                metrics.set_capture_state(NODE_AGENT_CAPTURE_STATE_UNAVAILABLE);
                return Err(backend_startup_error("IPv6 node source map update"));
            }
        }
        if node_source_ips.is_empty() {
            // The NodeWaypoint inbound direct-pod guard now admits the relay's
            // marked SYN only when it ALSO comes from a trusted node source IP
            // (so a forgeable socket mark alone cannot bypass HBONE/mTLS). The
            // inbound HBONE relay dials backend pods from a node-local source
            // address, so with an empty node-source set the guard would drop the
            // relay's own dials — and every other new connection to enrolled pods —
            // silently. Fail closed instead of black-holing the data path: the
            // relay source IP is CNI-specific (e.g. the node's pod-CIDR gateway
            // or its kubelet probe source) and cannot be auto-detected, so the
            // operator must supply it explicitly.
            metrics.set_topology_degraded("capture_unavailable");
            metrics.set_capture_state(NODE_AGENT_CAPTURE_STATE_UNAVAILABLE);
            return Err(anyhow::Error::msg(
                "NodeWaypoint inbound direct-pod guard requires at least one trusted node \
                 source IP, but neither FERRUM_NODE_AGENT_NODE_IP nor FERRUM_NODE_AGENT_NODE_IPS \
                 is set. The inbound HBONE relay dials backend pods from a node-local source \
                 address, so the source-bound guard would drop the relay's own SYNs (and every \
                 other new connection to enrolled pods). Set the host source address(es) used to \
                 reach local pods — CNI-specific, e.g. the node's pod-CIDR gateway or kubelet \
                 probe source — via nodeAgent.trustedKubeletProbeSourceIps (FERRUM_NODE_AGENT_NODE_IP / \
                 FERRUM_NODE_AGENT_NODE_IPS).",
            ));
        }
    }

    if let Some(uid) = config.capture_config.proxy_uid
        && backend.update_bypass_uid(uid).is_err()
    {
        metrics.set_topology_degraded("capture_unavailable");
        metrics.set_capture_state(NODE_AGENT_CAPTURE_STATE_UNAVAILABLE);
        return Err(backend_startup_error("proxy UID bypass map update"));
    }

    for cidr in &config.capture_config.include_cidrs {
        if backend.update_cidr_include(cidr).is_err() {
            metrics.set_topology_degraded("capture_unavailable");
            metrics.set_capture_state(NODE_AGENT_CAPTURE_STATE_UNAVAILABLE);
            return Err(backend_startup_error("include CIDR map update"));
        }
    }
    for cidr in &config.capture_config.exclude_cidrs {
        if backend.update_cidr_exclude(cidr).is_err() {
            metrics.set_topology_degraded("capture_unavailable");
            metrics.set_capture_state(NODE_AGENT_CAPTURE_STATE_UNAVAILABLE);
            return Err(backend_startup_error("exclude CIDR map update"));
        }
    }
    for port in &config.capture_config.exclude_ports {
        if backend.update_port_exclude(*port).is_err() {
            metrics.set_topology_degraded("capture_unavailable");
            metrics.set_capture_state(NODE_AGENT_CAPTURE_STATE_UNAVAILABLE);
            return Err(backend_startup_error("excluded port map update"));
        }
    }
    // Per-pod `includeOutboundPorts` narrowing is applied later in
    // `handle_pod_added` via `apply_include_outbound_ports` because the
    // BPF map is keyed by per-pod cgroup id, not by the global
    // capture-config slot. `initialize_backend` only seeds the
    // node-global shape (CIDR includes/excludes, port excludes, proxy
    // UID bypass).

    if require_sock_ops {
        // SOCK_OPS at the cgroup root carries BOTH TCP-layer telemetry AND the
        // GAP-2M accept-side cookie bridge that node-waypoint per-pod identity
        // resolution depends on. A failure here is therefore not merely lost
        // counters: with no accept-side cookie stamping, every node-waypoint
        // connection resolves `UnknownCookie` and scoped authz fails closed.
        // Surface it as topology degradation (gauge + error) — not a quiet
        // telemetry warning — and refuse readiness so operators see identity
        // resolution is down before traffic is admitted.
        if backend.attach_sock_ops(&config.cgroup_root).is_err() {
            metrics.set_topology_degraded("node_waypoint_sock_ops_unavailable");
            metrics.set_capture_state(NODE_AGENT_CAPTURE_STATE_IDENTITY_BRIDGE_UNAVAILABLE);
            error!(
                cgroup_root = %crate::startup::sanitize_startup_scalar(&config.cgroup_root),
                error = "SOCK_OPS attachment failed",
                "Failed to attach SOCK_OPS in node-waypoint mode: the GAP-2M accept-side \
                     cookie bridge is not running, so per-pod source-identity resolution would \
                     be disabled and scoped node-waypoint authz would fail closed (TCP-layer \
                     telemetry is also lost). Refusing startup so /health cannot report Ready \
                     for a partially attached node-waypoint topology. Set \
                     ferrum_mesh_node_topology_degraded{{reason=\"node_waypoint_sock_ops_unavailable\"}}=1."
            );
            anyhow::bail!(
                "node-waypoint eBPF capture requires the SOCK_OPS identity bridge to attach; \
                 source workload identity resolution would be unavailable. SOCK_OPS attachment \
                 failed (backend details withheld). Verify the cgroup root and BPF permissions, \
                 and that the node runs Linux 5.15 or later"
            );
        }
    }

    // Inbound tc ingress redirect (issue #3287). Routing goes in BEFORE the
    // classifier: the classifier is what starts assigning sockets, and a
    // classifier live without the local-delivery rule would mark packets that
    // the `main` table then forwards to the pod anyway — an assigned-but-
    // forwarded packet that never reaches either endpoint. Installing routing
    // first means an aborted startup leaves only inert routing behind.
    let ingress_redirect_enabled = config.capture_contract.ingress_redirect_enabled();
    if ingress_redirect_enabled {
        if let Err(e) =
            install_ingress_redirect_routing(config.capture_contract.ingress_capture_supports_ipv6)
        {
            // The `ip` batch is not atomic: the v4 rule can be installed when
            // the v6 route fails. Remove exactly the Ferrum-owned rule/route on
            // this path too — an inert leftover priority/table entry still
            // claims the fwmark, which can interfere with other software that
            // uses it (and would silently pre-satisfy a later reinstall).
            //
            // Safe to remove IN PLACE, unlike every other failure path below:
            // no classifier has been attached yet, so there is nothing live that
            // could be stranded by the routing going away first. The flag stays
            // false so the rollback sweep does not remove it a second time.
            remove_ingress_redirect_routing();
            metrics.set_topology_degraded("node_waypoint_ingress_redirect_unavailable");
            metrics.set_capture_state(NODE_AGENT_CAPTURE_STATE_UNAVAILABLE);
            anyhow::bail!(
                "NodeWaypoint inbound tc ingress redirect requires policy routing for local \
                 delivery of assigned packets, but installing it failed: {e}. Ensure iproute2 \
                 (`ip`) is present in the node-agent image and the container has NET_ADMIN."
            );
        }
        // From here on the routing exists and the rollback owns removing it,
        // after `cleanup_all` has retried the classifier detach.
        routing_installed.set(true);
        for iface in &config.capture_contract.ingress_redirect_ifaces {
            if backend.attach_ingress_redirect(iface).is_err() {
                // Fail closed and unwind: a half-attached redirect would capture
                // inbound traffic on some interfaces and not others, which is
                // exactly the ambiguous state this feature exists to remove.
                //
                // Detach here, but do NOT remove the routing yet: if this detach
                // fails, the classifier attached to an earlier interface is
                // still live, and removing its local-delivery routing would
                // strand every packet it assigns. The rollback sweep removes the
                // routing after `cleanup_all` has retried the detach, and
                // withholds it if the classifier still cannot be proven gone.
                if let Err(detach_err) = backend.detach_ingress_redirect() {
                    warn!(
                        error = %crate::startup::sanitize_startup_scalar(&detach_err),
                        "Failed to detach the NodeWaypoint inbound tc ingress redirect while \
                         unwinding a failed attach; cleanup will retry before its routing is \
                         removed"
                    );
                }
                metrics.set_topology_degraded("node_waypoint_ingress_redirect_unavailable");
                metrics.set_capture_state(NODE_AGENT_CAPTURE_STATE_UNAVAILABLE);
                anyhow::bail!(
                    "Failed to attach the NodeWaypoint inbound tc ingress redirect to \
                     {} (backend details withheld). Verify the interface exists on this node \
                     (FERRUM_NODE_AGENT_INGRESS_REDIRECT_IFACES) and the container has \
                     NET_ADMIN.",
                    crate::startup::sanitize_config_interface_name(
                        "FERRUM_NODE_AGENT_INGRESS_REDIRECT_IFACES",
                        iface
                    )
                );
            }
        }
        info!(
            ifaces = %crate::startup::sanitize_startup_scalar(format_args!("{:?}", config.capture_contract.ingress_redirect_ifaces)),
            capture_port = %crate::startup::sanitize_startup_scalar(config.capture_contract.ingress_capture_port),
            hbone_port = %crate::startup::sanitize_startup_scalar(config.capture_contract.hbone_redirect_port),
            mark = format!("{:#x}", config.capture_contract.node_waypoint_ingress_redirect_mark),
            table = NODE_WAYPOINT_INGRESS_REDIRECT_TABLE,
            "NodeWaypoint inbound tc ingress redirect installed; enrolled workloads no longer \
             depend on a node-global iptables REDIRECT for inbound capture"
        );
    }

    if let Err(e) = backend.validate_startup_ready(require_sock_ops) {
        // Startup is not ready, so nothing may keep steering inbound traffic:
        // unwind the redirect in the same order shutdown uses — detach the
        // classifier FIRST, and only remove the routing it depended on once the
        // classifier is provably gone — so no window exists where packets are
        // assigned but no longer locally delivered. The routing removal itself
        // is the rollback sweep's, after `cleanup_all` retries this detach.
        if ingress_redirect_enabled && let Err(detach_err) = backend.detach_ingress_redirect() {
            warn!(
                error = %crate::startup::sanitize_startup_scalar(&detach_err),
                "Failed to detach the NodeWaypoint inbound tc ingress redirect while unwinding \
                 a failed startup validation; cleanup will retry before its routing is removed"
            );
        }
        if require_sock_ops && e.contains("SOCK_OPS") {
            metrics.set_topology_degraded("node_waypoint_sock_ops_unavailable");
            metrics.set_capture_state(NODE_AGENT_CAPTURE_STATE_IDENTITY_BRIDGE_UNAVAILABLE);
        } else {
            metrics.set_topology_degraded("capture_unavailable");
            metrics.set_capture_state(NODE_AGENT_CAPTURE_STATE_UNAVAILABLE);
        }
        let failure = if require_sock_ops && e.contains("SOCK_OPS") {
            "SOCK_OPS identity bridge readiness validation"
        } else {
            "startup validation"
        };
        return Err(backend_startup_error(failure));
    }

    if ingress_redirect_enabled {
        metrics.set_ingress_topology(IngressTopologyStatus::validating(
            config.capture_contract.ingress_redirect_ifaces.len(),
        ));
        metrics.set_capture_state(NODE_AGENT_CAPTURE_STATE_INTERFACE_TOPOLOGY_UNAVAILABLE);
        info!(
            "BPF programs loaded and maps initialized; NodeWaypoint ingress topology proof pending"
        );
    } else {
        metrics.set_capture_state(NODE_AGENT_CAPTURE_STATE_READY);
        info!("BPF programs loaded and maps initialized");
    }
    Ok(())
}

/// Rollback owner for the window between a successful `load_programs` and a
/// successful `initialize_backend`. In that window the bpffs pins are live but
/// nothing owns them yet, so any exit — error return **or unwind** — must
/// `cleanup_all` exactly once. `commit` hands the window off to
/// [`InitializedBackendOwner`] instead.
struct LoadedBackendRollback<'a, 'r> {
    backend: &'a mut dyn EbpfBackend,
    /// Cleared by the first of `commit`/`roll_back`/`Drop`, so cleanup is
    /// exactly-once no matter which one wins.
    armed: bool,
    /// Shared with `initialize_backend_after_load`: `true` once the
    /// inbound-redirect policy routing is installed and not yet removed. This
    /// rollback is its single removal owner from that point on, and removes it
    /// only AFTER `cleanup_all` (which retries the classifier detach) and only
    /// when no classifier is still recorded as attached.
    routing_installed: &'r std::cell::Cell<bool>,
}

impl<'a, 'r> LoadedBackendRollback<'a, 'r> {
    fn new(backend: &'a mut dyn EbpfBackend, routing_installed: &'r std::cell::Cell<bool>) -> Self {
        Self {
            backend,
            armed: true,
            routing_installed,
        }
    }

    fn backend_mut(&mut self) -> &mut dyn EbpfBackend {
        &mut *self.backend
    }

    /// Initialization succeeded: disarm without cleanup so the caller's
    /// `InitializedBackendOwner` becomes the single cleanup owner. The routing
    /// stays installed — it is now the running agent's, torn down by
    /// `shutdown_backend_state`.
    fn commit(mut self) {
        self.armed = false;
        self.routing_installed.set(false);
    }

    /// Roll back now. Cleanup errors are warned alongside the original cause
    /// and never replace it.
    fn roll_back(mut self, original: &anyhow::Error) {
        self.armed = false;
        if let Err(cleanup_err) = self.backend.cleanup_all() {
            warn!(
                error = %crate::startup::sanitize_startup_scalar(&cleanup_err),
                original_error = %crate::startup::sanitize_startup_scalar(original),
                "Failed to roll back BPF state after node-agent initialization failure; \
                 original error preserved"
            );
        }
        self.release_routing("startup rollback");
    }

    /// Remove the Ferrum-owned inbound-redirect routing, once and only once
    /// `cleanup_all` has run and left no classifier recorded as attached.
    fn release_routing(&mut self, context: &'static str) {
        if !self.routing_installed.replace(false) {
            return;
        }
        release_ingress_redirect_routing(&*self.backend, context);
    }
}

impl Drop for LoadedBackendRollback<'_, '_> {
    fn drop(&mut self) {
        // Only reached on an unwind out of the init steps; the error and
        // success paths disarm first. `cleanup_all` is synchronous, so this is
        // safe to run in Drop.
        if !self.armed {
            return;
        }
        self.armed = false;
        if let Err(cleanup_err) = self.backend.cleanup_all() {
            warn!(
                error = %crate::startup::sanitize_startup_scalar(&cleanup_err),
                "Failed to roll back BPF state while unwinding out of node-agent initialization"
            );
        }
        self.release_routing("startup unwind");
    }
}

/// Remove the Ferrum-owned inbound-redirect policy routing — but only once no
/// classifier can still be live.
///
/// The ordering is the whole point. A live classifier WITHOUT its local-delivery
/// routing is the harmful half-state: it keeps assigning packets to the capture
/// socket while the `main` table forwards them to the pod, so they reach neither
/// endpoint. An inert leftover `ip rule`/`ip route` is harmless by comparison
/// (it only claims the redirect fwmark). So when the detach did not provably
/// succeed — after `cleanup_all` has already retried it — the routing is
/// deliberately RETAINED and the operator is told how to finish the teardown.
fn release_ingress_redirect_routing(backend: &dyn EbpfBackend, context: &'static str) {
    if backend.ingress_redirect_attached() {
        warn!(
            context,
            table = NODE_WAYPOINT_INGRESS_REDIRECT_TABLE,
            "The NodeWaypoint inbound tc ingress redirect classifier is still attached after \
             cleanup retried its detach, so its local-delivery routing is deliberately RETAINED: \
             removing it now would strand every packet the classifier still assigns. Remove the \
             classifier manually (`tc filter del dev <iface> ingress`); the leftover `ip rule` / \
             `ip route` entries are inert until then."
        );
        return;
    }
    remove_ingress_redirect_routing();
}

/// Single owner of `cleanup_all` after successful `initialize_backend`.
///
/// Every post-init exit — Kubernetes client construction failure, normal
/// shutdown, or Drop on unwind — must invoke cleanup exactly once through this
/// type. `initialize_backend` owns rollback for pre-success failures so the
/// two paths never double-clean.
enum InitializedBackend<'a> {
    Owned(Box<dyn EbpfBackend>),
    Borrowed(&'a mut dyn EbpfBackend),
}

impl<'a> InitializedBackend<'a> {
    fn as_mut(&mut self) -> &mut dyn EbpfBackend {
        match self {
            Self::Owned(backend) => backend.as_mut(),
            Self::Borrowed(backend) => &mut **backend,
        }
    }
}

struct InitializedBackendOwner<'a> {
    backend: InitializedBackend<'a>,
    /// Latched by the first cleanup so every later path (including `Drop`) is a
    /// no-op. This is the whole exactly-once mechanism; there is no second
    /// cleanup owner after `initialize_backend` returns `Ok`.
    cleaned_up: bool,
    /// Whether this agent installed the inbound-redirect policy routing.
    ///
    /// `initialize_backend` hands routing ownership over on success, so every
    /// exit from here — normal shutdown, a late startup/runtime error, or `Drop`
    /// — releases it through [`release_ingress_redirect_routing`]. Without this
    /// the non-shutdown exits would leave an inert Ferrum-owned rule/route
    /// claiming the redirect fwmark.
    ingress_redirect_enabled: bool,
}

impl InitializedBackendOwner<'static> {
    fn new(backend: Box<dyn EbpfBackend>, ingress_redirect_enabled: bool) -> Self {
        Self {
            backend: InitializedBackend::Owned(backend),
            cleaned_up: false,
            ingress_redirect_enabled,
        }
    }
}

impl<'a> InitializedBackendOwner<'a> {
    fn borrowed(backend: &'a mut dyn EbpfBackend, ingress_redirect_enabled: bool) -> Self {
        Self {
            backend: InitializedBackend::Borrowed(backend),
            cleaned_up: false,
            ingress_redirect_enabled,
        }
    }

    fn backend_mut(&mut self) -> &mut dyn EbpfBackend {
        self.backend.as_mut()
    }

    /// Run the ordered shutdown teardown ([`shutdown_backend_state`]) exactly
    /// once. A later `Drop` observes the latch and does nothing.
    fn shutdown_pods(
        &mut self,
        pod_states: &DashMap<String, PodAttachmentState>,
        config: &NodeAgentConfig,
    ) {
        if self.cleaned_up {
            return;
        }
        self.cleaned_up = true;
        shutdown_backend_state(self.backend.as_mut(), pod_states, config);
    }

    /// Disarm automatic cleanup while deliberately preserving the installed
    /// fail-closed backend state. This is reserved for the case where a durable
    /// inter-process proof cannot be retracted before shutdown; running
    /// `cleanup_all` from `Drop` would otherwise mutate capture underneath that
    /// stale proof.
    fn preserve_fail_closed_state(&mut self, context: &'static str) {
        if self.cleaned_up {
            return;
        }
        self.cleaned_up = true;
        warn!(
            context,
            "Preserving installed BPF and routing state because durable proof retraction failed"
        );
    }

    /// Cleanup after a late startup/runtime error (e.g. Kubernetes client
    /// construction). Preserves `err` as the returned cause; cleanup failures
    /// are surfaced as structured warnings only.
    fn fail_with(mut self, err: anyhow::Error) -> anyhow::Error {
        self.cleanup_once_preserving(&err, "startup/runtime error");
        err
    }

    fn cleanup_once(&mut self, context: &'static str) {
        if self.cleaned_up {
            return;
        }
        self.cleaned_up = true;
        if let Err(cleanup_err) = self.backend.as_mut().cleanup_all() {
            warn!(
                error = %crate::startup::sanitize_startup_scalar(&cleanup_err),
                context,
                "Failed to cleanup BPF state; pins may remain under bpffs until the next successful cleanup"
            );
        }
        self.release_ingress_redirect_routing(context);
    }

    fn cleanup_once_preserving(&mut self, original: &anyhow::Error, context: &'static str) {
        if self.cleaned_up {
            return;
        }
        self.cleaned_up = true;
        if let Err(cleanup_err) = self.backend.as_mut().cleanup_all() {
            warn!(
                error = %crate::startup::sanitize_startup_scalar(&cleanup_err),
                original_error = %crate::startup::sanitize_startup_scalar(original),
                context,
                "Failed to cleanup BPF state after error; original error preserved"
            );
        }
        self.release_ingress_redirect_routing(context);
    }

    /// Release the inbound-redirect routing after `cleanup_all` has retried the
    /// classifier detach. `shutdown_pods` does its own ordered release inside
    /// [`shutdown_backend_state`] and latches `cleaned_up`, so the two never
    /// both run.
    fn release_ingress_redirect_routing(&mut self, context: &'static str) {
        if !self.ingress_redirect_enabled {
            return;
        }
        release_ingress_redirect_routing(&*self.backend.as_mut(), context);
    }
}

impl Drop for InitializedBackendOwner<'_> {
    fn drop(&mut self) {
        // Panic / early-return safety net. No-op when `shutdown_pods` or
        // `fail_with` already cleaned up.
        self.cleanup_once("drop");
    }
}

/// Shutdown half of the per-pod teardown: drop each enrolled pod's registry
/// entry and readiness markers, and hand its BPF links over to the next
/// generation instead of detaching them (GHSA-7q68-vc4h-r27x).
///
/// A shutdown is not a removal. A DaemonSet rollout, config change, or upgrade
/// stops this process while every enrolled pod keeps running, and detaching
/// here used to turn each of them into a plain pod — reachable in plaintext by
/// any caller, past `PeerAuthentication STRICT` and every `AuthorizationPolicy`
/// — until the next generation re-enrolled it. Pinned links stay attached
/// instead: in NodeWaypoint mode the direct-pod guard keeps dropping non-relay
/// inbound connections, and the capture hooks keep steering outbound TCP at an
/// in-netns listener that is closed while the registry entry is gone, so
/// connects are refused rather than leaving uncaptured. The next generation
/// adopts the pins and releases each once it has re-enrolled that pod or proven
/// it removed.
fn detach_enrolled_pods(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    config: &NodeAgentConfig,
) {
    for entry in pod_states.iter() {
        let state = entry.value();
        // Drop the in-netns registry entry + readiness marker so a mesh proxy
        // that keeps running after this node-agent stops/restarts closes the
        // pod's in-netns listener: the still-attached capture hook then fails
        // the pod's outbound connects closed until the next generation
        // re-enrolls the pod and republishes the entry.
        if let Some(dir) = &config.node_waypoint_pod_registry_dir {
            remove_pod_registry(dir, &state.pod_uid);
            remove_pod_ready_marker(dir, &state.pod_uid);
        }
        if state.attached
            && let Err(e) = backend.retain_pod_for_restart(&state.pod_uid)
        {
            warn!(pod_uid = %crate::startup::sanitize_k8s_identifier(&state.pod_uid), error = %crate::startup::sanitize_startup_scalar(&e), "Failed to detach unpinned BPF programs during shutdown");
        }
    }
}

/// Ordered node-agent teardown: per-pod handover first (dropping each enrolled
/// pod's registry entry and readiness markers, and leaving its pinned links
/// attached — see [`detach_enrolled_pods`]), then the node-global
/// `cleanup_all`.
///
/// This is the whole body of the normal shutdown path;
/// [`InitializedBackendOwner::shutdown_pods`] adds only the exactly-once latch.
/// Keeping it a free function over a *borrowed* backend is what lets the
/// inline tests assert the ordering and the fail-closed UDP behaviour below
/// against the real production code rather than a test-local copy (the owner
/// takes the backend by value, so a consumed mock is no longer observable).
///
/// Deliberately does NOT write the `.udp-not-ready` ack. By this point this
/// process has given up the tc classifier and its pod-IP maps: a pinned guard
/// keeps enforcing the last published UDP readiness (open for a ready pod),
/// and an unpinned one is detached, so the host-veth gate that normally drops
/// pod-originated UDP is not *closed* in either case. If a mesh proxy keeps
/// running across a node-agent DaemonSet restart, publishing the ack would
/// tell its still-live per-netns
/// producer that the host gate is closed (`retain_guard = false`) and let it
/// tear its in-netns DROP guard down into plaintext — enrolled pods would then
/// egress UDP uncaptured/unauthorized until the new node-agent re-enrolls and
/// reopens the producer. Fail closed instead: withholding the ack makes
/// `await_udp_not_ready_ack` time out on the producer side, so it retains the
/// in-netns guard (self-healing — reaped on the producer's next open). A fresh
/// ack is only ever published by `reconcile_udp_capture_readiness` once the BPF
/// gate is verifiably re-closed, which a restarted node-agent re-derives from
/// live state rather than trusting a persisted marker.
fn shutdown_backend_state(
    backend: &mut dyn EbpfBackend,
    pod_states: &DashMap<String, PodAttachmentState>,
    config: &NodeAgentConfig,
) {
    detach_enrolled_pods(backend, pod_states, config);
    let ingress_redirect_enabled = config.capture_contract.ingress_redirect_enabled();
    // Detach the node-level ingress redirect BEFORE removing its routing: with
    // the classifier gone no further packets are assigned, so the window
    // between the two steps cannot strand an assigned packet with no local
    // route. `cleanup_all` below RETRIES a failed detach (the links are owned by
    // the backend, so a failure keeps its attachment recorded), and the routing
    // removal is deferred until after that retry — and skipped entirely if the
    // classifier still cannot be proven gone.
    if ingress_redirect_enabled && let Err(e) = backend.detach_ingress_redirect() {
        warn!(
            error = %crate::startup::sanitize_startup_scalar(&e),
            context = "shutdown",
            "Failed to detach the inbound tc ingress redirect; inbound traffic for enrolled \
             pods may be steered at a listener that is going away until the classifier is \
             removed manually (`tc filter del dev <iface> ingress`). Cleanup will retry before \
             its local-delivery routing is removed."
        );
    }
    if let Err(cleanup_err) = backend.cleanup_all() {
        warn!(
            error = %crate::startup::sanitize_startup_scalar(&cleanup_err),
            context = "shutdown",
            "Failed to cleanup BPF state; pins may remain under bpffs until the next successful cleanup"
        );
    }
    if ingress_redirect_enabled {
        release_ingress_redirect_routing(&*backend, "shutdown");
    }
}

/// Test-only seams for the issue #2371 startup-rollback contract.
///
/// Every item here exists solely so external unit tests (`tests/unit/`) can
/// drive the *production* rollback paths through `crate::_test_support`.
///
/// These probes call the production entry points (`initialize_backend`,
/// `InitializedBackendOwner::{shutdown_pods, fail_with}`) directly — there is no
/// test-only twin of the cleanup logic to drift from.
#[doc(hidden)]
pub mod startup_cleanup_test_seams {
    use super::*;
    use crate::ebpf::{MockCleanupWatch, MockEbpfBackend};
    use std::sync::Arc;
    use std::sync::atomic::Ordering;

    /// Did the *failed* step leave a live capture config behind?
    ///
    /// Read from the mock's pre-cleanup snapshot when rollback ran, because
    /// `cleanup_all` clears `capture_config` — sampling the live field after a
    /// rollback would report `false` no matter what the step did.
    fn capture_config_set_before_cleanup(backend: &MockEbpfBackend) -> bool {
        backend
            .pre_cleanup_state
            .as_ref()
            .map(|pre| pre.capture_config_set)
            .unwrap_or_else(|| backend.capture_config.is_some())
    }

    /// Observable result for the external #2371 startup-cleanup probes.
    #[derive(Debug, Clone)]
    pub struct NodeAgentStartupCleanupProbe {
        pub ok: bool,
        pub error: Option<String>,
        pub cleanup_all_calls: usize,
        pub cleaned_up: bool,
        /// Sampled at the last point the mock is directly observable, i.e. just
        /// before an `InitializedBackendOwner` takes it by value. `cleanup_all`
        /// does not reset this flag, so it survives a rollback.
        pub programs_loaded: bool,
        /// Whether the capture config was live *before* any cleanup wiped it
        /// (see `capture_config_set_before_cleanup`), so a rollback cannot make
        /// this read `false` vacuously.
        pub capture_config_set: bool,
    }

    fn local_pod_ebpf_test_config() -> NodeAgentConfig {
        let mut capture_config = CaptureConfig::explicit(15006, 15001);
        capture_config.mode = CaptureMode::Ebpf;
        NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config,
            cgroup_root: "/sys/fs/cgroup".to_string(),
            bpf_fs_path: "/sys/fs/bpf".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        }
    }

    /// Mock state sampled just before an `InitializedBackendOwner` takes the
    /// backend by value (after which it is no longer directly observable).
    #[derive(Clone, Copy)]
    struct SampledMock {
        programs_loaded: bool,
        capture_config_set: bool,
    }

    /// A successfully initialized mock, plus its pre-move sample.
    struct InitializedMock {
        config: NodeAgentConfig,
        backend: MockEbpfBackend,
        sampled: SampledMock,
    }

    /// Run `initialize_backend` over `backend`, which the caller must have set
    /// up to reach a *successful* init. An unexpected init failure
    /// short-circuits to a probe the calling test can report verbatim.
    fn initialize_or_report(
        mut backend: MockEbpfBackend,
    ) -> Result<InitializedMock, NodeAgentStartupCleanupProbe> {
        let config = local_pod_ebpf_test_config();
        let metrics = NodeAgentMetrics::default();
        if let Err(err) = initialize_backend(&mut backend, &config, &metrics) {
            return Err(NodeAgentStartupCleanupProbe {
                ok: false,
                error: Some(format!("initialize_backend failed unexpectedly: {err}")),
                cleanup_all_calls: backend.cleanup_all_calls,
                cleaned_up: backend.cleaned_up,
                programs_loaded: backend.programs_loaded,
                capture_config_set: capture_config_set_before_cleanup(&backend),
            });
        }
        let sampled = SampledMock {
            programs_loaded: backend.programs_loaded,
            capture_config_set: backend.capture_config.is_some(),
        };
        Ok(InitializedMock {
            config,
            backend,
            sampled,
        })
    }

    /// Read cleanup counters back out of a backend the owner has consumed.
    fn observed(
        watch: &MockCleanupWatch,
        sampled: SampledMock,
        error: Option<String>,
    ) -> NodeAgentStartupCleanupProbe {
        NodeAgentStartupCleanupProbe {
            ok: error.is_none(),
            error,
            cleanup_all_calls: watch.calls.load(Ordering::Relaxed),
            cleaned_up: watch.cleaned_up.load(Ordering::Relaxed),
            programs_loaded: sampled.programs_loaded,
            capture_config_set: sampled.capture_config_set,
        }
    }

    fn watched_backend(watch: &Arc<MockCleanupWatch>) -> MockEbpfBackend {
        MockEbpfBackend {
            cleanup_watch: Some(Arc::clone(watch)),
            ..MockEbpfBackend::default()
        }
    }

    /// `initialize_backend` must roll back with exactly one `cleanup_all` when a
    /// step after a successful `load_programs` fails.
    pub(crate) fn probe_post_load_init_failure_cleanup_for_test() -> NodeAgentStartupCleanupProbe {
        let config = local_pod_ebpf_test_config();
        let mut backend = MockEbpfBackend {
            fail_update_capture_config: true,
            ..MockEbpfBackend::default()
        };
        let metrics = NodeAgentMetrics::default();
        let result = initialize_backend(&mut backend, &config, &metrics);
        NodeAgentStartupCleanupProbe {
            ok: result.is_ok(),
            error: result.err().map(|e| e.to_string()),
            cleanup_all_calls: backend.cleanup_all_calls,
            cleaned_up: backend.cleaned_up,
            programs_loaded: backend.programs_loaded,
            capture_config_set: capture_config_set_before_cleanup(&backend),
        }
    }

    /// The mirror image of the post-load probe: a failure in `load_programs`
    /// itself created nothing, so the rollback guard must NOT be armed yet and
    /// `cleanup_all` must not run. This pins the guard to the `load_programs`
    /// boundary — hoisting it above the load would start unpinning maps a
    /// *different*, still-healthy node-agent may own.
    pub(crate) fn probe_pre_load_failure_skips_cleanup_for_test() -> NodeAgentStartupCleanupProbe {
        let config = local_pod_ebpf_test_config();
        let mut backend = MockEbpfBackend {
            fail_load_programs: true,
            ..MockEbpfBackend::default()
        };
        let metrics = NodeAgentMetrics::default();
        let result = initialize_backend(&mut backend, &config, &metrics);
        NodeAgentStartupCleanupProbe {
            ok: result.is_ok(),
            error: result.err().map(|e| e.to_string()),
            cleanup_all_calls: backend.cleanup_all_calls,
            cleaned_up: backend.cleaned_up,
            programs_loaded: backend.programs_loaded,
            capture_config_set: capture_config_set_before_cleanup(&backend),
        }
    }

    /// A Kubernetes-client-construction-style failure after a *successful* init
    /// must clean up exactly once through the owner and return the original
    /// error unchanged.
    pub(crate) fn probe_k8s_client_style_late_failure_cleanup_for_test()
    -> NodeAgentStartupCleanupProbe {
        let watch = Arc::new(MockCleanupWatch::default());
        let init = match initialize_or_report(watched_backend(&watch)) {
            Ok(ready) => ready,
            Err(probe) => return probe,
        };
        let sampled = init.sampled;
        let ingress_redirect = init.config.capture_contract.ingress_redirect_enabled();
        let owner = InitializedBackendOwner::new(Box::new(init.backend), ingress_redirect);
        // Production path: `run_with_backend` funnels a kube-client error here.
        let err = owner.fail_with(anyhow::anyhow!("injected kube client construction failure"));
        observed(&watch, sampled, Some(err.to_string()))
    }

    /// Normal shutdown must call `cleanup_all` exactly once — the subsequent
    /// `Drop` must not clean up a second time.
    pub(crate) fn probe_normal_shutdown_cleanup_once_for_test() -> NodeAgentStartupCleanupProbe {
        let watch = Arc::new(MockCleanupWatch::default());
        let init = match initialize_or_report(watched_backend(&watch)) {
            Ok(ready) => ready,
            Err(probe) => return probe,
        };
        let (config, sampled) = (init.config, init.sampled);
        let ingress_redirect = config.capture_contract.ingress_redirect_enabled();
        let mut owner = InitializedBackendOwner::new(Box::new(init.backend), ingress_redirect);
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        owner.shutdown_pods(&pod_states, &config);
        // Drop must observe the latched flag and NOT clean up a second time.
        drop(owner);
        observed(&watch, sampled, None)
    }

    /// A failing `cleanup_all` must not hide the original startup/runtime error.
    pub(crate) fn probe_cleanup_failure_preserves_original_error_for_test()
    -> NodeAgentStartupCleanupProbe {
        let watch = Arc::new(MockCleanupWatch::default());
        let backend = MockEbpfBackend {
            fail_cleanup_all: true,
            ..watched_backend(&watch)
        };
        let init = match initialize_or_report(backend) {
            Ok(ready) => ready,
            Err(probe) => return probe,
        };
        let sampled = init.sampled;
        let ingress_redirect = init.config.capture_contract.ingress_redirect_enabled();
        let owner = InitializedBackendOwner::new(Box::new(init.backend), ingress_redirect);
        let err = owner.fail_with(anyhow::anyhow!("original injected startup failure"));
        observed(&watch, sampled, Some(err.to_string()))
    }
}

#[cfg(test)]
#[path = "../../tests/unit/gateway_core/node_agent_capture_boundary_tests.rs"]
mod capture_boundary_tests;

#[cfg(test)]
#[path = "../../tests/unit/gateway_core/node_agent_capture_port_hook_tests.rs"]
mod capture_port_hook_tests;

#[cfg(test)]
#[path = "../../tests/unit/gateway_core/node_agent_log_identifier_tests.rs"]
mod log_identifier_tests;

#[cfg(test)]
#[path = "../../tests/unit/gateway_core/node_agent_node_identity_scope_tests.rs"]
mod node_identity_scope_tests;

#[cfg(test)]
#[path = "../../tests/unit/gateway_core/node_agent_host_network_skip_tests.rs"]
mod host_network_skip_tests;

#[cfg(test)]
#[path = "../../tests/unit/gateway_core/node_agent_ipv6_capture_range_tests.rs"]
mod ipv6_capture_range_tests;

#[cfg(all(test, unix))]
#[path = "../../tests/unit/gateway_core/node_agent_cni_ownership_limit_tests.rs"]
mod cni_ownership_limit_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::{CaptureMode, Ip6TablesMode};

    #[tokio::test(start_paused = true)]
    async fn maintenance_interval_does_not_burst_after_a_stall() {
        let period = Duration::from_millis(250);
        let mut interval = maintenance_interval(period);
        assert_eq!(
            interval.missed_tick_behavior(),
            tokio::time::MissedTickBehavior::Delay
        );
        interval.tick().await;
        // Stall the loop for many periods, then resume: only one tick is
        // ready immediately, and the next waits a full period after it.
        tokio::time::advance(period * 40).await;
        let resumed = tokio::time::Instant::now();
        interval.tick().await;
        assert_eq!(tokio::time::Instant::now(), resumed);
        interval.tick().await;
        assert_eq!(tokio::time::Instant::now(), resumed + period);
    }
    use crate::ebpf::MockEbpfBackend;

    #[test]
    fn startup_and_identity_logs_withhold_each_configured_scalar() {
        let mut config =
            node_waypoint_redirect_config("/'UNREGISTERED_cgroup\"\\\npath".to_string(), false);
        config.node_name = "'UNREGISTERED_node\"\\\nname".to_string();
        config.bpf_fs_path = "/'UNREGISTERED_bpffs\"\\\npath".to_string();
        config.capture_contract.outbound_capture_port = 49387;
        config.capture_contract.hbone_redirect_port = 49388;
        let ((), logs) = crate::modes::tests::capture_logs(|| {
            log_node_agent_startup(&config);
            assert!(
                build_workload_spiffe_id("default", "default", "'UNREGISTERED_trust\"\\").is_none()
            );
            assert!(
                build_workload_spiffe_id(
                    "UNREGISTERED_namespace?",
                    "UNREGISTERED_account#",
                    "private-trust.invalid",
                )
                .is_none()
            );
            assert!(
                build_workload_identity("'UNREGISTERED_uid\"", "default", "default", "local")
                    .is_none()
            );
        });
        for expected in [
            "Starting node agent",
            "node_name=",
            "capture_mode=",
            "proxy_mode=",
            "outbound_capture_port=",
            "hbone_redirect_port=",
            "cgroup_root=",
            "bpf_fs_path=",
            "fallback_mode=",
            "invalid trust domain",
            "invalid SPIFFE components",
            "must not include a query string",
            "invalid pod UID",
        ] {
            assert!(logs.contains(expected), "{logs}");
        }
        for value in ["UNREGISTERED", "private-trust.invalid", "49387", "49388"] {
            assert!(!logs.contains(value), "{logs}");
        }
    }

    #[test]
    fn rollback_retains_safe_original_failure_through_final_rendering() {
        let mut backend = MockEbpfBackend {
            fail_update_capture_config: true,
            fail_cleanup_all: true,
            ..MockEbpfBackend::default()
        };
        let config = node_waypoint_redirect_config("/sys/fs/cgroup".to_string(), false);
        let metrics = NodeAgentMetrics::default();
        let (error, logs) = crate::modes::tests::capture_logs(|| {
            initialize_backend(&mut backend, &config, &metrics)
                .expect_err("capture map failure must survive failed rollback")
        });
        assert!(logs.contains("Failed to roll back BPF state"), "{logs}");
        assert!(logs.contains("original_error="), "{logs}");
        assert!(!logs.contains("capture config update failed"), "{logs}");
        assert!(!logs.contains("injected cleanup_all failure"), "{logs}");
        let rendered = crate::startup::render_startup_error(error, &[]);
        assert!(
            rendered.contains("capture configuration map update failed"),
            "{rendered}"
        );
        assert!(rendered.contains("backend details withheld"), "{rendered}");
        assert!(
            !rendered.contains("injected cleanup_all failure"),
            "{rendered}"
        );
        assert_eq!(backend.cleanup_all_calls, 1);
    }

    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    static CNI_OWNERSHIP_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    pub(super) fn lock_cni_ownership_tests() -> std::sync::MutexGuard<'static, ()> {
        CNI_OWNERSHIP_TEST_LOCK
            .lock()
            .unwrap_or_else(|err| err.into_inner())
    }

    fn with_env_vars<T>(vars: &[(&str, &str)], f: impl FnOnce() -> T) -> T {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|err| err.into_inner());
        // Always isolate vars that other modules' tests may leave set. Restoring
        // only the caller's list is not enough: a leaked
        // `FERRUM_NODE_AGENT_INGRESS_REDIRECT_IFACES` from a mesh test would
        // fail-closed every LocalPod `from_env_config` parse and poison the
        // env lock for the rest of this module.
        let isolated_keys = ["FERRUM_NODE_AGENT_INGRESS_REDIRECT_IFACES"];
        let mut previous: Vec<(&str, Option<std::ffi::OsString>)> = isolated_keys
            .iter()
            .map(|key| (*key, std::env::var_os(key)))
            .collect();
        for (key, _) in vars {
            if !isolated_keys.contains(key) {
                previous.push((*key, std::env::var_os(key)));
            }
        }
        for key in isolated_keys {
            // SAFETY: this test helper serializes all env mutation in this module.
            unsafe { std::env::remove_var(key) };
        }
        for (key, value) in vars {
            // SAFETY: this test helper serializes all env mutation in this module.
            unsafe { std::env::set_var(key, value) };
        }

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));

        for (key, value) in previous {
            // SAFETY: this test helper serializes all env mutation in this module.
            unsafe {
                match value {
                    Some(previous_value) => std::env::set_var(key, previous_value),
                    None => std::env::remove_var(key),
                }
            }
        }

        match result {
            Ok(value) => value,
            Err(payload) => std::panic::resume_unwind(payload),
        }
    }

    fn test_failed_enrollment_signature(
        pod_ip: std::net::Ipv4Addr,
        cgroup_path: Option<&str>,
    ) -> PodEnrollmentAttemptSignature {
        PodEnrollmentAttemptSignature {
            namespace: "default".to_string(),
            service_account: None,
            pod_ip: Some(pod_ip),
            pod_source_ips: PodSourceIps::default(),
            node_probe_ports: Vec::new(),
            cgroup_path: cgroup_path.map(ToOwned::to_owned),
            veth_iface: Some("veth-test".to_string()),
            labels_fingerprint: 0,
            annotations_fingerprint: 0,
        }
    }

    fn test_retryable_enrollment(
        pod_uid: &str,
        pod_ip: std::net::Ipv4Addr,
    ) -> RetryablePodEnrollment {
        RetryablePodEnrollment {
            pod_uid: pod_uid.to_string(),
            pod_name: pod_uid.to_string(),
            namespace: "default".to_string(),
            service_account: None,
            labels: HashMap::new(),
            annotations: HashMap::new(),
            pod_ip: Some(pod_ip.to_string()),
            pod_source_ips: PodSourceIps::default(),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            host_network: false,
        }
    }

    #[test]
    fn from_env_config_refuses_bpf_fs_path_that_would_split_pins() {
        // Pins live at fixed /sys/fs/bpf/ferrum paths shared with the mesh
        // proxy readers, so a different in-container bpffs mount point would
        // pass the probe on one mount while pins go to another (issue #6698).
        for custom in ["/mnt/ferrum-bpffs", "/sys/fs/bpf/ferrum", "/sys/fs"] {
            with_env_vars(
                &[
                    ("FERRUM_NODE_AGENT_NODE_NAME", "node-a"),
                    ("FERRUM_NODE_AGENT_BPF_FS_PATH", custom),
                ],
                || {
                    let err = NodeAgentConfig::from_env_config(&EnvConfig::default())
                        .err()
                        .unwrap_or_else(|| panic!("{custom} must be refused"));
                    assert!(
                        err.contains("FERRUM_NODE_AGENT_BPF_FS_PATH")
                            && err.contains(crate::ebpf::BPF_PIN_DIR),
                        "refusal must name the setting and the fixed pin root: {err}"
                    );
                },
            );
        }
        for accepted in ["/sys/fs/bpf", "/sys/fs/bpf/", " /sys/fs/bpf "] {
            with_env_vars(
                &[
                    ("FERRUM_NODE_AGENT_NODE_NAME", "node-a"),
                    ("FERRUM_NODE_AGENT_BPF_FS_PATH", accepted),
                ],
                || {
                    let config = NodeAgentConfig::from_env_config(&EnvConfig::default())
                        .unwrap_or_else(|e| panic!("{accepted:?} must be accepted: {e}"));
                    assert_eq!(config.bpf_fs_path, crate::ebpf::BPF_FS_MOUNT_PATH);
                },
            );
        }
    }

    #[test]
    fn bpf_pin_paths_live_under_the_fixed_bpffs_mount() {
        use crate::ebpf::{
            BPF_ACCEPT_FIRST_BYTE_SOCKETS_PIN_PATH, BPF_FS_MOUNT_PATH, BPF_ORIG_DST4_PIN_PATH,
            BPF_ORIG_DST6_PIN_PATH, BPF_PIN_DIR, BPF_SOCK_OPS_EVENTS_PIN_PATH,
            BPF_SOCK_OPS_STATS_PIN_PATH,
        };
        assert_eq!(
            std::path::Path::new(BPF_PIN_DIR).parent(),
            Some(std::path::Path::new(BPF_FS_MOUNT_PATH))
        );
        for pin in [
            BPF_SOCK_OPS_EVENTS_PIN_PATH,
            BPF_SOCK_OPS_STATS_PIN_PATH,
            BPF_ACCEPT_FIRST_BYTE_SOCKETS_PIN_PATH,
            BPF_ORIG_DST4_PIN_PATH,
            BPF_ORIG_DST6_PIN_PATH,
        ] {
            assert_eq!(
                std::path::Path::new(pin).parent(),
                Some(std::path::Path::new(BPF_PIN_DIR)),
                "{pin} must live directly under {BPF_PIN_DIR}"
            );
        }
    }

    #[test]
    fn from_env_config_auto_excludes_configured_hbone_redirect_port() {
        let env_config = EnvConfig {
            node_agent_hbone_redirect_port: 16008,
            ..EnvConfig::default()
        };

        with_env_vars(
            &[
                ("FERRUM_NODE_AGENT_NODE_NAME", "node-a"),
                (
                    "FERRUM_MESH_CAPTURE_EXCLUDE_PORTS",
                    "15001,15006,15008,15020",
                ),
            ],
            || {
                let config = NodeAgentConfig::from_env_config(&env_config)
                    .expect("node-agent config should parse");

                assert!(
                    config.capture_config.exclude_ports.contains(&16008),
                    "custom HBONE redirect port must bypass outbound capture"
                );
                assert_eq!(
                    config
                        .capture_config
                        .exclude_ports
                        .iter()
                        .filter(|&&port| port == 16008)
                        .count(),
                    1,
                    "auto-added HBONE redirect port should not duplicate"
                );
            },
        );
    }

    #[test]
    fn from_env_config_adds_ipv6_to_an_explicit_list_only_in_node_waypoint_mode() {
        // NodeWaypoint in-netns capture binds both pod-loopback families, so the
        // node-agent must include IPv6 destinations (connect6 redirects them to
        // `[::1]`) even when the operator lists IPv4 ranges only. In the other
        // proxy mode an explicit list keeps its meaning.
        let waypoint = EnvConfig {
            node_agent_proxy_mode: NodeAgentProxyMode::NodeWaypoint,
            ..EnvConfig::default()
        };
        with_env_vars(&[("FERRUM_NODE_AGENT_NODE_NAME", "node-a")], || {
            let config = NodeAgentConfig::from_env_config(&waypoint)
                .expect("node-agent config should parse");
            assert!(
                config
                    .capture_config
                    .include_cidrs
                    .iter()
                    .any(|cidr| cidr == "::/0"),
                "NodeWaypoint must include IPv6 destinations so connect6 captures them instead of bypassing"
            );
            assert!(
                config.node_waypoint_pod_registry_dir.is_some(),
                "in-netns registry is published in NodeWaypoint mode"
            );
        });

        let local_pod = EnvConfig {
            node_agent_proxy_mode: NodeAgentProxyMode::LocalPod,
            ..EnvConfig::default()
        };
        let explicit_ipv4 = [
            ("FERRUM_NODE_AGENT_NODE_NAME", "node-b"),
            ("FERRUM_MESH_CAPTURE_INCLUDE_CIDRS", "10.0.0.0/8"),
        ];
        with_env_vars(&explicit_ipv4, || {
            let include_cidrs = |env: &EnvConfig| {
                NodeAgentConfig::from_env_config(env)
                    .expect("node-agent config should parse")
                    .capture_config
                    .include_cidrs
            };
            assert_eq!(include_cidrs(&local_pod), ["10.0.0.0/8"]);
            assert_eq!(include_cidrs(&waypoint), ["10.0.0.0/8", "::/0"]);
        });
    }

    #[test]
    fn from_env_config_publishes_registry_for_ambient_udp_capture() {
        // #2013: a plain Ambient (LocalPod) node-agent with UDP capture enabled
        // must publish the per-pod registry so the mesh proxy's per-pod-netns UDP
        // producer can discover enrolled pods — WITHOUT taking on the NodeWaypoint
        // forced `::/0` include / connect4-deferral posture (which stays gated on
        // `node_waypoint_in_netns`).
        let local_pod = EnvConfig {
            node_agent_proxy_mode: NodeAgentProxyMode::LocalPod,
            ..EnvConfig::default()
        };
        with_env_vars(
            &[
                ("FERRUM_NODE_AGENT_NODE_NAME", "node-udp"),
                ("FERRUM_MESH_CAPTURE_UDP_ENABLED", "true"),
                ("FERRUM_MESH_TOPOLOGY", "ambient"),
                ("FERRUM_MESH_CAPTURE_INCLUDE_CIDRS", "10.0.0.0/8"),
            ],
            || {
                let config = NodeAgentConfig::from_env_config(&local_pod)
                    .expect("node-agent config should parse");
                assert!(
                    config.node_waypoint_pod_registry_dir.is_some(),
                    "Ambient/LocalPod + UDP capture must publish the per-pod registry (#2013)"
                );
                assert!(
                    !config
                        .capture_config
                        .include_cidrs
                        .iter()
                        .any(|cidr| cidr == "::/0"),
                    "the UDP producer must not force the NodeWaypoint ::/0 include"
                );
            },
        );
    }

    #[test]
    fn from_env_config_keeps_ambient_registry_for_disabled_udp_cleanup() {
        let local_pod = EnvConfig {
            node_agent_proxy_mode: NodeAgentProxyMode::LocalPod,
            ..EnvConfig::default()
        };
        with_env_vars(
            &[
                ("FERRUM_NODE_AGENT_NODE_NAME", "node-udp-cleanup"),
                ("FERRUM_MESH_CAPTURE_UDP_ENABLED", "false"),
                ("FERRUM_MESH_TOPOLOGY", "ambient"),
            ],
            || {
                let config = NodeAgentConfig::from_env_config(&local_pod)
                    .expect("node-agent config should parse");
                assert!(
                    !config.capture_config.udp_capture_enabled,
                    "disabled cleanup must not arm the UDP readiness guard"
                );
                assert!(
                    config.node_waypoint_pod_registry_dir.is_some(),
                    "Ambient must keep publishing pod netns for disabled stale-rule cleanup"
                );
                assert!(
                    udp_readiness_reconcile_enabled(&config),
                    "disabled Ambient cleanup must keep live ack reconciliation scheduled"
                );
            },
        );
    }

    #[test]
    fn from_env_config_publishes_udp_registry_when_tcp_outbound_disabled() {
        // #2013 (codex): a port-0 FERRUM_MESH_OUTBOUND_LISTEN_ADDR clears
        // `outbound_capture_enabled` for the TCP connect4/connect6 redirect path,
        // but the Ambient UDP producer binds its OWN FERRUM_MESH_CAPTURE_UDP_PORT
        // inside each pod netns and does not use the TCP outbound listener at all.
        // The registry MUST still be published so the producer can discover pods —
        // otherwise it polls an empty directory while pod UDP egress bypasses
        // capture/authz (fail-open). This pins the gate to `udp_capture_enabled`
        // ALONE, not anded with `outbound_capture_enabled`.
        let local_pod = EnvConfig {
            node_agent_proxy_mode: NodeAgentProxyMode::LocalPod,
            ..EnvConfig::default()
        };
        with_env_vars(
            &[
                ("FERRUM_NODE_AGENT_NODE_NAME", "node-udp-no-tcp"),
                ("FERRUM_MESH_CAPTURE_UDP_ENABLED", "true"),
                ("FERRUM_MESH_TOPOLOGY", "ambient"),
                ("FERRUM_MESH_OUTBOUND_LISTEN_ADDR", "127.0.0.1:0"),
            ],
            || {
                let config = NodeAgentConfig::from_env_config(&local_pod)
                    .expect("node-agent config should parse");
                assert!(
                    !config.capture_config.outbound_capture_enabled,
                    "port-0 outbound listener must clear the TCP outbound-capture flag"
                );
                assert!(
                    config.node_waypoint_pod_registry_dir.is_some(),
                    "UDP capture must publish the registry even when TCP outbound is \
                     disabled (port 0) — the producer is independent of the TCP \
                     listener (#2013)"
                );
            },
        );
    }

    #[test]
    fn from_env_config_does_not_arm_udp_guard_without_ambient_producer() {
        let local_pod = EnvConfig {
            node_agent_proxy_mode: NodeAgentProxyMode::LocalPod,
            ..EnvConfig::default()
        };
        with_env_vars(
            &[
                ("FERRUM_NODE_AGENT_NODE_NAME", "node-sidecar-udp"),
                ("FERRUM_MESH_CAPTURE_UDP_ENABLED", "true"),
                ("FERRUM_MESH_TOPOLOGY", "sidecar"),
            ],
            || {
                let config = NodeAgentConfig::from_env_config(&local_pod)
                    .expect("node-agent config should parse");
                assert!(!config.capture_config.udp_capture_enabled);
                assert!(config.node_waypoint_pod_registry_dir.is_none());
                assert!(!udp_readiness_reconcile_enabled(&config));
            },
        );
    }

    #[test]
    fn from_env_config_no_registry_for_local_pod_without_udp() {
        // A plain LocalPod with no UDP capture stays registry-free (no consumer).
        let local_pod = EnvConfig {
            node_agent_proxy_mode: NodeAgentProxyMode::LocalPod,
            ..EnvConfig::default()
        };
        with_env_vars(&[("FERRUM_NODE_AGENT_NODE_NAME", "node-x")], || {
            let config = NodeAgentConfig::from_env_config(&local_pod)
                .expect("node-agent config should parse");
            assert!(
                config.node_waypoint_pod_registry_dir.is_none(),
                "LocalPod without UDP capture must not publish a registry"
            );
        });
    }

    #[test]
    fn ambient_udp_registry_requires_ebpf_fails_closed_on_iptables_fallback() {
        // Ambient UDP lifecycle + a configured registry + a node that
        // cannot run eBPF must refuse startup: without the pod watcher nothing
        // populates the registry, so producer startup or disabled stale-rule
        // cleanup would poll an empty directory (#2013). The predicate has no
        // UDP-enabled input: disabled capture still runs the registry-dependent
        // stale-rule cleanup, so the agent refuses in both cases.
        assert!(
            ambient_udp_registry_requires_ebpf(false, true, true),
            "no eBPF + configured Ambient lifecycle registry must fail closed"
        );

        // eBPF-capable nodes run `run_with_backend`, which publishes the
        // registry via the pod watcher — no need to refuse.
        assert!(
            !ambient_udp_registry_requires_ebpf(true, true, true),
            "eBPF-capable node publishes the registry; must not refuse"
        );

        // NodeWaypoint also has a registry-backed in-netns path, but without the
        // Ambient lifecycle the general refusal in `handle_fallback()` covers it.
        assert!(!ambient_udp_registry_requires_ebpf(false, false, true));

        // Without a configured registry directory there is nothing for the
        // producer or cleanup manager to poll, so there is no lifecycle to guard.
        assert!(
            !ambient_udp_registry_requires_ebpf(false, true, false),
            "no registry configured means no registry-dependent producer to protect"
        );
    }

    #[test]
    fn from_env_config_preserves_explicit_ipv6_include_for_node_waypoint() {
        let waypoint = EnvConfig {
            node_agent_proxy_mode: NodeAgentProxyMode::NodeWaypoint,
            ..EnvConfig::default()
        };
        with_env_vars(
            &[
                ("FERRUM_NODE_AGENT_NODE_NAME", "node-a"),
                ("FERRUM_MESH_CAPTURE_INCLUDE_CIDRS", "10.0.0.0/8,fd00::/8"),
            ],
            || {
                let config = NodeAgentConfig::from_env_config(&waypoint)
                    .expect("node-agent config should parse");
                assert_eq!(
                    config.capture_config.include_cidrs,
                    vec!["10.0.0.0/8".to_string(), "fd00::/8".to_string()]
                );
            },
        );
    }

    #[test]
    fn node_agent_node_source_ips_parse_from_env() {
        with_env_vars(
            &[
                ("FERRUM_NODE_AGENT_NODE_IP", "192.0.2.10"),
                (
                    "FERRUM_NODE_AGENT_NODE_IPS",
                    "192.0.2.11,fd00::10,fd00::11,192.0.2.10",
                ),
            ],
            || {
                let ips =
                    node_agent_node_source_ips_from_env().expect("node source IPs should parse");
                assert_eq!(
                    ips.ipv4,
                    vec![
                        std::net::Ipv4Addr::new(192, 0, 2, 10),
                        std::net::Ipv4Addr::new(192, 0, 2, 11)
                    ]
                );
                assert_eq!(
                    ips.ipv6,
                    vec![
                        "fd00::10".parse::<std::net::Ipv6Addr>().unwrap(),
                        "fd00::11".parse::<std::net::Ipv6Addr>().unwrap()
                    ]
                );
            },
        );
    }

    #[test]
    fn node_source_ips_extend_preserves_all_unique_addresses() {
        let mut ips = NodeSourceIps::default();
        ips.insert(std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 10)));
        ips.insert(std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 10)));

        let mut discovered = NodeSourceIps::default();
        discovered.insert(std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 244, 1, 1)));
        discovered.insert(std::net::IpAddr::V6(
            "fd00::1".parse::<std::net::Ipv6Addr>().unwrap(),
        ));
        ips.extend(discovered);

        assert_eq!(
            ips.ipv4,
            vec![
                std::net::Ipv4Addr::new(192, 0, 2, 10),
                std::net::Ipv4Addr::new(10, 244, 1, 1),
            ]
        );
        assert_eq!(
            ips.ipv6,
            vec!["fd00::1".parse::<std::net::Ipv6Addr>().unwrap()]
        );
    }

    #[test]
    fn pod_inbound_redirect_ports_use_declared_tcp_container_ports_only() {
        use k8s_openapi::api::core::v1::ContainerPort;

        let spec = PodSpec {
            containers: vec![
                Container {
                    name: "app".to_string(),
                    ports: Some(vec![
                        ContainerPort {
                            container_port: 8080,
                            ..Default::default()
                        },
                        // Explicit TCP is equivalent to an omitted protocol.
                        ContainerPort {
                            container_port: 8443,
                            protocol: Some("TCP".to_string()),
                            ..Default::default()
                        },
                        // UDP must NOT be redirected: the redirect is TCP-only.
                        ContainerPort {
                            container_port: 5353,
                            protocol: Some("UDP".to_string()),
                            ..Default::default()
                        },
                        // Port 0 is not a reachable destination.
                        ContainerPort {
                            container_port: 0,
                            ..Default::default()
                        },
                    ]),
                    ..Default::default()
                },
                Container {
                    name: "sidecar".to_string(),
                    // Duplicate across containers collapses to one entry.
                    ports: Some(vec![ContainerPort {
                        container_port: 8080,
                        ..Default::default()
                    }]),
                    ..Default::default()
                },
                // A container declaring no ports contributes nothing.
                Container {
                    name: "quiet".to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        assert_eq!(
            pod_inbound_redirect_ports_from_spec(Some(&spec)),
            vec![8080, 8443]
        );
        // No spec (or no declared ports) means the pod is never flagged for
        // redirect, so the direct-pod guard stays its only inbound control.
        assert!(pod_inbound_redirect_ports_from_spec(None).is_empty());
        assert!(
            pod_inbound_redirect_ports_from_spec(Some(&PodSpec::default())).is_empty(),
            "a pod declaring no containerPorts must not be redirect-enrolled"
        );
    }

    #[test]
    fn ingress_redirect_ifaces_parse_dedupes_and_defaults_to_disabled() {
        // Unset is the default and must disable the redirect entirely.
        with_env_vars(&[], || {
            assert!(
                node_agent_ingress_redirect_ifaces_from_env()
                    .expect("unset interface list")
                    .is_empty()
            );
            assert!(!node_waypoint_ingress_redirect_configured());
        });

        with_env_vars(
            &[(
                "FERRUM_NODE_AGENT_INGRESS_REDIRECT_IFACES",
                " eth0 , eth1 ,, eth0 ",
            )],
            || {
                // Trimmed, empty entries dropped, and DEDUPED — attaching the same
                // classifier twice to one interface would install two filters both
                // trying to assign the same packet.
                assert_eq!(
                    node_agent_ingress_redirect_ifaces_from_env().expect("valid interface list"),
                    vec!["eth0".to_string(), "eth1".to_string()]
                );
                assert!(node_waypoint_ingress_redirect_configured());
            },
        );

        // An all-whitespace value is equivalent to unset, not to an interface
        // literally named "".
        with_env_vars(
            &[("FERRUM_NODE_AGENT_INGRESS_REDIRECT_IFACES", " , ")],
            || {
                assert!(
                    node_agent_ingress_redirect_ifaces_from_env()
                        .expect("whitespace-only interface list")
                        .is_empty()
                );
            },
        );
    }

    #[test]
    fn ingress_redirect_capture_config_is_published_only_when_fully_enabled() {
        use crate::ebpf::NODE_WAYPOINT_INGRESS_REDIRECT_MARK;

        let mut contract = CaptureContract::local_pod_defaults();
        contract.proxy_mode = NodeAgentProxyMode::NodeWaypoint;
        contract.node_waypoint_ingress_redirect_mark = NODE_WAYPOINT_INGRESS_REDIRECT_MARK;

        // A mark with no interface is not an installed redirect: arming the
        // kernel without an attach point (and without the local-delivery
        // routing that goes in beside it) would be a lie the classifier acts on.
        assert!(!contract.ingress_redirect_enabled());
        assert_eq!(
            contract
                .bpf_capture_config()
                .node_waypoint_ingress_redirect_mark,
            0
        );

        contract.ingress_redirect_ifaces = vec!["eth0".to_string()];
        // Still not armed: the steer target is the transparent inbound CAPTURE
        // listener, and without its port there is no socket to assign.
        assert!(!contract.ingress_redirect_enabled());

        contract.ingress_capture_port = ferrum_ebpf_common::NODE_WAYPOINT_INGRESS_CAPTURE_PORT;
        assert!(contract.ingress_redirect_enabled());
        let published = contract.bpf_capture_config();
        assert_eq!(
            published.node_waypoint_ingress_redirect_mark,
            NODE_WAYPOINT_INGRESS_REDIRECT_MARK
        );
        assert_eq!(
            published.node_waypoint_ingress_capture_port,
            ferrum_ebpf_common::NODE_WAYPOINT_INGRESS_CAPTURE_PORT as u32
        );
        assert_ne!(
            published.node_waypoint_ingress_capture_port, published.hbone_redirect_port,
            "the kernel must steer at the capture listener, never at the HBONE listener"
        );
        assert!(published.ingress_redirect_armed());

        // Local-pod mode has no capture listener, so the redirect stays disarmed
        // even with interfaces, a mark, and a port configured.
        contract.proxy_mode = NodeAgentProxyMode::LocalPod;
        assert!(!contract.ingress_redirect_enabled());
        assert_eq!(
            contract
                .bpf_capture_config()
                .node_waypoint_ingress_redirect_mark,
            0
        );
        assert_eq!(
            contract
                .bpf_capture_config()
                .node_waypoint_ingress_capture_port,
            0
        );
    }

    #[test]
    fn ingress_redirect_routing_rule_is_evaluated_before_main_and_owns_its_table() {
        for ipv6 in [false, true] {
            let commands = ingress_redirect_routing_commands(ipv6);
            let joined: Vec<String> = commands.iter().map(|args| args.join(" ")).collect();
            let all = joined.join("\n");

            // The RPDB is scanned in ascending priority order, so the fwmark
            // rule MUST carry a LOWER priority number than the kernel `main`
            // rule (32766) to be evaluated before it; otherwise `main` resolves
            // the marked packet first and the redirect black-holes.
            assert!(
                all.contains("rule add priority 101 fwmark 0x735 lookup 33134"),
                "ipv6={ipv6}: {all}"
            );
            // Ferrum-owned table, distinct from the UDP TPROXY table 33133.
            assert!(!all.contains("33133"), "ipv6={ipv6}: {all}");
            // Local delivery is what makes the assigned packet reach the relay
            // instead of being forwarded to the pod.
            assert!(all.contains("route replace local"), "ipv6={ipv6}: {all}");
            assert!(all.contains("dev lo table 33134"), "ipv6={ipv6}: {all}");
            // Delete-before-add keeps installation idempotent across restarts.
            assert!(joined[0].contains("rule del"), "ipv6={ipv6}: {all}");

            // Family selection rides `ip -6`, never a v4 command with a v6
            // default route (or vice versa).
            if ipv6 {
                assert!(commands.iter().all(|args| args[0] == "-6"), "{all}");
                assert!(all.contains("::/0") && !all.contains("0.0.0.0/0"), "{all}");
            } else {
                assert!(commands.iter().all(|args| args[0] != "-6"), "{all}");
                assert!(all.contains("0.0.0.0/0") && !all.contains("::/0"), "{all}");
            }
        }
    }

    #[test]
    fn ingress_redirect_routing_teardown_names_the_exact_ferrum_rule() {
        for ipv6 in [false, true] {
            let all = ingress_redirect_routing_teardown_commands(ipv6)
                .iter()
                .map(|args| args.join(" "))
                .collect::<Vec<_>>()
                .join("\n");

            // Deletion names the exact priority AND table so a co-resident
            // routing policy is never disturbed.
            assert!(
                all.contains("rule del priority 101 lookup 33134"),
                "ipv6={ipv6}: {all}"
            );
            assert!(all.contains("route del local"), "ipv6={ipv6}: {all}");
            // Never a table flush and never a by-lookup-only match.
            assert!(!all.contains("flush"), "ipv6={ipv6}: {all}");
            assert!(!all.contains("33133"), "ipv6={ipv6}: {all}");
        }
    }

    /// NodeWaypoint config whose inbound tc ingress redirect is armed.
    fn node_waypoint_redirect_config(cgroup_root: String, supports_ipv6: bool) -> NodeAgentConfig {
        let mut capture_config = CaptureConfig::explicit(15006, 15001);
        capture_config.mode = CaptureMode::Ebpf;
        let mut capture_contract = CaptureContract::local_pod_defaults();
        capture_contract.proxy_mode = NodeAgentProxyMode::NodeWaypoint;
        capture_contract.ingress_redirect_ifaces = vec!["eth0".to_string()];
        capture_contract.node_waypoint_ingress_redirect_mark = NODE_WAYPOINT_INGRESS_REDIRECT_MARK;
        capture_contract.ingress_capture_port = 15006;
        capture_contract.ingress_capture_supports_ipv6 = supports_ipv6;
        assert!(capture_contract.ingress_redirect_enabled());
        NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config,
            cgroup_root,
            bpf_fs_path: "/sys/fs/bpf".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract,
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        }
    }

    fn scope<const N: usize>(ports: [u16; N]) -> std::collections::BTreeSet<u16> {
        ports.into_iter().collect()
    }

    fn redirect_scope_v4(
        backend: &MockEbpfBackend,
        ip: std::net::Ipv4Addr,
    ) -> std::collections::BTreeSet<u16> {
        backend
            .pod_inbound_ports
            .iter()
            .filter(|(entry_ip, _)| *entry_ip == ip)
            .map(|(_, port)| *port)
            .collect()
    }

    fn redirect_scope_v6(
        backend: &MockEbpfBackend,
        ip: std::net::Ipv6Addr,
    ) -> std::collections::BTreeSet<u16> {
        backend
            .pod_inbound_ports6
            .iter()
            .filter(|(entry_ip, _)| *entry_ip == ip)
            .map(|(_, port)| *port)
            .collect()
    }

    /// A pod that is ALREADY enrolled must track later `containerPorts` edits:
    /// Kubernetes `Apply` events conflate add and modify, so without the
    /// existing-enrollment reconcile a narrowed or emptied spec would leave the
    /// withdrawn `(pod address, port)` pairs redirect-eligible until the pod was
    /// recreated. None of it may re-attach programs.
    #[test]
    fn existing_pod_reconciles_expanded_narrowed_and_removed_redirect_ports() {
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let cgroup_root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(cgroup_root.path().join("kubepods/podpod-uid-1")).unwrap();
        let root = cgroup_root.path().to_string_lossy().to_string();
        let config = node_waypoint_redirect_config(root, true);
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let annotations = HashMap::new();
        let pod_ip: std::net::Ipv4Addr = "10.0.0.5".parse().unwrap();

        let drive = |backend: &mut MockEbpfBackend, ports: Vec<u16>| {
            let event = PodEvent {
                pod_uid: "pod-uid-1",
                pod_name: "test-pod",
                namespace: "default",
                service_account: None,
                labels: &labels,
                annotations: &annotations,
                pod_ip_str: Some("10.0.0.5"),
                pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.5")),
                node_probe_ports: Vec::new(),
                inbound_redirect_ports: ports,
                veth_iface_override: Some("veth-mock"),
                host_network: false,
            };
            handle_pod_added(backend, &pod_states, &config, &metrics, &event);
        };
        let tracked = || {
            pod_states
                .get("pod-uid-1")
                .unwrap()
                .inbound_redirect_ports
                .clone()
        };

        drive(&mut backend, vec![8080, 9090]);
        assert_eq!(redirect_scope_v4(&backend, pod_ip), scope([8080, 9090]));
        assert!(backend.pod_ips[&pod_ip].inbound_redirect_enabled());
        let tc_attachments = backend.tc_attachments.len();
        let cgroup_attachments = backend.cgroup_attachments.len();

        // Expand.
        drive(&mut backend, vec![7000, 8080, 9090]);
        assert_eq!(
            redirect_scope_v4(&backend, pod_ip),
            scope([7000, 8080, 9090])
        );
        assert!(backend.pod_ips[&pod_ip].inbound_redirect_enabled());
        assert_eq!(tracked(), vec![7000, 8080, 9090]);

        // Narrow: the withdrawn ports must stop matching immediately, while the
        // pod stays flagged for the ports it still declares.
        drive(&mut backend, vec![9090]);
        assert_eq!(redirect_scope_v4(&backend, pod_ip), scope([9090]));
        assert!(backend.pod_ips[&pod_ip].inbound_redirect_enabled());
        assert_eq!(tracked(), vec![9090]);

        // Remove every declared port: flag down AND scope cleared.
        drive(&mut backend, Vec::new());
        assert!(redirect_scope_v4(&backend, pod_ip).is_empty());
        assert!(!backend.pod_ips[&pod_ip].inbound_redirect_enabled());
        assert!(tracked().is_empty());

        // Scope reconciliation is not a re-enrollment.
        assert_eq!(backend.tc_attachments.len(), tc_attachments);
        assert_eq!(backend.cgroup_attachments.len(), cgroup_attachments);
        assert_eq!(backend.ingress_redirect_detach_calls, 0);
    }

    /// An IPv4-only capture bind (`0.0.0.0`) is invisible to the classifier's
    /// per-family wildcard socket lookup, so the IPv6 flag must stay false AND
    /// any stale v6 scope (from a prior dual-stack generation of the pinned map)
    /// must be cleared. A true flag plus stale scope drops IPv6 fail-closed.
    #[test]
    fn ipv4_only_capture_listener_clears_and_never_advertises_ipv6_redirect() {
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_ip: std::net::Ipv4Addr = "10.0.0.5".parse().unwrap();
        let pod_ip6: std::net::Ipv6Addr = "fd00::5".parse().unwrap();
        // Stale entry a prior `[::]`-bound generation left in the pinned map.
        backend.pod_inbound_ports6.insert((pod_ip6, 8080));

        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let cgroup_root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(cgroup_root.path().join("kubepods/podpod-uid-1")).unwrap();
        let root = cgroup_root.path().to_string_lossy().to_string();
        let config = node_waypoint_redirect_config(root, false);
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let annotations = HashMap::new();

        let drive = |backend: &mut MockEbpfBackend, ports: Vec<u16>| {
            let event = PodEvent {
                pod_uid: "pod-uid-1",
                pod_name: "test-pod",
                namespace: "default",
                service_account: None,
                labels: &labels,
                annotations: &annotations,
                pod_ip_str: Some("10.0.0.5"),
                pod_source_ips: PodSourceIps {
                    ipv4: Some(pod_ip),
                    ipv6: Some(pod_ip6),
                },
                node_probe_ports: Vec::new(),
                inbound_redirect_ports: ports,
                veth_iface_override: Some("veth-mock"),
                host_network: false,
            };
            handle_pod_added(backend, &pod_states, &config, &metrics, &event);
        };

        drive(&mut backend, vec![8080]);
        assert_eq!(redirect_scope_v4(&backend, pod_ip), scope([8080]));
        assert!(backend.pod_ips[&pod_ip].inbound_redirect_enabled());
        // Stale IPv6 scope must be CLEARED, not merely skipped.
        assert!(redirect_scope_v6(&backend, pod_ip6).is_empty());
        // An IPv4-only capture listener must not advertise an IPv6 flag.
        assert!(!backend.pod_ips6[&pod_ip6].inbound_redirect_enabled());

        // The same holds through an existing-pod reconcile.
        drive(&mut backend, vec![8080, 9090]);
        assert_eq!(redirect_scope_v4(&backend, pod_ip), scope([8080, 9090]));
        assert!(redirect_scope_v6(&backend, pod_ip6).is_empty());
        assert!(!backend.pod_ips6[&pod_ip6].inbound_redirect_enabled());
    }

    /// A failed scope-map or pod-IP rewrite on the existing-pod path must stay
    /// visible and retryable: the tracked scope may not advance (that would
    /// claim a reconciliation that never happened), and a later event must
    /// converge once the transient failure clears.
    #[test]
    fn failed_redirect_rewrite_stays_retryable_and_claims_no_state() {
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let cgroup_root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(cgroup_root.path().join("kubepods/podpod-uid-1")).unwrap();
        let root = cgroup_root.path().to_string_lossy().to_string();
        let config = node_waypoint_redirect_config(root, true);
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let annotations = HashMap::new();
        let pod_ip: std::net::Ipv4Addr = "10.0.0.5".parse().unwrap();

        let drive = |backend: &mut MockEbpfBackend, ports: Vec<u16>| {
            let event = PodEvent {
                pod_uid: "pod-uid-1",
                pod_name: "test-pod",
                namespace: "default",
                service_account: None,
                labels: &labels,
                annotations: &annotations,
                pod_ip_str: Some("10.0.0.5"),
                pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.5")),
                node_probe_ports: Vec::new(),
                inbound_redirect_ports: ports,
                veth_iface_override: Some("veth-mock"),
                host_network: false,
            };
            handle_pod_added(backend, &pod_states, &config, &metrics, &event);
        };
        let tracked = || {
            pod_states
                .get("pod-uid-1")
                .unwrap()
                .inbound_redirect_ports
                .clone()
        };
        // Scope the pending-failure assertions to this pod's redirect operation
        // rather than the whole map: the failure registry is process-global.
        let retry_pending = || {
            has_capture_failure(
                &pod_state_key(&pod_states, "pod-uid-1"),
                &CaptureFailureOp::InboundRedirectUpdate,
            )
        };

        drive(&mut backend, vec![8080]);
        assert_eq!(redirect_scope_v4(&backend, pod_ip), scope([8080]));
        let errors_before = metrics.snapshot().attach_errors;

        // A failed scope-map write must not claim the new scope.
        backend.fail_update_pod_inbound_port = true;
        drive(&mut backend, vec![8080, 9090]);
        assert_eq!(tracked(), vec![8080]);
        assert_eq!(redirect_scope_v4(&backend, pod_ip), scope([8080]));
        assert!(metrics.snapshot().attach_errors > errors_before);
        assert!(retry_pending());

        // The transient condition clears: the next event converges.
        backend.fail_update_pod_inbound_port = false;
        drive(&mut backend, vec![8080, 9090]);
        assert_eq!(redirect_scope_v4(&backend, pod_ip), scope([8080, 9090]));
        assert_eq!(tracked(), vec![8080, 9090]);
        assert!(!retry_pending());

        // A pod-IP rewrite failure on the DISABLE path fails at the first step
        // (lowering the flag), so the scope is deliberately left intact: the
        // pod stays consistently redirected until the retry succeeds.
        backend.fail_update_pod_ip = true;
        drive(&mut backend, Vec::new());
        assert_eq!(redirect_scope_v4(&backend, pod_ip), scope([8080, 9090]));
        assert!(backend.pod_ips[&pod_ip].inbound_redirect_enabled());
        assert_eq!(tracked(), vec![8080, 9090]);
        assert!(retry_pending());

        backend.fail_update_pod_ip = false;
        drive(&mut backend, Vec::new());
        assert!(redirect_scope_v4(&backend, pod_ip).is_empty());
        assert!(!backend.pod_ips[&pod_ip].inbound_redirect_enabled());
        assert!(tracked().is_empty());
        assert!(!retry_pending());
    }

    /// A partially applied routing install (the `ip` batch is not atomic — the
    /// v4 rule can land before the v6 route fails) must not leave Ferrum-owned
    /// priority/table state behind: even an inert rule claims the fwmark.
    #[test]
    fn startup_routing_install_failure_removes_ferrum_owned_routing() {
        ingress_redirect_routing_seam::activate(true);
        let config = node_waypoint_redirect_config("/sys/fs/cgroup".to_string(), false);
        let mut backend = MockEbpfBackend::default();
        let metrics = NodeAgentMetrics::default();

        let err = with_env_vars(&[("FERRUM_NODE_AGENT_NODE_IP", "192.0.2.10")], || {
            initialize_backend(&mut backend, &config, &metrics)
                .expect_err("a failed routing install must fail startup")
        });
        let calls = ingress_redirect_routing_seam::take_calls();

        assert!(err.to_string().contains("policy routing"), "{err}");
        assert_eq!(calls.installs, 1);
        assert_eq!(
            calls.install_supports_ipv6,
            Some(false),
            "an IPv4-only capture listener must not install fatal IPv6 routing commands"
        );
        assert_eq!(
            calls.removals, 1,
            "the partially installed Ferrum-owned rule/route must be removed"
        );
        assert!(
            backend.ingress_redirect_attachments.is_empty(),
            "the classifier must never attach when its routing failed"
        );
        assert_eq!(
            metrics.snapshot().topology_degraded_reason,
            Some("node_waypoint_ingress_redirect_unavailable")
        );
    }

    /// Startup validation failing AFTER the classifier attached must unwind in
    /// the safe order: detach the classifier first (nothing is assigned any
    /// more), then remove the routing it depended on.
    #[test]
    fn startup_validation_failure_detaches_before_removing_routing() {
        let op_log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        ingress_redirect_routing_seam::activate_with_log(false, Some(op_log.clone()));
        let config = node_waypoint_redirect_config("/sys/fs/cgroup".to_string(), false);
        let mut backend = MockEbpfBackend {
            fail_validate_startup_ready: true,
            op_log: Some(op_log.clone()),
            ..MockEbpfBackend::default()
        };
        let metrics = NodeAgentMetrics::default();

        let err = with_env_vars(&[("FERRUM_NODE_AGENT_NODE_IP", "192.0.2.10")], || {
            initialize_backend(&mut backend, &config, &metrics)
                .expect_err("failed startup validation must fail startup")
        });
        let calls = ingress_redirect_routing_seam::take_calls();
        let entries = op_log.lock().unwrap().clone();

        let rendered = crate::startup::render_startup_error(err, &[]);
        assert!(rendered.contains("startup validation failed"), "{rendered}");
        assert!(rendered.contains("backend details withheld"), "{rendered}");
        assert!(
            !rendered.contains("injected startup validation failure"),
            "{rendered}"
        );
        assert_eq!(calls.installs, 1);
        assert_eq!(
            calls.install_supports_ipv6,
            Some(false),
            "an IPv4-only capture listener must not install fatal IPv6 routing commands"
        );
        assert_eq!(
            calls.removals, 1,
            "an unsuccessful startup must remove the routing it installed"
        );
        let install = entries
            .iter()
            .position(|op| op == "install_ingress_redirect_routing")
            .expect("routing installed");
        let attach = entries
            .iter()
            .position(|op| op.starts_with("attach_ingress_redirect"))
            .expect("classifier attached");
        let detach = entries
            .iter()
            .position(|op| op == "detach_ingress_redirect")
            .expect("classifier detached on the failure path");
        let remove = entries
            .iter()
            .position(|op| op == "remove_ingress_redirect_routing")
            .expect("routing removed on the failure path");
        assert!(
            install < attach,
            "routing installs before attach: {entries:?}"
        );
        assert!(
            detach < remove,
            "classifier must detach before its routing is removed: {entries:?}"
        );
    }

    /// A failed detach must NOT release the local-delivery routing. A live
    /// classifier without its routing assigns packets to the capture socket
    /// that the `main` table then forwards to the pod, so they reach neither
    /// endpoint — strictly worse than an inert leftover `ip rule`/`ip route`.
    /// `cleanup_all` gets the retry, and only its success releases the routing.
    #[test]
    fn a_failed_detach_retains_the_routing_and_cleanup_retries_it() {
        let op_log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        ingress_redirect_routing_seam::activate_with_log(false, Some(op_log.clone()));
        let config = node_waypoint_redirect_config("/sys/fs/cgroup".to_string(), false);
        let mut backend = MockEbpfBackend {
            fail_validate_startup_ready: true,
            // Only the FIRST detach fails; `cleanup_all`'s retry succeeds.
            fail_detach_ingress_redirect_times: 1,
            op_log: Some(op_log.clone()),
            ..MockEbpfBackend::default()
        };
        let metrics = NodeAgentMetrics::default();

        let _err = with_env_vars(&[("FERRUM_NODE_AGENT_NODE_IP", "192.0.2.10")], || {
            initialize_backend(&mut backend, &config, &metrics)
                .expect_err("failed startup validation must fail startup")
        });
        let calls = ingress_redirect_routing_seam::take_calls();
        let entries = op_log.lock().unwrap().clone();

        assert_eq!(
            backend.ingress_redirect_detach_calls, 2,
            "cleanup_all must RETRY the failed detach rather than treating the dropped link ids \
             as already gone: {entries:?}"
        );
        assert!(
            !backend.ingress_redirect_attached(),
            "the retry succeeded, so nothing may still be recorded as attached"
        );
        assert_eq!(
            calls.removals, 1,
            "the routing is released exactly once, after the retry proved the classifier gone"
        );
        let last_detach = entries
            .iter()
            .rposition(|op| op == "detach_ingress_redirect")
            .expect("classifier detached");
        let remove = entries
            .iter()
            .position(|op| op == "remove_ingress_redirect_routing")
            .expect("routing removed once the classifier was gone");
        assert!(
            last_detach < remove,
            "the routing must only be removed after the SUCCESSFUL detach: {entries:?}"
        );
    }

    /// When even `cleanup_all`'s retry cannot detach the classifier, the
    /// routing is deliberately RETAINED (fail-safe half-state) instead of being
    /// removed under a classifier that is still assigning packets.
    #[test]
    fn a_permanently_failing_detach_withholds_the_routing_teardown() {
        ingress_redirect_routing_seam::activate(false);
        let config = node_waypoint_redirect_config("/sys/fs/cgroup".to_string(), false);
        let mut backend = MockEbpfBackend {
            fail_validate_startup_ready: true,
            fail_detach_ingress_redirect_times: usize::MAX,
            ..MockEbpfBackend::default()
        };
        let metrics = NodeAgentMetrics::default();

        let _err = with_env_vars(&[("FERRUM_NODE_AGENT_NODE_IP", "192.0.2.10")], || {
            initialize_backend(&mut backend, &config, &metrics)
                .expect_err("failed startup validation must fail startup")
        });
        let calls = ingress_redirect_routing_seam::take_calls();

        assert_eq!(calls.installs, 1);
        assert!(
            backend.ingress_redirect_attached(),
            "a failed detach must KEEP its attachment recorded so the routing gate can see it"
        );
        assert_eq!(
            calls.removals, 0,
            "routing must never be pulled out from under a classifier that may still be live"
        );
    }

    /// Normal shutdown uses the same ordering: detach, then `cleanup_all` (the
    /// retry), then release the routing.
    #[test]
    fn shutdown_releases_the_routing_only_after_cleanup_confirms_the_detach() {
        let op_log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        ingress_redirect_routing_seam::activate_with_log(false, Some(op_log.clone()));
        let config = node_waypoint_redirect_config("/sys/fs/cgroup".to_string(), false);
        let mut backend = MockEbpfBackend {
            fail_detach_ingress_redirect_times: 1,
            op_log: Some(op_log.clone()),
            ..MockEbpfBackend::default()
        };
        backend
            .attach_ingress_redirect("eth0")
            .expect("attach the classifier");
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();

        shutdown_backend_state(&mut backend, &pod_states, &config);

        let calls = ingress_redirect_routing_seam::take_calls();
        let entries = op_log.lock().unwrap().clone();
        assert_eq!(
            backend.ingress_redirect_detach_calls, 2,
            "shutdown detaches, then cleanup_all retries: {entries:?}"
        );
        assert!(!backend.ingress_redirect_attached());
        assert_eq!(
            calls.removals, 1,
            "the routing is released exactly once on shutdown"
        );
        let last_detach = entries
            .iter()
            .rposition(|op| op == "detach_ingress_redirect")
            .expect("classifier detached");
        let remove = entries
            .iter()
            .position(|op| op == "remove_ingress_redirect_routing")
            .expect("routing removed on shutdown");
        assert!(
            last_detach < remove,
            "shutdown must not remove routing before the classifier is gone: {entries:?}"
        );
    }

    #[test]
    fn pod_info_inbound_redirect_flag_is_explicit_and_reversible() {
        let base = PodInfo::for_capture(15001, false, false);
        assert!(
            !base.inbound_redirect_enabled(),
            "capture alone must never imply inbound redirect"
        );
        let flagged = base.clone().with_inbound_redirect(true);
        assert!(flagged.inbound_redirect_enabled());
        // Reversible so a narrowed / un-enrolled pod converges back.
        assert!(
            !flagged
                .with_inbound_redirect(false)
                .inbound_redirect_enabled(),
            "clearing the flag must un-enroll the pod from the redirect"
        );
        // The UDP lifecycle flags are untouched by the redirect flag.
        let udp = PodInfo::for_capture(15001, true, false).with_inbound_redirect(true);
        assert!(udp.inbound_redirect_enabled());
        assert_eq!(
            udp.capture_flags & !crate::ebpf::POD_CAPTURE_FLAG_INBOUND_REDIRECT,
            PodInfo::for_capture(15001, true, false).capture_flags
        );
    }

    #[test]
    fn pod_probe_ports_from_spec_resolves_named_and_numeric_ports() {
        use k8s_openapi::api::core::v1::{
            ContainerPort, GRPCAction, HTTPGetAction, TCPSocketAction,
        };

        let spec = PodSpec {
            containers: vec![Container {
                name: "app".to_string(),
                ports: Some(vec![
                    ContainerPort {
                        name: Some("http".to_string()),
                        container_port: 8080,
                        protocol: Some("TCP".to_string()),
                        ..ContainerPort::default()
                    },
                    ContainerPort {
                        name: Some("metrics-udp".to_string()),
                        container_port: 9091,
                        protocol: Some("UDP".to_string()),
                        ..ContainerPort::default()
                    },
                ]),
                readiness_probe: Some(Probe {
                    http_get: Some(HTTPGetAction {
                        port: IntOrString::String("http".to_string()),
                        ..HTTPGetAction::default()
                    }),
                    ..Probe::default()
                }),
                liveness_probe: Some(Probe {
                    tcp_socket: Some(TCPSocketAction {
                        port: IntOrString::Int(9090),
                        ..TCPSocketAction::default()
                    }),
                    ..Probe::default()
                }),
                startup_probe: Some(Probe {
                    grpc: Some(GRPCAction {
                        port: 7070,
                        ..GRPCAction::default()
                    }),
                    ..Probe::default()
                }),
                ..Container::default()
            }],
            ..PodSpec::default()
        };

        assert_eq!(
            pod_probe_ports_from_spec(Some(&spec)),
            vec![7070, 8080, 9090]
        );
    }

    #[test]
    fn initialize_backend_populates_maps() {
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig {
                mode: CaptureMode::Ebpf,
                proxy_uid: Some(1337),
                inbound_port: 15006,
                outbound_port: 15001,
                outbound_capture_enabled: true,
                include_cidrs: vec!["10.0.0.0/8".to_string()],
                include_cidrs_explicit: true,
                include_all_outbound_ports: false,
                include_outbound_ports: Vec::new(),
                exclude_cidrs: vec!["10.0.0.1/32".to_string()],
                exclude_ports: vec![15020],
                exclude_ports_explicit: true,
                exclude_inbound_ports: Vec::new(),
                exclude_inbound_tcp_ports_v4: Vec::new(),
                exclude_inbound_tcp_ports_v6: Vec::new(),
                ip6tables_mode: Ip6TablesMode::Auto,
                udp_capture_enabled: false,
                udp_outbound_port: crate::capture::DEFAULT_UDP_OUTBOUND_PORT,
                tproxy_mark: crate::capture::DEFAULT_TPROXY_MARK,
                udp_dns_capture_enabled: false,
                host_netns: true,
            },
            cgroup_root: "/sys/fs/cgroup".to_string(),
            bpf_fs_path: "/sys/fs/bpf".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };

        let mut backend = MockEbpfBackend::default();
        let metrics = NodeAgentMetrics::default();
        initialize_backend(&mut backend, &config, &metrics).unwrap();

        assert!(backend.programs_loaded);
        assert_eq!(backend.bypass_uids, vec![1337]);
        assert_eq!(backend.cidr_includes, vec!["10.0.0.0/8"]);
        assert_eq!(backend.cidr_excludes, vec!["10.0.0.1/32"]);
        assert_eq!(backend.port_excludes, vec![15020]);
        assert_eq!(
            backend.capture_config,
            Some(config.capture_contract.bpf_capture_config())
        );
        assert!(backend.sock_ops_attached_cgroup_root.is_none());
        assert_eq!(
            metrics.snapshot().capture_state,
            NODE_AGENT_CAPTURE_STATE_READY
        );
    }

    #[test]
    fn initialize_backend_attaches_sock_ops_for_node_waypoint() {
        let mut capture_config = CaptureConfig::explicit(15006, 15001);
        capture_config.mode = CaptureMode::Ebpf;
        let mut config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config,
            cgroup_root: "/sys/fs/cgroup".to_string(),
            bpf_fs_path: "/sys/fs/bpf".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        config.capture_contract.proxy_mode = NodeAgentProxyMode::NodeWaypoint;

        let mut backend = MockEbpfBackend::default();
        let metrics = NodeAgentMetrics::default();
        with_env_vars(
            &[
                ("FERRUM_NODE_AGENT_NODE_IP", "192.0.2.10"),
                ("FERRUM_NODE_AGENT_NODE_IPS", "192.0.2.11,fd00::10"),
            ],
            || initialize_backend(&mut backend, &config, &metrics).unwrap(),
        );

        assert_eq!(
            backend.sock_ops_attached_cgroup_root.as_deref(),
            Some("/sys/fs/cgroup")
        );
        assert!(
            backend
                .node_ips
                .contains(&std::net::Ipv4Addr::new(192, 0, 2, 10))
        );
        assert!(
            backend
                .node_ips
                .contains(&std::net::Ipv4Addr::new(192, 0, 2, 11))
        );
        assert!(backend.node_ips6.contains(&"fd00::10".parse().unwrap()));
        assert_eq!(
            metrics.snapshot().capture_state,
            NODE_AGENT_CAPTURE_STATE_READY
        );
    }

    #[test]
    fn initialize_backend_node_waypoint_sock_ops_failure_marks_degraded() {
        let mut capture_config = CaptureConfig::explicit(15006, 15001);
        capture_config.mode = CaptureMode::Ebpf;
        let mut config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config,
            cgroup_root: "/'UNREGISTERED_sock_ops\"\\path".to_string(),
            bpf_fs_path: "/sys/fs/bpf".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        config.capture_contract.proxy_mode = NodeAgentProxyMode::NodeWaypoint;
        let mut backend = MockEbpfBackend {
            fail_attach_sock_ops: true,
            ..MockEbpfBackend::default()
        };
        let metrics = NodeAgentMetrics::default();

        // Seed node source IPs so initialization reaches the sock-ops attach
        // branch under test rather than failing closed on the (separately
        // tested) empty trusted-node-source guard.
        let (err, logs) = crate::modes::tests::capture_logs(|| {
            with_env_vars(
                &[
                    ("FERRUM_NODE_AGENT_NODE_IP", "192.0.2.10"),
                    ("FERRUM_NODE_AGENT_NODE_IPS", "192.0.2.11,fd00::10"),
                ],
                || {
                    initialize_backend(&mut backend, &config, &metrics)
                        .expect_err("missing identity bridge must fail startup")
                },
            )
        });
        assert!(logs.contains("Failed to attach SOCK_OPS"), "{logs}");
        assert!(logs.contains("cgroup_root="), "{logs}");
        assert!(logs.contains("SOCK_OPS attachment failed"), "{logs}");
        assert!(!logs.contains("UNREGISTERED_sock_ops"), "{logs}");
        assert!(!logs.contains("sock_ops attach failed"), "{logs}");
        let rendered = crate::startup::render_startup_error(err, &[]);
        assert!(!rendered.contains("sock_ops attach failed"), "{rendered}");
        assert!(!rendered.contains("UNREGISTERED"), "{rendered}");
        assert!(
            rendered.contains("SOCK_OPS attachment failed"),
            "{rendered}"
        );
        assert!(
            rendered.contains("Verify the cgroup root and BPF permissions"),
            "{rendered}"
        );
        assert!(rendered.contains("Linux 5.15 or later"), "{rendered}");

        assert!(rendered.contains("SOCK_OPS identity bridge"), "{rendered}");
        assert!(backend.cleaned_up);
        assert_eq!(backend.cleanup_all_calls, 1);
        // Read the attach state from the pre-rollback snapshot: rollback's
        // `cleanup_all` clears `sock_ops_attached_cgroup_root`, so asserting on
        // the live field here would pass even if the attach had succeeded.
        let pre = backend
            .pre_cleanup_state
            .as_ref()
            .expect("rollback must snapshot state before wiping it");
        assert!(pre.sock_ops_attached_cgroup_root.is_none());
        assert!(backend.sock_ops_attached_cgroup_root.is_none());
        assert_eq!(
            metrics.snapshot().topology_degraded_reason,
            Some("node_waypoint_sock_ops_unavailable")
        );
        assert_eq!(
            metrics.snapshot().capture_state,
            NODE_AGENT_CAPTURE_STATE_IDENTITY_BRIDGE_UNAVAILABLE
        );
    }

    #[test]
    fn initialize_backend_node_waypoint_without_node_source_ip_fails_closed() {
        let mut capture_config = CaptureConfig::explicit(15006, 15001);
        capture_config.mode = CaptureMode::Ebpf;
        let mut config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config,
            cgroup_root: "/sys/fs/cgroup".to_string(),
            bpf_fs_path: "/sys/fs/bpf".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        config.capture_contract.proxy_mode = NodeAgentProxyMode::NodeWaypoint;

        let mut backend = MockEbpfBackend::default();
        let metrics = NodeAgentMetrics::default();

        // No trusted node source IP configured: NodeWaypoint must fail closed
        // (the source-bound guard would otherwise drop the relay's own dial and
        // every other new connection to enrolled pods) instead of warning and
        // continuing.
        let err = with_env_vars(
            &[
                ("FERRUM_NODE_AGENT_NODE_IP", ""),
                ("FERRUM_NODE_AGENT_NODE_IPS", ""),
            ],
            || {
                initialize_backend(&mut backend, &config, &metrics)
                    .expect_err("empty trusted node source must fail closed")
            },
        );

        assert!(err.to_string().contains("trusted node"));
        assert!(backend.cleaned_up);
        assert_eq!(backend.cleanup_all_calls, 1);
        // Pre-rollback snapshot: `cleanup_all` clears the node-IP maps, so the
        // "no trusted source was ever written" assertion has to read the state
        // captured just before the wipe.
        let pre = backend
            .pre_cleanup_state
            .as_ref()
            .expect("rollback must snapshot state before wiping it");
        assert_eq!(pre.node_ip_count, 0);
        assert_eq!(pre.node_ip6_count, 0);
        assert_eq!(
            metrics.snapshot().capture_state,
            NODE_AGENT_CAPTURE_STATE_UNAVAILABLE
        );
    }

    #[test]
    fn initialize_backend_capture_config_failure_is_fatal() {
        let mut capture_config = CaptureConfig::explicit(15006, 15001);
        capture_config.mode = CaptureMode::Ebpf;
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config,
            cgroup_root: "/sys/fs/cgroup".to_string(),
            bpf_fs_path: "/sys/fs/bpf".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let mut backend = MockEbpfBackend {
            fail_update_capture_config: true,
            ..MockEbpfBackend::default()
        };

        let metrics = NodeAgentMetrics::default();
        let err = initialize_backend(&mut backend, &config, &metrics)
            .expect_err("capture-config failure should abort initialization");

        let rendered = crate::startup::render_startup_error(err, &[]);
        assert!(
            rendered.contains("capture configuration map update failed"),
            "{rendered}"
        );
        assert!(rendered.contains("backend details withheld"), "{rendered}");
        assert!(
            rendered.contains("BPF permissions before retrying startup"),
            "{rendered}"
        );
        assert!(backend.programs_loaded);
        assert!(backend.cleaned_up);
        assert_eq!(backend.cleanup_all_calls, 1);
        // Pre-rollback snapshot: `cleanup_all` clears `capture_config`, so the
        // live field is `None` either way. The snapshot proves the *failed*
        // write left no config behind before rollback ran.
        let pre = backend
            .pre_cleanup_state
            .as_ref()
            .expect("rollback must snapshot state before wiping it");
        assert!(!pre.capture_config_set);
        assert!(backend.capture_config.is_none());
        assert_eq!(
            metrics.snapshot().capture_state,
            NODE_AGENT_CAPTURE_STATE_UNAVAILABLE
        );
    }

    #[test]
    fn shutdown_backend_state_hands_attached_pods_to_the_next_generation() {
        let mut backend = MockEbpfBackend::default();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        pod_states.insert(
            "pod-1".to_string(),
            PodAttachmentState {
                pod_uid: "pod-1".to_string(),
                pod_name: "test-pod".to_string(),
                namespace: "default".to_string(),
                pod_ip: None,
                pod_ip6: None,
                cgroup_path: None,
                veth_iface: Some("veth-mock".to_string()),
                attached: true,
                include_ports_cgroup_ids: Vec::new(),
                include_ports_policy: None,
                workload_identity_cgroup_ids: Vec::new(),
                node_probe_ports: vec![8080],
                inbound_redirect_ports: Vec::new(),
            },
        );
        pod_states.insert(
            "pod-2".to_string(),
            PodAttachmentState {
                pod_uid: "pod-2".to_string(),
                pod_name: "skipped-pod".to_string(),
                namespace: "default".to_string(),
                pod_ip: None,
                pod_ip6: None,
                cgroup_path: None,
                veth_iface: None,
                attached: false,
                include_ports_cgroup_ids: Vec::new(),
                include_ports_policy: None,
                workload_identity_cgroup_ids: Vec::new(),
                node_probe_ports: vec![8080],
                inbound_redirect_ports: Vec::new(),
            },
        );

        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        shutdown_backend_state(&mut backend, &pod_states, &config);

        // GHSA-7q68-vc4h-r27x: a shutdown is not a removal. The attached pod's
        // links are handed over (left pinned) instead of detached, so the pod
        // stays captured and guarded while no node-agent runs.
        assert_eq!(backend.retained_for_restart_pods, vec!["pod-1".to_string()]);
        assert!(
            backend.detached_pods.is_empty(),
            "shutdown must not detach enrolled pods: {:?}",
            backend.detached_pods
        );
        assert!(backend.cleaned_up);
    }

    /// Enrollment event for the GHSA-7q68-vc4h-r27x handover tests.
    fn adopted_handover_test_config(cgroup_root: &std::path::Path) -> NodeAgentConfig {
        NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: cgroup_root.to_string_lossy().to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Fail,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        }
    }

    #[test]
    fn re_enrollment_releases_adopted_links_only_after_its_own_guard_is_attached() {
        let _veth_guard = crate::ebpf::veth::tests::TestOverrideGuard::new("veth_test");
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        // A previous generation pinned this pod's links before it stopped.
        backend.adopted_pods.insert("pod-adopted-1".to_string());
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let cgroup_root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(cgroup_root.path().join("kubepods/podpod-adopted-1")).unwrap();
        let config = adopted_handover_test_config(cgroup_root.path());
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let annotations = HashMap::new();
        let event = PodEvent {
            pod_uid: "pod-adopted-1",
            pod_name: "test-pod",
            namespace: "default",
            service_account: None,
            labels: &labels,
            annotations: &annotations,
            pod_ip_str: Some("10.0.0.41"),
            pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.41")),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-mock"),
            host_network: false,
        };

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        assert!(pod_states.contains_key("pod-adopted-1"));
        assert_eq!(
            backend.released_adopted_pods,
            vec!["pod-adopted-1".to_string()]
        );
        assert!(backend.adopted_pods.is_empty());
        // Both guard directions were attached before the old links went, so
        // the pod is never without a guard during the handover.
        assert!(
            backend
                .operations
                .contains(&"release_adopted_pod_links:pod-adopted-1:tc=2".to_string()),
            "{:?}",
            backend.operations
        );
        assert!(
            backend
                .pod_ips
                .contains_key(&std::net::Ipv4Addr::new(10, 0, 0, 41)),
            "the new generation's pod map entry precedes the release"
        );
    }

    #[test]
    fn failed_re_enrollment_keeps_the_adopted_links_enforcing() {
        let _veth_guard = crate::ebpf::veth::tests::TestOverrideGuard::new("veth_test");
        let mut backend = MockEbpfBackend {
            fail_attach_tc: true,
            ..MockEbpfBackend::default()
        };
        backend.load_programs().unwrap();
        backend.adopted_pods.insert("pod-adopted-2".to_string());
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let cgroup_root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(cgroup_root.path().join("kubepods/podpod-adopted-2")).unwrap();
        let config = adopted_handover_test_config(cgroup_root.path());
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let annotations = HashMap::new();
        let event = PodEvent {
            pod_uid: "pod-adopted-2",
            pod_name: "test-pod",
            namespace: "default",
            service_account: None,
            labels: &labels,
            annotations: &annotations,
            pod_ip_str: Some("10.0.0.42"),
            pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.42")),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-mock"),
            host_network: false,
        };

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        assert!(!pod_states.contains_key("pod-adopted-2"));
        // The partial enrollment is rolled back, but the previous generation's
        // links are not: they keep the pod captured and guarded until a retry
        // succeeds or the pod is removed.
        assert!(backend.released_adopted_pods.is_empty());
        assert!(backend.adopted_pods.contains("pod-adopted-2"));
    }

    #[test]
    fn removal_releases_adopted_links_of_a_pod_never_re_enrolled() {
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        backend.adopted_pods.insert("pod-adopted-3".to_string());
        backend.adopted_pods.insert("pod-adopted-keep".to_string());
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let cgroup_root = tempfile::tempdir().unwrap();
        let config = adopted_handover_test_config(cgroup_root.path());

        handle_pod_removed(
            &mut backend,
            &pod_states,
            &config,
            &metrics,
            "pod-adopted-3",
        );

        assert_eq!(
            backend.released_adopted_pods,
            vec!["pod-adopted-3".to_string()]
        );
        assert!(backend.adopted_pods.contains("pod-adopted-keep"));
    }

    #[test]
    fn sandbox_replacement_redrive_keeps_adopted_links() {
        // Re-driving an unconfirmed sandbox-replacement teardown before
        // re-enrolling the same pod is not evidence the pod is gone: after a
        // restart it also matches a running pod whose first re-enrollment
        // failed, which must stay guarded by the earlier generation's links.
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        backend.adopted_pods.insert("pod-redrive".to_string());
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let cgroup_root = tempfile::tempdir().unwrap();
        let config = adopted_handover_test_config(cgroup_root.path());

        handle_pod_removed_inner(
            &mut backend,
            &pod_states,
            &config,
            &metrics,
            "pod-redrive",
            false,
        );

        assert!(backend.released_adopted_pods.is_empty());
        assert!(backend.adopted_pods.contains("pod-redrive"));
    }

    #[test]
    fn relist_releases_adopted_links_only_for_pods_no_longer_on_the_node() {
        let mut backend = MockEbpfBackend::default();
        backend.adopted_pods.insert("pod-gone".to_string());
        backend.adopted_pods.insert("pod-still-here".to_string());
        let metrics = NodeAgentMetrics::default();
        let seen = HashSet::from(["pod-still-here".to_string()]);

        release_adopted_pod_links_absent_from_relist(&mut backend, &metrics, &seen);

        assert_eq!(backend.released_adopted_pods, vec!["pod-gone".to_string()]);
        // A pod still present (its re-enrollment may be retrying) keeps the
        // previous generation's enforcement.
        assert!(backend.adopted_pods.contains("pod-still-here"));
    }

    #[test]
    fn failed_adopted_link_release_is_counted_and_kept_for_retry() {
        let mut backend = MockEbpfBackend {
            fail_release_adopted_pod_links: true,
            ..MockEbpfBackend::default()
        };
        backend.adopted_pods.insert("pod-stuck".to_string());
        let metrics = NodeAgentMetrics::default();

        release_adopted_pod_links_absent_from_relist(&mut backend, &metrics, &HashSet::new());

        assert!(backend.adopted_pods.contains("pod-stuck"));
        assert_eq!(metrics.attach_errors.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn retry_tick_releases_adopted_links_only_for_re_enrolled_pods() {
        fn state(pod_uid: &str, attached: bool) -> PodAttachmentState {
            PodAttachmentState {
                pod_uid: pod_uid.to_string(),
                pod_name: "test-pod".to_string(),
                namespace: "default".to_string(),
                pod_ip: None,
                pod_ip6: None,
                cgroup_path: None,
                veth_iface: Some("veth-mock".to_string()),
                attached,
                include_ports_cgroup_ids: Vec::new(),
                include_ports_policy: None,
                workload_identity_cgroup_ids: Vec::new(),
                node_probe_ports: Vec::new(),
                inbound_redirect_ports: Vec::new(),
            }
        }
        // The release after re-enrollment failed once: the pod is attached by
        // this generation but still has the earlier generation's links.
        let mut backend = MockEbpfBackend {
            fail_release_adopted_pod_links: true,
            ..MockEbpfBackend::default()
        };
        for uid in ["pod-re-enrolled", "pod-not-yet-enrolled", "pod-unknown"] {
            backend.adopted_pods.insert(uid.to_string());
        }
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        pod_states.insert(
            "pod-re-enrolled".to_string(),
            state("pod-re-enrolled", true),
        );
        pod_states.insert(
            "pod-not-yet-enrolled".to_string(),
            state("pod-not-yet-enrolled", false),
        );
        let metrics = NodeAgentMetrics::default();

        retry_adopted_pod_link_releases(&mut backend, &pod_states, &metrics);
        assert!(backend.adopted_pods.contains("pod-re-enrolled"));
        assert_eq!(metrics.attach_errors.load(Ordering::Relaxed), 1);

        backend.fail_release_adopted_pod_links = false;
        retry_adopted_pod_link_releases(&mut backend, &pod_states, &metrics);

        assert_eq!(
            backend.released_adopted_pods,
            vec!["pod-re-enrolled".to_string()]
        );
        // Without this generation's own guard attached, the adopted links stay.
        assert!(backend.adopted_pods.contains("pod-not-yet-enrolled"));
        assert!(backend.adopted_pods.contains("pod-unknown"));
    }

    #[test]
    fn retry_tick_retries_a_failed_release_of_a_removed_pod() {
        let mut backend = MockEbpfBackend {
            fail_release_adopted_pod_links: true,
            ..MockEbpfBackend::default()
        };
        backend.load_programs().unwrap();
        backend.adopted_pods.insert("pod-removed-retry".to_string());
        backend
            .adopted_pods
            .insert("pod-present-not-enrolled".to_string());
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let cgroup_root = tempfile::tempdir().unwrap();
        let config = adopted_handover_test_config(cgroup_root.path());

        handle_pod_removed(
            &mut backend,
            &pod_states,
            &config,
            &metrics,
            "pod-removed-retry",
        );
        assert!(backend.adopted_pods.contains("pod-removed-retry"));

        backend.fail_release_adopted_pod_links = false;
        retry_adopted_pod_link_releases(&mut backend, &pod_states, &metrics);

        // No pod state is left for the removed pod; the failed release itself
        // schedules the retry.
        assert_eq!(
            backend.released_adopted_pods,
            vec!["pod-removed-retry".to_string()]
        );
        assert!(!ADOPTED_POD_LINK_RELEASES_PENDING.contains_key("pod-removed-retry"));
        assert!(backend.adopted_pods.contains("pod-present-not-enrolled"));
    }

    #[test]
    fn shutdown_backend_state_removes_registry_and_ready_files() {
        // Shutdown must drop each enrolled pod's registry entry + readiness
        // markers so a mesh proxy that keeps running doesn't leak dead
        // in-netns listeners.
        let mut backend = MockEbpfBackend::default();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let registry = tempfile::tempdir().unwrap();
        let ready4_dir = registry.path().join(".ready4");
        let ready6_dir = registry.path().join(".ready6");
        std::fs::create_dir_all(&ready4_dir).unwrap();
        std::fs::create_dir_all(&ready6_dir).unwrap();
        std::fs::write(registry.path().join("pod-x"), "/cg/x\n").unwrap();
        std::fs::write(ready4_dir.join("pod-x"), b"").unwrap();
        std::fs::write(ready6_dir.join("pod-x"), b"").unwrap();
        pod_states.insert(
            "pod-x".to_string(),
            PodAttachmentState {
                pod_uid: "pod-x".to_string(),
                pod_name: "p".to_string(),
                namespace: "default".to_string(),
                pod_ip: None,
                pod_ip6: None,
                cgroup_path: Some("/cg/x".to_string()),
                veth_iface: None,
                attached: true,
                include_ports_cgroup_ids: Vec::new(),
                include_ports_policy: None,
                workload_identity_cgroup_ids: Vec::new(),
                node_probe_ports: vec![8080],
                inbound_redirect_ports: Vec::new(),
            },
        );
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: Some(registry.path().to_path_buf()),
        };

        shutdown_backend_state(&mut backend, &pod_states, &config);

        assert!(
            !registry.path().join("pod-x").exists(),
            "registry entry removed on shutdown"
        );
        assert!(
            !ready4_dir.join("pod-x").exists(),
            "IPv4 ready marker removed on shutdown"
        );
        assert!(
            !ready6_dir.join("pod-x").exists(),
            "IPv6 ready marker removed on shutdown"
        );
        // Fail-closed on node-agent restart: `cleanup_all()` has already detached
        // the tc gate, so the not-ready ack must NOT be published here. Publishing
        // it would let a still-running mesh proxy tear its in-netns DROP guard down
        // into plaintext for pods that egress uncaptured until re-enrollment.
        assert!(
            !registry
                .path()
                .join(".udp-not-ready")
                .join("pod-x")
                .exists(),
            "shutdown must not ack UDP closure once the tc gate is already detached"
        );
    }

    #[test]
    fn shutdown_backend_state_withholds_udp_not_ready_ack_for_fail_closed_restart() {
        // Regression for the node-agent DaemonSet restart path: even with a stale
        // `.udp-ready` marker present (producer still live), shutdown teardown must
        // never write the `.udp-not-ready` ack, so the surviving producer times out
        // its ack wait and RETAINS its fail-closed in-netns guard rather than
        // reopening plaintext.
        let mut backend = MockEbpfBackend::default();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let registry = tempfile::tempdir().unwrap();
        let ip = std::net::Ipv4Addr::new(10, 0, 0, 9);
        backend
            .update_pod_ip(ip, &PodInfo::for_capture(15001, true, true))
            .unwrap();
        let udp_ready_dir = registry.path().join(".udp-ready");
        std::fs::create_dir_all(&udp_ready_dir).unwrap();
        std::fs::write(udp_ready_dir.join("pod-udp"), b"").unwrap();
        pod_states.insert(
            "pod-udp".to_string(),
            PodAttachmentState {
                pod_uid: "pod-udp".to_string(),
                pod_name: "p".to_string(),
                namespace: "default".to_string(),
                pod_ip: Some(ip),
                pod_ip6: None,
                cgroup_path: Some("/cg/u".to_string()),
                veth_iface: Some("veth-u".to_string()),
                attached: true,
                include_ports_cgroup_ids: Vec::new(),
                include_ports_policy: None,
                workload_identity_cgroup_ids: Vec::new(),
                node_probe_ports: Vec::new(),
                inbound_redirect_ports: Vec::new(),
            },
        );
        let mut capture_config = CaptureConfig::explicit(15006, 15001);
        capture_config.udp_capture_enabled = true;
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config,
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Fail,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: Some(registry.path().to_path_buf()),
        };

        shutdown_backend_state(&mut backend, &pod_states, &config);

        assert!(
            !registry
                .path()
                .join(".udp-not-ready")
                .join("pod-udp")
                .exists(),
            "restart teardown must withhold the UDP not-ready ack (fail closed)"
        );
    }

    #[test]
    fn pod_ip_removal_retry_completes_udp_close_handoff() {
        for udp_capture_enabled in [true, false] {
            let registry = tempfile::tempdir().unwrap();
            let mut capture_config = CaptureConfig::explicit(15006, 15001);
            capture_config.udp_capture_enabled = udp_capture_enabled;
            let config = NodeAgentConfig {
                node_name: "test-node".to_string(),
                capture_config,
                cgroup_root: "/nonexistent".to_string(),
                bpf_fs_path: "/nonexistent".to_string(),
                fallback_mode: FallbackMode::Fail,
                excluded_namespaces: HashSet::new(),
                capture_contract: CaptureContract::local_pod_defaults(),
                trust_domain: "cluster.local".to_string(),
                node_waypoint_pod_registry_dir: Some(registry.path().to_path_buf()),
            };
            let ip = std::net::Ipv4Addr::new(10, 0, 0, 11);
            let pod_states = DashMap::new();
            pod_states.insert(
                "pod-udp".to_string(),
                PodAttachmentState {
                    pod_uid: "pod-udp".to_string(),
                    pod_name: "pod-udp".to_string(),
                    namespace: "default".to_string(),
                    pod_ip: Some(ip),
                    pod_ip6: None,
                    cgroup_path: Some("/cg/udp".to_string()),
                    veth_iface: Some("veth-udp".to_string()),
                    attached: true,
                    include_ports_cgroup_ids: Vec::new(),
                    include_ports_policy: None,
                    workload_identity_cgroup_ids: Vec::new(),
                    node_probe_ports: Vec::new(),
                    inbound_redirect_ports: Vec::new(),
                },
            );
            let state_key = pod_state_key(&pod_states, "pod-udp");
            let mut backend = MockEbpfBackend {
                fail_remove_pod_ip: true,
                ..MockEbpfBackend::default()
            };
            backend
                .update_pod_ip(ip, &PodInfo::for_capture(15001, true, true))
                .unwrap();
            let metrics = NodeAgentMetrics::default();

            handle_pod_removed(&mut backend, &pod_states, &config, &metrics, "pod-udp");

            let required_dir = registry.path().join(".udp-ack-required");
            std::fs::create_dir_all(&required_dir).unwrap();
            std::fs::write(required_dir.join("pod-udp"), b"").unwrap();
            reconcile_removed_udp_close_acknowledgements(registry.path(), &pod_states, true);

            assert!(
                !registry
                    .path()
                    .join(".udp-not-ready")
                    .join("pod-udp")
                    .exists(),
                "failed BPF gate cleanup must not authorize producer teardown (udp_capture_enabled={udp_capture_enabled})"
            );
            assert!(
                !registry
                    .path()
                    .join(".udp-gate-cleaned")
                    .join("pod-udp")
                    .exists(),
                "failed cleanup must not leave durable proof that could authorize a later ack (udp_capture_enabled={udp_capture_enabled})"
            );
            assert_eq!(
                metrics.snapshot().capture_state,
                NODE_AGENT_CAPTURE_STATE_PARTIALLY_ATTACHED
            );

            backend.fail_remove_pod_ip = false;
            retry_pending_pod_ip_removals(&mut backend, &pod_states, &config, &metrics);

            let ack = registry.path().join(".udp-not-ready").join("pod-udp");
            let proof = registry.path().join(".udp-gate-cleaned").join("pod-udp");
            assert!(
                proof.is_file(),
                "recovered cleanup must persist proof (udp_capture_enabled={udp_capture_enabled})"
            );
            assert!(
                ack.is_file(),
                "recovered cleanup must publish an ack (udp_capture_enabled={udp_capture_enabled})"
            );
            assert!(!has_pending_removal_blocking_failure(&state_key));
            assert_eq!(
                metrics.snapshot().capture_state,
                NODE_AGENT_CAPTURE_STATE_READY
            );

            std::fs::remove_file(&ack).unwrap();
            reconcile_removed_udp_close_acknowledgements(registry.path(), &pod_states, true);
            assert!(
                ack.is_file(),
                "durable request must receive a replacement ack after retry recovery (udp_capture_enabled={udp_capture_enabled})"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn backed_off_enrollment_replay_preserves_and_merges_prior_cleanup_state() {
        let pod_states = DashMap::new();
        // Workload-identity enrollment validates Kubernetes pod UIDs as UUIDs.
        // Keep this replay fixture valid so the later attempt writes both
        // cgroup-backed maps before the injected tc attach failure.
        let pod_uid = "123e4567-e89b-12d3-a456-426614174000";
        let state_key = pod_state_key(&pod_states, pod_uid);
        let ip = std::net::Ipv4Addr::new(10, 0, 0, 21);
        let cgroup_root = tempfile::tempdir().unwrap();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: cgroup_root.path().to_string_lossy().to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Fail,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let cleanup_state = PodAttachmentState {
            pod_uid: pod_uid.to_string(),
            pod_name: pod_uid.to_string(),
            namespace: "default".to_string(),
            pod_ip: Some(ip),
            pod_ip6: None,
            cgroup_path: Some("/cg/first-attempt".to_string()),
            veth_iface: Some("veth-test".to_string()),
            attached: false,
            include_ports_cgroup_ids: vec![41],
            include_ports_policy: None,
            workload_identity_cgroup_ids: vec![42],
            node_probe_ports: vec![15021],
            inbound_redirect_ports: Vec::new(),
        };
        let mut retryable = test_retryable_enrollment(pod_uid, ip);
        retryable.labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        retryable.annotations = HashMap::from([(
            "ferrum.io/includeOutboundPorts".to_string(),
            "8080".to_string(),
        )]);
        remember_failed_pod_enrollment_with_cleanup_state(
            &state_key,
            test_failed_enrollment_signature(ip, Some("/cg/first-attempt")),
            retryable,
            &cleanup_state,
        );

        let metrics = NodeAgentMetrics::default();
        let mut backend = MockEbpfBackend::default();
        retry_backed_off_pod_enrollments(&mut backend, &pod_states, &config, &metrics, true);

        {
            let remembered = FAILED_POD_ENROLLMENT_ATTEMPTS.get(&state_key).unwrap();
            let remembered_cleanup = remembered.cleanup_state.as_ref().unwrap();
            assert_eq!(remembered_cleanup.include_ports_cgroup_ids, vec![41]);
            assert_eq!(remembered_cleanup.workload_identity_cgroup_ids, vec![42]);
            assert_eq!(remembered_cleanup.node_probe_ports, vec![15021]);
        }

        // A later replay reaches a different cgroup's BPF maps before failing.
        // Both attempts' exact cgroup keys must remain cleanup evidence.
        std::fs::create_dir_all(
            cgroup_root
                .path()
                .join("kubepods")
                .join(format!("pod{pod_uid}")),
        )
        .unwrap();
        let _veth_guard = crate::ebpf::veth::tests::TestOverrideGuard::new("veth-test");
        backend.fail_attach_tc = true;
        retry_backed_off_pod_enrollments(&mut backend, &pod_states, &config, &metrics, true);

        let remembered = FAILED_POD_ENROLLMENT_ATTEMPTS.get(&state_key).unwrap();
        let remembered_cleanup = remembered.cleanup_state.as_ref().unwrap();
        assert!(remembered_cleanup.include_ports_cgroup_ids.contains(&41));
        assert!(remembered_cleanup.include_ports_cgroup_ids.len() > 1);
        assert!(
            remembered_cleanup
                .workload_identity_cgroup_ids
                .contains(&42)
        );
        assert!(remembered_cleanup.workload_identity_cgroup_ids.len() > 1);
        assert!(remembered_cleanup.node_probe_ports.contains(&15021));
        drop(remembered);
        forget_failed_pod_enrollment(&state_key);
    }

    #[test]
    fn pod_ip_removal_retry_withholds_udp_close_handoff_for_failed_live_enrollment() {
        let registry = tempfile::tempdir().unwrap();
        let mut capture_config = CaptureConfig::explicit(15006, 15001);
        capture_config.udp_capture_enabled = true;
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config,
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Fail,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: Some(registry.path().to_path_buf()),
        };
        let pod_states = DashMap::new();
        let pod_uid = "pod-live-failed";
        let state_key = pod_state_key(&pod_states, pod_uid);
        let ip = std::net::Ipv4Addr::new(10, 0, 0, 12);
        let mut backend = MockEbpfBackend::default();
        backend
            .update_pod_ip(ip, &PodInfo::for_capture(15001, true, true))
            .unwrap();
        let metrics = NodeAgentMetrics::default();

        let failed_cleanup_state = PodAttachmentState {
            pod_uid: pod_uid.to_string(),
            pod_name: pod_uid.to_string(),
            namespace: "default".to_string(),
            pod_ip: Some(ip),
            pod_ip6: None,
            cgroup_path: Some("/cg/live-failed".to_string()),
            veth_iface: Some("veth-live-failed".to_string()),
            attached: false,
            include_ports_cgroup_ids: Vec::new(),
            include_ports_policy: None,
            workload_identity_cgroup_ids: Vec::new(),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
        };
        remember_failed_pod_enrollment_with_cleanup_state(
            &state_key,
            PodEnrollmentAttemptSignature {
                namespace: "default".to_string(),
                service_account: None,
                pod_ip: Some(ip),
                pod_source_ips: PodSourceIps::default(),
                node_probe_ports: Vec::new(),
                cgroup_path: Some("/cg/live-failed".to_string()),
                veth_iface: Some("veth-live-failed".to_string()),
                labels_fingerprint: 0,
                annotations_fingerprint: 0,
            },
            RetryablePodEnrollment {
                pod_uid: pod_uid.to_string(),
                pod_name: pod_uid.to_string(),
                namespace: "default".to_string(),
                service_account: None,
                labels: HashMap::new(),
                annotations: HashMap::new(),
                pod_ip: Some(ip.to_string()),
                pod_source_ips: PodSourceIps::default(),
                node_probe_ports: Vec::new(),
                inbound_redirect_ports: Vec::new(),
                host_network: false,
            },
            &failed_cleanup_state,
        );
        remember_capture_failure(
            &state_key,
            CaptureFailureOp::PodIpRemove(std::net::IpAddr::from(ip)),
        );
        retry_pending_pod_ip_removals(&mut backend, &pod_states, &config, &metrics);

        assert!(
            has_failed_pod_enrollment_attempt(&state_key),
            "the live pod's failed enrollment retry record must still gate UDP close handoff"
        );
        assert!(
            !has_pending_removal_blocking_failure(&state_key),
            "the pre-enrollment pod-IP cleanup retry should still be cleared after recovery"
        );
        assert!(
            !registry
                .path()
                .join(".udp-gate-cleaned")
                .join(pod_uid)
                .exists(),
            "pre-enrollment cleanup retry must not mint removed-pod cleanup proof"
        );
        assert!(
            !registry
                .path()
                .join(".udp-not-ready")
                .join(pod_uid)
                .exists(),
            "pre-enrollment cleanup retry must not acknowledge UDP closure for a live failed pod"
        );

        handle_pod_removed(&mut backend, &pod_states, &config, &metrics, pod_uid);

        assert!(!has_failed_pod_enrollment_attempt(&state_key));
        assert!(
            registry
                .path()
                .join(".udp-gate-cleaned")
                .join(pod_uid)
                .is_file(),
            "genuine removal must persist proof after re-verifying failed-enrollment cleanup"
        );
        assert!(
            registry
                .path()
                .join(".udp-not-ready")
                .join(pod_uid)
                .is_file(),
            "genuine removal must complete the suppressed close handoff"
        );
    }

    #[test]
    fn failed_enrollment_removal_retries_cleanup_before_udp_close_handoff() {
        let registry = tempfile::tempdir().unwrap();
        let mut capture_config = CaptureConfig::explicit(15006, 15001);
        capture_config.udp_capture_enabled = true;
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config,
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Fail,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: Some(registry.path().to_path_buf()),
        };
        let pod_states = DashMap::new();
        let pod_uid = "pod-live-failed-remove-retry";
        let state_key = pod_state_key(&pod_states, pod_uid);
        let ip = std::net::Ipv4Addr::new(10, 0, 0, 14);
        let metrics = NodeAgentMetrics::default();
        let mut backend = MockEbpfBackend::default();
        backend
            .update_pod_ip(ip, &PodInfo::for_capture(15001, true, true))
            .unwrap();
        let failed_cleanup_state = PodAttachmentState {
            pod_uid: pod_uid.to_string(),
            pod_name: pod_uid.to_string(),
            namespace: "default".to_string(),
            pod_ip: Some(ip),
            pod_ip6: None,
            cgroup_path: Some("/cg/live-failed-remove-retry".to_string()),
            veth_iface: Some("veth-live-failed-remove-retry".to_string()),
            attached: false,
            include_ports_cgroup_ids: Vec::new(),
            include_ports_policy: None,
            workload_identity_cgroup_ids: Vec::new(),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
        };
        remember_failed_pod_enrollment_with_cleanup_state(
            &state_key,
            PodEnrollmentAttemptSignature {
                namespace: "default".to_string(),
                service_account: None,
                pod_ip: Some(ip),
                pod_source_ips: PodSourceIps::default(),
                node_probe_ports: Vec::new(),
                cgroup_path: failed_cleanup_state.cgroup_path.clone(),
                veth_iface: failed_cleanup_state.veth_iface.clone(),
                labels_fingerprint: 0,
                annotations_fingerprint: 0,
            },
            RetryablePodEnrollment {
                pod_uid: pod_uid.to_string(),
                pod_name: pod_uid.to_string(),
                namespace: "default".to_string(),
                service_account: None,
                labels: HashMap::new(),
                annotations: HashMap::new(),
                pod_ip: Some(ip.to_string()),
                pod_source_ips: PodSourceIps::default(),
                node_probe_ports: Vec::new(),
                inbound_redirect_ports: Vec::new(),
                host_network: false,
            },
            &failed_cleanup_state,
        );
        remember_capture_failure(
            &state_key,
            CaptureFailureOp::PodIpRemove(std::net::IpAddr::from(ip)),
        );
        retry_pending_pod_ip_removals(&mut backend, &pod_states, &config, &metrics);
        assert!(!has_pending_removal_blocking_failure(&state_key));
        assert!(
            !registry
                .path()
                .join(".udp-gate-cleaned")
                .join(pod_uid)
                .exists()
        );

        backend.fail_remove_pod_ip = true;
        handle_pod_removed(&mut backend, &pod_states, &config, &metrics, pod_uid);

        assert!(!has_failed_pod_enrollment_attempt(&state_key));
        assert!(has_pending_removal_blocking_failure(&state_key));
        assert!(
            !registry
                .path()
                .join(".udp-gate-cleaned")
                .join(pod_uid)
                .exists()
        );
        assert!(
            !registry
                .path()
                .join(".udp-not-ready")
                .join(pod_uid)
                .exists()
        );

        backend.fail_remove_pod_ip = false;
        retry_pending_pod_ip_removals(&mut backend, &pod_states, &config, &metrics);

        assert!(!has_pending_removal_blocking_failure(&state_key));
        assert!(
            registry
                .path()
                .join(".udp-gate-cleaned")
                .join(pod_uid)
                .is_file()
        );
        assert!(
            registry
                .path()
                .join(".udp-not-ready")
                .join(pod_uid)
                .is_file()
        );
    }

    #[test]
    fn failed_enrollment_cgroup_map_removal_retries_before_udp_close_handoff() {
        let registry = tempfile::tempdir().unwrap();
        let required_dir = registry.path().join(".udp-ack-required");
        std::fs::create_dir_all(&required_dir).unwrap();
        let pod_uid = "pod-cgroup-map-remove-retry";
        std::fs::write(required_dir.join(pod_uid), b"").unwrap();
        assert!(write_udp_gate_cleaned_proof(registry.path(), pod_uid));

        let mut capture_config = CaptureConfig::explicit(15006, 15001);
        capture_config.udp_capture_enabled = true;
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config,
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Fail,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: Some(registry.path().to_path_buf()),
        };
        let pod_states = DashMap::new();
        let state_key = pod_state_key(&pod_states, pod_uid);
        let ip = std::net::Ipv4Addr::new(10, 0, 0, 22);
        let cleanup_state = PodAttachmentState {
            pod_uid: pod_uid.to_string(),
            pod_name: pod_uid.to_string(),
            namespace: "default".to_string(),
            pod_ip: None,
            pod_ip6: None,
            cgroup_path: Some("/cg/cgroup-map-remove-retry".to_string()),
            veth_iface: Some("veth-test".to_string()),
            attached: false,
            include_ports_cgroup_ids: vec![51],
            include_ports_policy: None,
            workload_identity_cgroup_ids: vec![52],
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
        };
        remember_failed_pod_enrollment_with_cleanup_state(
            &state_key,
            test_failed_enrollment_signature(ip, Some("/cg/cgroup-map-remove-retry")),
            test_retryable_enrollment(pod_uid, ip),
            &cleanup_state,
        );
        let metrics = NodeAgentMetrics::default();
        let mut backend = MockEbpfBackend {
            fail_remove_pod_include_ports: true,
            fail_remove_workload_identity: true,
            ..MockEbpfBackend::default()
        };

        handle_pod_removed(&mut backend, &pod_states, &config, &metrics, pod_uid);

        assert!(!has_failed_pod_enrollment_attempt(&state_key));
        assert!(has_pending_removal_blocking_failure(&state_key));
        let ack = registry.path().join(".udp-not-ready").join(pod_uid);
        assert!(
            !ack.exists(),
            "failed cgroup-map cleanup must withhold handoff"
        );

        // The failed-attempt record has been consumed, but the durable
        // responder must still reject the stale proof while either removal
        // failure remains pending.
        reconcile_removed_udp_close_acknowledgements(registry.path(), &pod_states, true);
        assert!(
            !ack.exists(),
            "pending cgroup-map cleanup must block stale-proof responder answers"
        );

        backend.fail_remove_pod_include_ports = false;
        backend.fail_remove_workload_identity = false;
        retry_pending_cgroup_map_removals(&mut backend, &pod_states, &config, &metrics);

        assert!(!has_pending_removal_blocking_failure(&state_key));
        assert!(
            registry
                .path()
                .join(".udp-gate-cleaned")
                .join(pod_uid)
                .is_file(),
            "the final retry must persist fresh cleanup proof"
        );
        assert!(
            ack.is_file(),
            "the final retry must complete the close handoff"
        );
        assert_eq!(
            metrics.snapshot().capture_state,
            NODE_AGENT_CAPTURE_STATE_READY
        );
    }

    #[cfg(unix)]
    #[test]
    fn stale_cgroup_map_removal_retries_preserve_same_uid_reenrollment() {
        let pod_uid = "123e4567-e89b-12d3-a456-426614174000";
        let cgroup_root = tempfile::tempdir().unwrap();
        let cgroup_path = cgroup_root.path().join(format!("kubepods/pod{pod_uid}"));
        std::fs::create_dir_all(&cgroup_path).unwrap();
        let cgroup_ids = cgroup::collect_cgroup_tree_inodes(&cgroup_path);
        assert!(!cgroup_ids.is_empty());

        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: cgroup_root.path().to_string_lossy().to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Fail,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let pod_states = DashMap::new();
        let state_key = pod_state_key(&pod_states, pod_uid);
        let cleanup_state = PodAttachmentState {
            pod_uid: pod_uid.to_string(),
            pod_name: pod_uid.to_string(),
            namespace: "default".to_string(),
            pod_ip: None,
            pod_ip6: None,
            cgroup_path: Some(cgroup_path.to_string_lossy().to_string()),
            veth_iface: Some("veth-test".to_string()),
            attached: false,
            include_ports_cgroup_ids: cgroup_ids.clone(),
            include_ports_policy: Some(IncludePortsPolicy::all()),
            workload_identity_cgroup_ids: cgroup_ids.clone(),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
        };
        remember_failed_pod_enrollment_with_cleanup_state(
            &state_key,
            test_failed_enrollment_signature(
                std::net::Ipv4Addr::new(10, 0, 0, 31),
                cleanup_state.cgroup_path.as_deref(),
            ),
            test_retryable_enrollment(pod_uid, std::net::Ipv4Addr::new(10, 0, 0, 31)),
            &cleanup_state,
        );
        let mut backend = MockEbpfBackend {
            fail_remove_pod_include_ports: true,
            fail_remove_workload_identity: true,
            ..MockEbpfBackend::default()
        };
        for cgroup_id in &cgroup_ids {
            backend
                .update_pod_include_ports(*cgroup_id, &IncludePortsPolicy::all())
                .unwrap();
            backend
                .update_workload_identity(*cgroup_id, &crate::ebpf::WorkloadIdentity::unknown())
                .unwrap();
        }
        let metrics = NodeAgentMetrics::default();
        handle_pod_removed(&mut backend, &pod_states, &config, &metrics, pod_uid);
        assert!(has_pending_removal_blocking_failure(&state_key));

        backend.fail_remove_pod_include_ports = false;
        backend.fail_remove_workload_identity = false;
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let annotations = HashMap::from([(
            "ferrum.io/includeOutboundPorts".to_string(),
            "8080".to_string(),
        )]);
        let event = PodEvent {
            pod_uid,
            pod_name: "reenrolled-pod",
            namespace: "default",
            service_account: None,
            labels: &labels,
            annotations: &annotations,
            pod_ip_str: Some("10.0.0.31"),
            pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.31")),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-test"),
            host_network: false,
        };
        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);
        assert!(pod_states.contains_key(pod_uid));

        retry_pending_cgroup_map_removals(&mut backend, &pod_states, &config, &metrics);

        assert!(!has_pending_removal_blocking_failure(&state_key));
        for cgroup_id in &cgroup_ids {
            assert!(backend.include_ports.contains_key(cgroup_id));
            assert!(backend.workload_identities.contains_key(cgroup_id));
        }
        forget_pending_capture_failures_for_pod(&state_key);
    }

    #[test]
    fn tracked_cgroup_map_removal_failures_block_udp_handoff_until_retry() {
        let registry = tempfile::tempdir().unwrap();
        let pod_uid = "tracked-cgroup-map-remove-retry";
        let mut capture_config = CaptureConfig::explicit(15006, 15001);
        capture_config.udp_capture_enabled = true;
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config,
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Fail,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: Some(registry.path().to_path_buf()),
        };
        let pod_states = DashMap::new();
        pod_states.insert(
            pod_uid.to_string(),
            PodAttachmentState {
                pod_uid: pod_uid.to_string(),
                pod_name: pod_uid.to_string(),
                namespace: "default".to_string(),
                pod_ip: None,
                pod_ip6: None,
                cgroup_path: Some("/cg/tracked-remove-retry".to_string()),
                veth_iface: Some("veth-test".to_string()),
                attached: true,
                include_ports_cgroup_ids: vec![71],
                include_ports_policy: Some(IncludePortsPolicy::all()),
                workload_identity_cgroup_ids: vec![72],
                node_probe_ports: Vec::new(),
                inbound_redirect_ports: Vec::new(),
            },
        );
        let state_key = pod_state_key(&pod_states, pod_uid);
        let mut backend = MockEbpfBackend {
            fail_remove_pod_include_ports: true,
            fail_remove_workload_identity: true,
            ..MockEbpfBackend::default()
        };
        backend
            .update_pod_include_ports(71, &IncludePortsPolicy::all())
            .unwrap();
        backend
            .update_workload_identity(72, &crate::ebpf::WorkloadIdentity::unknown())
            .unwrap();
        let metrics = NodeAgentMetrics::default();

        handle_pod_removed(&mut backend, &pod_states, &config, &metrics, pod_uid);

        assert!(has_pending_removal_blocking_failure(&state_key));
        assert!(
            !registry
                .path()
                .join(".udp-gate-cleaned")
                .join(pod_uid)
                .exists()
        );
        assert!(
            !registry
                .path()
                .join(".udp-not-ready")
                .join(pod_uid)
                .exists()
        );

        backend.fail_remove_pod_include_ports = false;
        backend.fail_remove_workload_identity = false;
        retry_pending_cgroup_map_removals(&mut backend, &pod_states, &config, &metrics);

        assert!(!has_pending_removal_blocking_failure(&state_key));
        assert!(!backend.include_ports.contains_key(&71));
        assert!(!backend.workload_identities.contains_key(&72));
        assert!(
            registry
                .path()
                .join(".udp-gate-cleaned")
                .join(pod_uid)
                .is_file()
        );
        assert!(
            registry
                .path()
                .join(".udp-not-ready")
                .join(pod_uid)
                .is_file()
        );
    }

    #[test]
    fn removed_udp_ack_responder_withholds_stale_proof_for_failed_live_enrollment() {
        let registry = tempfile::tempdir().unwrap();
        let required_dir = registry.path().join(".udp-ack-required");
        std::fs::create_dir_all(&required_dir).unwrap();
        let pod_uid = "pod-live-failed";
        std::fs::write(required_dir.join(pod_uid), b"").unwrap();
        assert!(write_udp_gate_cleaned_proof(registry.path(), pod_uid));

        let pod_states = DashMap::new();
        let state_key = pod_state_key(&pod_states, pod_uid);
        remember_failed_pod_enrollment(
            &state_key,
            PodEnrollmentAttemptSignature {
                namespace: "default".to_string(),
                service_account: None,
                pod_ip: Some(std::net::Ipv4Addr::new(10, 0, 0, 13)),
                pod_source_ips: PodSourceIps::default(),
                node_probe_ports: Vec::new(),
                cgroup_path: Some("/cg/live-failed".to_string()),
                veth_iface: Some("veth-live-failed".to_string()),
                labels_fingerprint: 0,
                annotations_fingerprint: 0,
            },
            RetryablePodEnrollment {
                pod_uid: pod_uid.to_string(),
                pod_name: pod_uid.to_string(),
                namespace: "default".to_string(),
                service_account: None,
                labels: HashMap::new(),
                annotations: HashMap::new(),
                pod_ip: Some("10.0.0.13".to_string()),
                pod_source_ips: PodSourceIps::default(),
                node_probe_ports: Vec::new(),
                inbound_redirect_ports: Vec::new(),
                host_network: false,
            },
        );

        reconcile_removed_udp_close_acknowledgements(registry.path(), &pod_states, true);

        let ack = registry.path().join(".udp-not-ready").join(pod_uid);
        assert!(
            !ack.exists(),
            "stale cleanup proof must not authorize an ack for a live pod with failed enrollment"
        );

        let mut capture_config = CaptureConfig::explicit(15006, 15001);
        capture_config.udp_capture_enabled = true;
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config,
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Fail,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: Some(registry.path().to_path_buf()),
        };
        handle_pod_removed(
            &mut MockEbpfBackend::default(),
            &pod_states,
            &config,
            &NodeAgentMetrics::default(),
            pod_uid,
        );
        assert!(
            !has_failed_pod_enrollment_attempt(&state_key),
            "pod removal must forget the failed enrollment attempt"
        );

        reconcile_removed_udp_close_acknowledgements(registry.path(), &pod_states, true);
        assert!(
            ack.is_file(),
            "the responder must acknowledge the durable request once the pod is genuinely removed"
        );
    }

    #[test]
    fn pod_ip_retry_waits_for_pending_detach_before_udp_handoff() {
        let registry = tempfile::tempdir().unwrap();
        let mut capture_config = CaptureConfig::explicit(15006, 15001);
        capture_config.udp_capture_enabled = true;
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config,
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Fail,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: Some(registry.path().to_path_buf()),
        };
        let pod_states = DashMap::new();
        let state_key = pod_state_key(&pod_states, "pod-udp");
        let ip = std::net::Ipv4Addr::new(10, 0, 0, 13);
        let metrics = NodeAgentMetrics::default();
        let mut backend = MockEbpfBackend::default();
        backend
            .update_pod_ip(ip, &PodInfo::for_capture(15001, true, true))
            .unwrap();
        remember_capture_failure(
            &state_key,
            CaptureFailureOp::PodIpRemove(std::net::IpAddr::from(ip)),
        );
        assert!(!record_removed_pod_detach_result(
            &state_key,
            "pod-udp",
            Err("injected detach failure".to_string()),
            &metrics,
        ));

        retry_pending_pod_ip_removals(&mut backend, &pod_states, &config, &metrics);

        assert!(has_pending_removal_blocking_failure(&state_key));
        assert!(
            !registry
                .path()
                .join(".udp-gate-cleaned")
                .join("pod-udp")
                .exists(),
            "pod-IP recovery must not mint proof while detach remains pending"
        );
        assert_eq!(
            metrics.snapshot().capture_state,
            NODE_AGENT_CAPTURE_STATE_PARTIALLY_ATTACHED,
            "a pending detach must keep the node honestly degraded"
        );

        retry_pending_pod_detaches(&mut backend, &pod_states, &config, &metrics);

        assert!(!has_pending_removal_blocking_failure(&state_key));
        assert_eq!(backend.detached_pods, vec!["pod-udp"]);
        assert!(
            registry
                .path()
                .join(".udp-gate-cleaned")
                .join("pod-udp")
                .is_file()
        );
        assert!(
            registry
                .path()
                .join(".udp-not-ready")
                .join("pod-udp")
                .is_file()
        );
        assert_eq!(
            metrics.snapshot().capture_state,
            NODE_AGENT_CAPTURE_STATE_READY
        );
    }

    #[test]
    fn removed_pod_close_request_republishes_ack_after_verified_cleanup() {
        for udp_capture_enabled in [true, false] {
            let registry = tempfile::tempdir().unwrap();
            let mut capture_config = CaptureConfig::explicit(15006, 15001);
            capture_config.udp_capture_enabled = udp_capture_enabled;
            let config = NodeAgentConfig {
                node_name: "test-node".to_string(),
                capture_config,
                cgroup_root: "/nonexistent".to_string(),
                bpf_fs_path: "/nonexistent".to_string(),
                fallback_mode: FallbackMode::Fail,
                excluded_namespaces: HashSet::new(),
                capture_contract: CaptureContract::local_pod_defaults(),
                trust_domain: "cluster.local".to_string(),
                node_waypoint_pod_registry_dir: Some(registry.path().to_path_buf()),
            };
            let ip = std::net::Ipv4Addr::new(10, 0, 0, 12);
            let pod_states = DashMap::new();
            pod_states.insert(
                "pod-udp".to_string(),
                PodAttachmentState {
                    pod_uid: "pod-udp".to_string(),
                    pod_name: "pod-udp".to_string(),
                    namespace: "default".to_string(),
                    pod_ip: Some(ip),
                    pod_ip6: None,
                    cgroup_path: Some("/cg/udp".to_string()),
                    veth_iface: Some("veth-udp".to_string()),
                    attached: true,
                    include_ports_cgroup_ids: Vec::new(),
                    include_ports_policy: None,
                    workload_identity_cgroup_ids: Vec::new(),
                    node_probe_ports: Vec::new(),
                    inbound_redirect_ports: Vec::new(),
                },
            );
            let mut backend = MockEbpfBackend::default();
            backend
                .update_pod_ip(ip, &PodInfo::for_capture(15001, true, true))
                .unwrap();
            let metrics = NodeAgentMetrics::default();

            handle_pod_removed(&mut backend, &pod_states, &config, &metrics, "pod-udp");

            let ack = registry.path().join(".udp-not-ready").join("pod-udp");
            assert!(
                ack.is_file(),
                "verified removal must publish an ack (udp_capture_enabled={udp_capture_enabled})"
            );
            assert!(
                registry
                    .path()
                    .join(".udp-gate-cleaned")
                    .join("pod-udp")
                    .is_file(),
                "verified removal must persist proof (udp_capture_enabled={udp_capture_enabled})"
            );
            std::fs::remove_file(&ack).unwrap();
            let required_dir = registry.path().join(".udp-ack-required");
            std::fs::create_dir_all(&required_dir).unwrap();
            std::fs::write(required_dir.join("pod-udp"), b"").unwrap();

            reconcile_udp_capture_readiness(
                &mut backend,
                &pod_states,
                &config,
                &metrics,
                &mut HashSet::new(),
            );

            assert!(
                ack.is_file(),
                "the producer's fresh request must receive a replacement ack after verified removal (udp_capture_enabled={udp_capture_enabled})"
            );
        }
    }

    #[test]
    fn restart_recovers_removed_pod_ack_from_durable_cleaned_gate_proof() {
        let registry = tempfile::tempdir().unwrap();
        let required_dir = registry.path().join(".udp-ack-required");
        std::fs::create_dir_all(&required_dir).unwrap();
        std::fs::write(required_dir.join("pod-gone"), b"").unwrap();
        assert!(write_udp_gate_cleaned_proof(registry.path(), "pod-gone"));
        let pod_states = DashMap::new();

        reconcile_removed_udp_close_acknowledgements(registry.path(), &pod_states, true);
        for marker_dir in [".udp-gate-cleaned", ".udp-ack-required", ".udp-not-ready"] {
            reap_orphaned_udp_handshake_markers_older_than(
                registry.path(),
                marker_dir,
                &pod_states,
                true,
                UDP_HANDSHAKE_ORPHAN_GRACE,
            );
        }

        assert!(
            registry
                .path()
                .join(".udp-not-ready")
                .join("pod-gone")
                .is_file(),
            "a restarted node-agent must answer the durable request from its verified cleanup proof"
        );
        assert!(
            required_dir.join("pod-gone").is_file()
                && registry
                    .path()
                    .join(".udp-gate-cleaned")
                    .join("pod-gone")
                    .is_file(),
            "the verified handoff must survive reaping below its restart-recovery retention"
        );

        // A zero base age injects an already-expired verified retention without
        // sleeping or mutating filesystem timestamps.
        for marker_dir in [".udp-gate-cleaned", ".udp-ack-required", ".udp-not-ready"] {
            reap_orphaned_udp_handshake_markers_older_than(
                registry.path(),
                marker_dir,
                &pod_states,
                true,
                std::time::Duration::ZERO,
            );
        }
        assert!(
            !registry
                .path()
                .join(".udp-not-ready")
                .join("pod-gone")
                .exists()
                && !required_dir.join("pod-gone").exists()
                && !registry
                    .path()
                    .join(".udp-gate-cleaned")
                    .join("pod-gone")
                    .exists(),
            "the verified handoff must be reaped after its bounded retention expires"
        );
    }

    #[test]
    fn existing_removed_pod_ack_is_not_rewritten() {
        let registry = tempfile::tempdir().unwrap();
        let required_dir = registry.path().join(".udp-ack-required");
        let ack_dir = registry.path().join(".udp-not-ready");
        std::fs::create_dir_all(&required_dir).unwrap();
        std::fs::create_dir_all(&ack_dir).unwrap();
        std::fs::write(required_dir.join("pod-gone"), b"").unwrap();
        assert!(write_udp_gate_cleaned_proof(registry.path(), "pod-gone"));
        let ack = ack_dir.join("pod-gone");
        std::fs::write(&ack, b"").unwrap();
        let modified_before = std::fs::metadata(&ack).unwrap().modified().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));

        reconcile_removed_udp_close_acknowledgements(registry.path(), &DashMap::new(), true);

        assert_eq!(
            std::fs::metadata(&ack).unwrap().modified().unwrap(),
            modified_before,
            "an existing ack must not consume responder budget or churn its mtime"
        );
    }

    #[test]
    fn verified_udp_handoff_drains_request_and_proof_before_ack_grace() {
        let registry = tempfile::tempdir().unwrap();
        let required = registry.path().join(".udp-ack-required").join("pod-gone");
        let ack = registry.path().join(".udp-not-ready").join("pod-gone");
        std::fs::create_dir_all(required.parent().unwrap()).unwrap();
        std::fs::create_dir_all(ack.parent().unwrap()).unwrap();
        std::fs::write(&required, b"").unwrap();
        std::fs::write(&ack, b"").unwrap();
        assert!(write_udp_gate_cleaned_proof(registry.path(), "pod-gone"));
        let pod_states = DashMap::new();

        for marker_dir in [".udp-gate-cleaned", ".udp-ack-required"] {
            reap_orphaned_udp_handshake_markers_older_than(
                registry.path(),
                marker_dir,
                &pod_states,
                true,
                std::time::Duration::ZERO,
            );
        }

        assert!(!required.exists());
        assert!(
            !registry
                .path()
                .join(".udp-gate-cleaned")
                .join("pod-gone")
                .exists()
        );
        reap_orphaned_udp_handshake_markers_older_than(
            registry.path(),
            ".udp-not-ready",
            &pod_states,
            true,
            UDP_HANDSHAKE_ORPHAN_GRACE,
        );
        assert!(
            ack.exists(),
            "the TTL transition must refresh the ack for one final unverified grace"
        );

        reap_orphaned_udp_handshake_markers_older_than(
            registry.path(),
            ".udp-not-ready",
            &pod_states,
            true,
            std::time::Duration::ZERO,
        );
        assert!(!ack.exists(), "the final ack grace must still converge");
    }

    #[test]
    fn unsynced_pod_preserves_udp_ack_requirement() {
        let registry = tempfile::tempdir().unwrap();
        let required_dir = registry.path().join(".udp-ack-required");
        std::fs::create_dir_all(&required_dir).unwrap();
        std::fs::write(required_dir.join("pod-unknown"), b"").unwrap();
        let pod_states = DashMap::new();

        reap_orphaned_udp_handshake_markers_older_than(
            registry.path(),
            ".udp-ack-required",
            &pod_states,
            false,
            std::time::Duration::ZERO,
        );

        assert!(
            required_dir.join("pod-unknown").exists(),
            "an un-synced pod is uncertain, so its durable ack requirement must survive"
        );
    }

    #[test]
    fn reconcile_reaps_orphaned_udp_not_ready_acks() {
        // A pod that enrolled and then left the node leaves a `.udp-not-ready/<uid>`
        // ack that no reconcile revisits; without reaping these accumulate one inode
        // per pod ever seen. A fresh ack must survive the normal reconcile grace so
        // the proxy's slower registry poll can consume it; the age-qualified sweep
        // then drops departed UIDs while preserving still-present pods.
        let registry = tempfile::tempdir().unwrap();
        let mut capture_config = CaptureConfig::explicit(15006, 15001);
        capture_config.udp_capture_enabled = true;
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config,
            cgroup_root: "/sys/fs/cgroup".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Fail,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: Some(registry.path().to_path_buf()),
        };
        let ack_dir = registry.path().join(".udp-not-ready");
        std::fs::create_dir_all(&ack_dir).unwrap();
        // Ack for a live, still-tracked pod (must survive) and for two departed pods.
        std::fs::write(ack_dir.join("pod-live"), b"").unwrap();
        std::fs::write(ack_dir.join("pod-gone-1"), b"").unwrap();
        std::fs::write(ack_dir.join("pod-gone-2"), b"").unwrap();
        let required_dir = registry.path().join(".udp-ack-required");
        std::fs::create_dir_all(&required_dir).unwrap();
        std::fs::write(required_dir.join("pod-gone-1"), b"").unwrap();

        let ip = std::net::Ipv4Addr::new(10, 0, 0, 7);
        let pod_states = DashMap::new();
        pod_states.insert(
            "pod-live".to_string(),
            PodAttachmentState {
                pod_uid: "pod-live".to_string(),
                pod_name: "pod-live".to_string(),
                namespace: "default".to_string(),
                pod_ip: Some(ip),
                pod_ip6: None,
                cgroup_path: Some("/cg/live".to_string()),
                veth_iface: Some("veth-live".to_string()),
                attached: true,
                include_ports_cgroup_ids: Vec::new(),
                include_ports_policy: None,
                workload_identity_cgroup_ids: Vec::new(),
                node_probe_ports: Vec::new(),
                inbound_redirect_ports: Vec::new(),
            },
        );
        let mut backend = MockEbpfBackend::default();
        backend
            .update_pod_ip(ip, &pod_map_info(&config, false))
            .unwrap();
        let mut ready_uids = HashSet::new();
        let metrics = NodeAgentMetrics::default();

        reconcile_udp_capture_readiness(
            &mut backend,
            &pod_states,
            &config,
            &metrics,
            &mut ready_uids,
        );

        assert!(
            ack_dir.join("pod-live").exists(),
            "ack for a still-tracked pod must be preserved"
        );
        assert!(
            ack_dir.join("pod-gone-1").exists() && ack_dir.join("pod-gone-2").exists(),
            "fresh pod-removal acks must survive long enough for the proxy poll"
        );

        reap_orphaned_udp_handshake_markers_older_than(
            registry.path(),
            ".udp-not-ready",
            &pod_states,
            true,
            std::time::Duration::ZERO,
        );
        assert!(
            !ack_dir.join("pod-gone-1").exists(),
            "orphaned ack for a departed pod must be reaped"
        );
        assert!(
            !ack_dir.join("pod-gone-2").exists(),
            "orphaned ack for a departed pod must be reaped"
        );
        reap_orphaned_udp_handshake_markers_older_than(
            registry.path(),
            ".udp-ack-required",
            &pod_states,
            true,
            std::time::Duration::ZERO,
        );
        assert!(
            !required_dir.join("pod-gone-1").exists(),
            "orphaned durable ack requirement must be reaped"
        );
    }

    #[cfg(unix)]
    #[test]
    fn node_waypoint_disabled_outbound_skips_connect_redirect() {
        // FERRUM_MESH_OUTBOUND_LISTEN_ADDR port 0 disables outbound capture: the
        // node-agent must NOT attach connect4/connect6 (egress would otherwise be
        // rewritten to a dead loopback port), but inbound getpeername still attaches.
        let _veth_guard = crate::ebpf::veth::tests::TestOverrideGuard::new("veth_test");
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let cgroup_root = tempfile::tempdir().unwrap();
        let pod_uid = "pod-uid-noout";
        std::fs::create_dir_all(cgroup_root.path().join(format!("kubepods/pod{pod_uid}"))).unwrap();
        let mut capture_config = CaptureConfig::explicit(15006, 15001);
        capture_config.outbound_capture_enabled = false;
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config,
            cgroup_root: cgroup_root.path().to_string_lossy().to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let event = PodEvent {
            pod_uid,
            pod_name: "test-pod",
            namespace: "default",
            service_account: None,
            labels: &labels,
            annotations: &HashMap::new(),
            pod_ip_str: Some("10.0.0.5"),
            pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.5")),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-mock"),
            host_network: false,
        };

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        let attached: Vec<&str> = backend
            .cgroup_attachments
            .iter()
            .map(|(_, p)| p.as_str())
            .collect();
        assert!(
            !attached.contains(&"ferrum_connect4") && !attached.contains(&"ferrum_connect6"),
            "outbound redirect must not attach when outbound capture is disabled, got {attached:?}"
        );
        assert!(
            !attached.contains(&"ferrum_bind4") && !attached.contains(&"ferrum_bind6"),
            "with no redirect there is no capture port to keep free, got {attached:?}"
        );
        assert!(
            attached.contains(&"ferrum_getpeername4"),
            "inbound capture still attaches when outbound is disabled, got {attached:?}"
        );
    }

    fn iptables_fallback_test_config() -> NodeAgentConfig {
        NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/sys/fs/cgroup".to_string(),
            bpf_fs_path: "/sys/fs/bpf".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        }
    }

    /// Issue #7851: the node-agent runs `hostNetwork: true`, so the old
    /// iptables fallback put the pod-netns TCP capture chains in the HOST
    /// netns and redirected every host connection to ports nothing there
    /// serves. The deprecated mode must now refuse startup like `fail`.
    #[tokio::test]
    async fn handle_fallback_iptables_refuses_like_fail() {
        let config = iptables_fallback_test_config();
        let probe = kernel_probe::KernelProbeResult {
            kernel_release: "4.19.0".to_string(),
            meets_version_requirement: false,
            cgroup_v2_available: false,
            bpf_fs_available: false,
        };
        let metrics = NodeAgentMetrics::default();

        let error = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            handle_fallback(&config, &probe, &metrics),
        )
        .await
        .expect("handle_fallback should complete within timeout")
        .expect_err("iptables fallback must refuse startup");
        assert!(
            error
                .to_string()
                .contains("FERRUM_NODE_AGENT_FALLBACK_MODE=iptables no longer installs"),
            "{error}"
        );
        assert_eq!(
            metrics.snapshot().topology_degraded_reason,
            Some("kernel_too_old"),
            "kernel-version failure should set the degraded gauge"
        );
        assert_eq!(
            metrics.snapshot().capture_state,
            NODE_AGENT_CAPTURE_STATE_UNAVAILABLE,
            "a refused fallback is unavailable, never node-global fallback"
        );
    }

    /// The stale-rule removal installs nothing, removes the TCP nat jumps
    /// first under every iptables backend, and only then the chains.
    #[tokio::test]
    async fn stale_fallback_host_rule_removal_only_deletes() {
        let mut executed = Vec::<(&'static str, Vec<String>)>::new();
        remove_stale_fallback_host_rules(&mut |commands: Vec<String>, phase: &'static str| {
            executed.push((phase, commands));
            std::future::ready(Ok::<(), anyhow::Error>(()))
        })
        .await;

        let phases: Vec<&str> = executed.iter().map(|(phase, _)| *phase).collect();
        assert_eq!(
            phases,
            vec!["stale TCP rule cleanup", "stale UDP rule cleanup"],
            "the TCP nat jumps that cut a node off are removed first, in their own batch"
        );
        for (_, commands) in executed.iter() {
            for command in commands {
                for installing in [" -A ", " -I ", " -N ", "REDIRECT", "TPROXY", "ip rule add"] {
                    assert!(
                        !command.contains(installing),
                        "the removal must never install host capture state, got {command}"
                    );
                }
            }
        }
        let tcp_cleanup = &executed[0].1;
        assert_eq!(
            tcp_cleanup.first().map(String::as_str),
            Some(stale_fallback_jumps_removal_script()),
            "the TCP batch opens with the all-backend jump removal and verification: \
             {tcp_cleanup:?}"
        );
        // Every backend of both address families: the script walks each
        // family's default tool and its `-legacy` / `-nft` variants.
        let script = stale_fallback_jumps_removal_script();
        for needle in [
            "for family in iptables ip6tables",
            r#"for tool in "$family" "$family-legacy" "$family-nft""#,
        ] {
            assert!(
                script.contains(needle),
                "jumps installed under every iptables backend must be removed too: {needle}"
            );
        }
        for stale_jump in [
            "-D OUTPUT -p tcp -j FERRUM_MESH_OUTBOUND",
            "-D PREROUTING -p tcp -j FERRUM_MESH_INBOUND",
        ] {
            assert!(
                tcp_cleanup.iter().any(|cmd| cmd.contains(stale_jump)),
                "stale host jump {stale_jump} must be removed: {tcp_cleanup:?}"
            );
        }
    }

    #[test]
    fn stale_fallback_host_rule_removal_failures_only_warn() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut phases = Vec::<&'static str>::new();

        let ((), logs) = crate::modes::tests::capture_logs(|| {
            runtime.block_on(remove_stale_fallback_host_rules(
                &mut |_commands: Vec<String>, phase: &'static str| {
                    phases.push(phase);
                    std::future::ready(Err(anyhow::anyhow!("cleanup failed")))
                },
            ))
        });

        assert_eq!(
            phases,
            // A failed TCP batch must not skip the UDP batch, or vice versa.
            vec!["stale TCP rule cleanup", "stale UDP rule cleanup"]
        );
        assert!(
            logs.contains("Failed to remove stale Ferrum host iptables capture rules"),
            "{logs}"
        );
        assert!(!logs.contains("injector NodeSelector"), "{logs}");
    }

    #[test]
    fn cleanup_commands_try_ipv6_teardown_when_ip6tables_disabled() {
        let commands = cleanup_commands_for_plan(true);

        assert!(
            commands.iter().any(|cmd| cmd.contains("ip6tables")),
            "cleanup should remove stale IPv6 chains even when current config disables IPv6 capture"
        );
        assert!(
            commands
                .iter()
                .any(|cmd| cmd.contains("ip6tables -t nat -w 5 -L")),
            "disabled-mode IPv6 cleanup should remain best-effort behind the auto nat probe"
        );
    }

    #[test]
    fn cleanup_commands_wrap_required_ipv6_teardown_best_effort() {
        let commands = cleanup_commands_for_plan(true);

        assert!(
            commands
                .iter()
                .any(|cmd| cmd.contains("ip6tables -t nat -w 5 -L")),
            "required-mode cleanup should still probe ip6tables instead of emitting noisy bare commands"
        );
        assert!(
            commands
                .iter()
                .any(|cmd| cmd.contains("ip6tables not found; skipping IPv6 mesh capture rules")),
            "required-mode cleanup should remain best-effort when ip6tables is absent"
        );
    }

    #[test]
    fn udp_teardown_emits_v6_ip_routing_unconditionally_not_ip6tables_gated() {
        // codex r3: the raw `ip -6 rule/route del` UDP routing teardown must be
        // emitted UNCONDITIONALLY (NOT wrapped in the `ip6tables` availability
        // probe) — `ip -6` can remove the fwmark rule + local route even when
        // `ip6tables` is missing, so gating it would leak routing state and keep
        // marked UDP diverting after shutdown. The fallback's shutdown cleanup
        // carries no UDP state (#7254); the pre-setup teardown owns it.
        let commands = udp_pre_setup_teardown_commands(true);

        // The v6 `ip -6 rule del`/`ip -6 route del` must appear as standalone
        // commands, NOT embedded inside an `if command -v ip6tables` wrapper.
        let v6_rule_del = commands
            .iter()
            .find(|cmd| cmd.contains("ip -6 rule del") && cmd.contains("lookup 33133"))
            .expect("v6 ip rule del must be present");
        assert!(
            !v6_rule_del.contains("ip6tables"),
            "v6 `ip -6 rule del` must not be wrapped in the ip6tables probe: {v6_rule_del}"
        );
        let v6_route_del = commands
            .iter()
            .find(|cmd| cmd.contains("ip -6 route del local ::/0 dev lo"))
            .expect("v6 ip route del must be present");
        assert!(
            !v6_route_del.contains("ip6tables"),
            "v6 `ip -6 route del` must not be wrapped in the ip6tables probe: {v6_route_del}"
        );
        // The IPv6 mangle-CHAIN teardown stays ip6tables-guarded (table ops).
        assert!(
            commands.iter().any(|cmd| cmd.contains("ip6tables")
                && cmd.contains("FERRUM_MESH_UDP")
                && cmd.contains("command -v ip6tables")),
            "v6 mangle-chain teardown should remain behind the ip6tables probe: {commands:?}"
        );
        // The IPv4 routing teardown is also emitted unconditionally (raw `ip`).
        assert!(
            commands.iter().any(|cmd| cmd.contains("ip rule del")
                && cmd.contains("lookup 33133")
                && !cmd.contains("ip6tables")),
            "v4 `ip rule del` routing teardown must be unconditional: {commands:?}"
        );
    }

    #[test]
    fn udp_pre_setup_teardown_is_unconditional_udp_only_and_v6_safe() {
        // codex r4 (finding #3): the node-agent runs a pre-setup UDP teardown
        // UNCONDITIONALLY (no `udp_capture_enabled` flag) so a prior
        // UDP-enabled-then-crashed run is cleaned even when the current config sets
        // `FERRUM_MESH_CAPTURE_UDP_ENABLED=false`. It must tear down ONLY the exact
        // Ferrum-owned UDP state (never the TCP nat chains) and keep the codex-r3
        // v6 discipline (raw `ip -6` routing unconditional; ip6tables-table guarded).
        let commands = udp_pre_setup_teardown_commands(true);

        // UDP mangle chains are torn down.
        assert!(
            commands
                .iter()
                .any(|c| c.contains("-t mangle") && c.contains("-X FERRUM_MESH_UDP_OUTBOUND")),
            "pre-setup teardown must delete the UDP mangle chains: {commands:?}"
        );
        // The fwmark rule is deleted by stable priority (mark-independent).
        assert!(
            commands.iter().any(|c| c.contains("ip rule del")
                && c.contains("priority 100")
                && c.contains("lookup 33133")
                && !c.contains("fwmark")
                && !c.contains("ip -6")),
            "pre-setup teardown must delete the v4 fwmark rule by priority: {commands:?}"
        );
        // It must NOT touch the TCP nat chains (those are rebuilt by setup).
        assert!(
            !commands
                .iter()
                .any(|c| c.contains("FERRUM_MESH_INBOUND") || c.contains("FERRUM_MESH_OUTBOUND")),
            "pre-setup UDP teardown must not touch the TCP nat chains: {commands:?}"
        );
        // The raw `ip -6` routing teardown is emitted unconditionally (codex r3).
        assert!(
            commands.iter().any(|c| c.contains("ip -6 rule del")
                && c.contains("lookup 33133")
                && !c.contains("ip6tables")),
            "pre-setup teardown must emit unconditional v6 `ip -6 rule del`: {commands:?}"
        );
        // The v6 mangle-chain teardown stays behind the ip6tables probe.
        assert!(
            commands.iter().any(|c| c.contains("ip6tables")
                && c.contains("FERRUM_MESH_UDP")
                && c.contains("command -v ip6tables")),
            "v6 mangle-chain teardown must stay ip6tables-guarded: {commands:?}"
        );
    }

    #[test]
    fn handle_pod_added_enrolls_matching_pod() {
        // PR #934 (commit 65606d87) requires the inbound tc attach to
        // succeed before enrollment is accepted; that means the pod veth
        // must resolve. This event supplies `veth_iface_override`; the
        // test-only resolver seam (`crate::ebpf::veth::tests::TestOverrideGuard`)
        // additionally covers any path that re-resolves without it. The guard
        // is RAII-scoped — it restores the previous override on drop so
        // sibling tests stay isolated.
        let _veth_guard = crate::ebpf::veth::tests::TestOverrideGuard::new("veth_test");
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let state_key = pod_state_key(&pod_states, "pod-uid-1");
        remember_capture_failure(&state_key, CaptureFailureOp::PodDetach);
        metrics.set_capture_state(NODE_AGENT_CAPTURE_STATE_PARTIALLY_ATTACHED);
        let cgroup_root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(cgroup_root.path().join("kubepods/podpod-uid-1")).unwrap();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: cgroup_root.path().to_string_lossy().to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let annotations =
            annotations_with(&[("traffic.sidecar.istio.io/includeOutboundPorts", "8080")]);
        let event = PodEvent {
            pod_uid: "pod-uid-1",
            pod_name: "test-pod",
            namespace: "default",
            service_account: None,
            labels: &labels,
            annotations: &annotations,
            pod_ip_str: Some("10.0.0.5"),
            pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.5")),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-mock"),
            host_network: false,
        };

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        assert!(pod_states.contains_key("pod-uid-1"));
        assert_eq!(backend.cgroup_attachments.len(), 6);
        assert!(
            backend
                .pod_ips
                .contains_key(&std::net::Ipv4Addr::new(10, 0, 0, 5))
        );
        assert_eq!(metrics.pods_enrolled.load(Ordering::Relaxed), 1);
        assert!(!has_pending_removal_blocking_failure(&state_key));
        assert_eq!(
            metrics.snapshot().capture_state,
            NODE_AGENT_CAPTURE_STATE_READY,
            "successful same-UID re-enrollment must supersede a stale detach blocker"
        );
    }

    #[test]
    fn handle_pod_added_refuses_pod_without_dedicated_host_route() {
        // A pod's own sysfs view is controlled by the workload, so it never
        // names the attachment device. Only a dedicated host route keyed by
        // the pod address may, so a pod with no such route is refused and
        // nothing attaches to a shared CNI device in its place. No
        // `TestOverrideGuard` is pinned, so this exercises the production
        // resolver against the test host's own route tables, which carry no
        // route to the documentation address.
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let cgroup_root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(cgroup_root.path().join("kubepods/podpod-no-route")).unwrap();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: cgroup_root.path().to_string_lossy().to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let annotations = HashMap::new();
        let event = PodEvent {
            pod_uid: "pod-no-route",
            pod_name: "no-route-pod",
            namespace: "default",
            service_account: None,
            labels: &labels,
            annotations: &annotations,
            pod_ip_str: Some("203.0.113.77"),
            pod_source_ips: PodSourceIps::from_primary_str(Some("203.0.113.77")),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: None,
            host_network: false,
        };

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        let state_key = pod_state_key(&pod_states, event.pod_uid);
        assert!(
            backend.tc_attachments.is_empty(),
            "no tc program may attach without a dedicated host route"
        );
        assert!(!pod_states.contains_key(event.pod_uid));
        assert_eq!(metrics.pods_enrolled.load(Ordering::Relaxed), 0);
        assert!(FAILED_POD_ENROLLMENT_ATTEMPTS.contains_key(&state_key));
        forget_failed_pod_enrollment(&state_key);
    }

    #[test]
    fn handle_pod_added_closes_udp_guard_before_registry_publication() {
        for udp_capture_enabled in [true, false] {
            let mut backend = MockEbpfBackend::default();
            backend.load_programs().unwrap();
            let pod_states = DashMap::new();
            let metrics = NodeAgentMetrics::default();
            let cgroup_root = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(cgroup_root.path().join("kubepods/podpod-udp")).unwrap();
            let registry = tempfile::tempdir().unwrap();
            let ready_dir = registry.path().join(".udp-ready");
            let proof_dir = registry.path().join(".udp-gate-cleaned");
            std::fs::create_dir_all(&ready_dir).unwrap();
            std::fs::create_dir_all(&proof_dir).unwrap();
            std::fs::write(ready_dir.join("pod-udp"), b"stale").unwrap();
            std::fs::write(proof_dir.join("pod-udp"), b"stale").unwrap();
            let mut capture_config = CaptureConfig::explicit(15006, 15001);
            capture_config.udp_capture_enabled = udp_capture_enabled;
            let config = NodeAgentConfig {
                node_name: "test-node".to_string(),
                capture_config,
                cgroup_root: cgroup_root.path().to_string_lossy().to_string(),
                bpf_fs_path: "/nonexistent".to_string(),
                fallback_mode: FallbackMode::Fail,
                excluded_namespaces: HashSet::new(),
                capture_contract: CaptureContract::local_pod_defaults(),
                trust_domain: "cluster.local".to_string(),
                node_waypoint_pod_registry_dir: Some(registry.path().to_path_buf()),
            };
            let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
            let annotations = HashMap::new();
            let event = PodEvent {
                pod_uid: "pod-udp",
                pod_name: "pod-udp",
                namespace: "default",
                service_account: None,
                labels: &labels,
                annotations: &annotations,
                pod_ip_str: Some("10.0.0.9"),
                pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.9")),
                node_probe_ports: Vec::new(),
                inbound_redirect_ports: Vec::new(),
                veth_iface_override: Some("veth-udp"),
                host_network: false,
            };

            handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

            assert!(registry.path().join("pod-udp").is_file());
            assert!(
                !ready_dir.join("pod-udp").exists(),
                "stale readiness must be cleared before re-enrollment (udp_capture_enabled={udp_capture_enabled})"
            );
            assert!(
                !proof_dir.join("pod-udp").exists(),
                "stale cleanup proof must be cleared before re-enrollment (udp_capture_enabled={udp_capture_enabled})"
            );
            let info = &backend.pod_ips[&"10.0.0.9".parse().unwrap()];
            assert_eq!(
                info.capture_flags & ferrum_ebpf_common::POD_CAPTURE_FLAG_UDP_ENABLED != 0,
                udp_capture_enabled
            );
            assert!(info.capture_flags & ferrum_ebpf_common::POD_CAPTURE_FLAG_UDP_READY == 0);
        }
    }

    #[test]
    fn handle_pod_added_retries_when_stale_udp_ready_marker_cannot_be_removed() {
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let cgroup_root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(cgroup_root.path().join("kubepods/podpod-udp-delete-fail"))
            .unwrap();
        let registry = tempfile::tempdir().unwrap();
        let marker = registry
            .path()
            .join(".udp-ready")
            .join("pod-udp-delete-fail");
        std::fs::create_dir_all(&marker).unwrap();
        let mut capture_config = CaptureConfig::explicit(15006, 15001);
        capture_config.udp_capture_enabled = true;
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config,
            cgroup_root: cgroup_root.path().to_string_lossy().to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Fail,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: Some(registry.path().to_path_buf()),
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let annotations = HashMap::new();
        let event = PodEvent {
            pod_uid: "pod-udp-delete-fail",
            pod_name: "pod-udp-delete-fail",
            namespace: "default",
            service_account: None,
            labels: &labels,
            annotations: &annotations,
            pod_ip_str: Some("10.0.0.10"),
            pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.10")),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-udp"),
            host_network: false,
        };

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        let state_key = pod_state_key(&pod_states, event.pod_uid);
        assert!(FAILED_POD_ENROLLMENT_ATTEMPTS.contains_key(&state_key));
        assert!(!pod_states.contains_key(event.pod_uid));
        assert!(!registry.path().join(event.pod_uid).exists());
        forget_failed_pod_enrollment(&state_key);
    }

    #[test]
    fn handle_pod_added_uses_status_pod_ips_ipv4_when_primary_is_ipv6() {
        let _veth_guard = crate::ebpf::veth::tests::TestOverrideGuard::new("veth_test");
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let cgroup_root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(cgroup_root.path().join("kubepods/podpod-uid-v6-primary")).unwrap();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: cgroup_root.path().to_string_lossy().to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let annotations = HashMap::new();
        let event = PodEvent {
            pod_uid: "pod-uid-v6-primary",
            pod_name: "test-pod",
            namespace: "default",
            service_account: None,
            labels: &labels,
            annotations: &annotations,
            pod_ip_str: Some("fd00::5"),
            pod_source_ips: PodSourceIps {
                ipv4: Some("10.0.0.5".parse().unwrap()),
                ipv6: Some("fd00::5".parse().unwrap()),
            },
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-mock"),
            host_network: false,
        };

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        let ipv4 = std::net::Ipv4Addr::new(10, 0, 0, 5);
        let ipv6 = "fd00::5".parse().unwrap();
        assert_eq!(
            pod_states.get("pod-uid-v6-primary").unwrap().pod_ip,
            Some(ipv4)
        );
        assert_eq!(
            pod_states.get("pod-uid-v6-primary").unwrap().pod_ip6,
            Some(ipv6)
        );
        assert!(
            backend.pod_ips.contains_key(&ipv4),
            "IPv4 FERRUM_POD_IPS map entry should use status.podIPs when status.podIP is IPv6"
        );
        assert!(
            backend.pod_ips6.contains_key(&ipv6),
            "IPv6 FERRUM_POD_IPS6 map entry should be enrolled for dual-stack pods"
        );
    }

    #[cfg(unix)]
    #[test]
    fn handle_pod_added_node_waypoint_missing_family_source_reports_degraded() {
        // Dual-stack regression: with only an IPv4 node source IP configured,
        // enrolling a pod that also has an IPv6 address must surface the missing
        // IPv6 node source (whose inbound relay dial the source-bound guard would
        // drop) as degraded instead of reporting healthy.
        let _veth_guard = crate::ebpf::veth::tests::TestOverrideGuard::new("veth_test");
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        // Trust an IPv4 node source IP only; leave IPv6 unconfigured.
        backend
            .update_node_ip("192.0.2.10".parse().unwrap())
            .unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let cgroup_root = tempfile::tempdir().unwrap();
        let pod_uid = "pod-uid-dualstack";
        std::fs::create_dir_all(cgroup_root.path().join(format!("kubepods/pod{pod_uid}"))).unwrap();
        let registry = tempfile::tempdir().unwrap();
        let mut config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: cgroup_root.path().to_string_lossy().to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: Some(registry.path().to_path_buf()),
        };
        config.capture_contract.proxy_mode = NodeAgentProxyMode::NodeWaypoint;
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let annotations =
            annotations_with(&[("traffic.sidecar.istio.io/includeOutboundPorts", "8080")]);
        let pod_source_ips = PodSourceIps {
            ipv4: Some("10.0.0.5".parse().unwrap()),
            ipv6: Some("fd00::5".parse().unwrap()),
        };
        let event = PodEvent {
            pod_uid,
            pod_name: "test-pod",
            namespace: "default",
            service_account: None,
            labels: &labels,
            annotations: &annotations,
            pod_ip_str: Some("10.0.0.5"),
            pod_source_ips,
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-mock"),
            host_network: false,
        };

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        // The pod still enrolls (the guard stays active for the configured
        // family), but the missing IPv6 source is surfaced as degraded.
        assert!(pod_states.contains_key(pod_uid), "pod still enrolls");
        assert_eq!(
            metrics.snapshot().topology_degraded_reason,
            Some("node_waypoint_node_source_ipv6_missing"),
            "a dual-stack pod with no IPv6 node source must report the IPv6 gap as degraded"
        );
    }

    #[cfg(unix)]
    #[test]
    fn node_waypoint_attaches_redirects_at_enrollment() {
        // In-netns NodeWaypoint mode still publishes the pod registry for the
        // proxy listener, but cgroup enforcement must be active before enrollment
        // returns. Delaying connect4 creates a startup egress bypass; attaching
        // it immediately is fail-closed until the pod-loopback listener is ready.
        let _veth_guard = crate::ebpf::veth::tests::TestOverrideGuard::new("veth_test");
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let cgroup_root = tempfile::tempdir().unwrap();
        let pod_uid = "pod-uid-enforce";
        std::fs::create_dir_all(cgroup_root.path().join(format!("kubepods/pod{pod_uid}"))).unwrap();
        let registry = tempfile::tempdir().unwrap();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: cgroup_root.path().to_string_lossy().to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: Some(registry.path().to_path_buf()),
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let annotations =
            annotations_with(&[("traffic.sidecar.istio.io/includeOutboundPorts", "8080")]);
        let pod_source_ips = PodSourceIps {
            ipv4: Some("10.0.0.5".parse().unwrap()),
            ipv6: Some("fd00::5".parse().unwrap()),
        };
        let event = PodEvent {
            pod_uid,
            pod_name: "test-pod",
            namespace: "default",
            service_account: None,
            labels: &labels,
            annotations: &annotations,
            pod_ip_str: Some("10.0.0.5"),
            pod_source_ips,
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-mock"),
            host_network: false,
        };

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        assert!(pod_states.contains_key(pod_uid), "pod is enrolled");
        let attached: Vec<&str> = backend
            .cgroup_attachments
            .iter()
            .map(|(_, prog)| prog.as_str())
            .collect();
        assert!(
            attached.contains(&"ferrum_connect4"),
            "connect4 must attach during enrollment so IPv4 egress cannot bypass mesh_authz, got {attached:?}"
        );
        let include_write = backend
            .operations
            .iter()
            .position(|op| op.starts_with("update_pod_include_ports:"))
            .expect("includeOutboundPorts map must be written");
        let connect4_attach = backend
            .operations
            .iter()
            .position(|op| op == "attach_cgroup:ferrum_connect4")
            .expect("connect4 must attach");
        assert!(
            include_write < connect4_attach,
            "includeOutboundPorts policy must be seeded before connect4 is active, got {:?}",
            backend.operations
        );
        assert!(
            attached.contains(&"ferrum_connect6"),
            "connect6 attaches immediately so IPv6 egress cannot bypass mesh_authz, got {attached:?}"
        );
        assert!(
            attached.contains(&"ferrum_getpeername4") && attached.contains(&"ferrum_getpeername6"),
            "inbound getpeername programs attach immediately, got {attached:?}"
        );
        assert_eq!(
            std::fs::read_to_string(registry.path().join(pod_uid)).unwrap(),
            format!(
                "{}\nspiffe_id=spiffe://cluster.local/ns/default/sa/default\nipv4=10.0.0.5\nipv6=fd00::5\n",
                cgroup_root
                    .path()
                    .join(format!("kubepods/pod{pod_uid}"))
                    .display()
            ),
            "capture registry must publish workload identity and family-specific pod source IPs"
        );
    }

    #[cfg(unix)]
    #[test]
    fn node_waypoint_republishes_registry_when_source_ips_change() {
        let _veth_guard = crate::ebpf::veth::tests::TestOverrideGuard::new("veth_test");
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let cgroup_root = tempfile::tempdir().unwrap();
        let pod_uid = "pod-uid-source-ips";
        let cgroup_path = cgroup_root.path().join(format!("kubepods/pod{pod_uid}"));
        std::fs::create_dir_all(&cgroup_path).unwrap();
        let registry = tempfile::tempdir().unwrap();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: cgroup_root.path().to_string_lossy().to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: Some(registry.path().to_path_buf()),
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let annotations = HashMap::new();
        let make_event = |source_ips: PodSourceIps| PodEvent {
            pod_uid,
            pod_name: "test-pod",
            namespace: "default",
            service_account: None,
            labels: &labels,
            annotations: &annotations,
            pod_ip_str: Some("10.0.0.5"),
            pod_source_ips: source_ips,
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-mock"),
            host_network: false,
        };

        handle_pod_added(
            &mut backend,
            &pod_states,
            &config,
            &metrics,
            &make_event(PodSourceIps::from_primary_str(Some("10.0.0.5"))),
        );
        assert_eq!(
            std::fs::read_to_string(registry.path().join(pod_uid)).unwrap(),
            format!(
                "{}\nspiffe_id=spiffe://cluster.local/ns/default/sa/default\nipv4=10.0.0.5\n",
                cgroup_path.display()
            )
        );

        handle_pod_added(
            &mut backend,
            &pod_states,
            &config,
            &metrics,
            &make_event(PodSourceIps {
                ipv4: Some("10.0.0.5".parse().unwrap()),
                ipv6: Some("fd00::5".parse().unwrap()),
            }),
        );

        assert_eq!(
            std::fs::read_to_string(registry.path().join(pod_uid)).unwrap(),
            format!(
                "{}\nspiffe_id=spiffe://cluster.local/ns/default/sa/default\nipv4=10.0.0.5\nipv6=fd00::5\n",
                cgroup_path.display()
            ),
            "same-UID status.podIPs updates must refresh IPv6 source overrides"
        );
    }

    #[cfg(unix)]
    #[test]
    fn node_waypoint_reenrollment_attaches_redirect_immediately() {
        // A same-UID re-enroll (sandbox/veth change) detaches and then reattaches
        // the redirect as part of the new enrollment; no asynchronous promotion
        // ledger is needed to restore enforcement.
        let _veth_guard = crate::ebpf::veth::tests::TestOverrideGuard::new("veth_test");
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let cgroup_root = tempfile::tempdir().unwrap();
        let pod_uid = "pod-uid-reenroll";
        std::fs::create_dir_all(cgroup_root.path().join(format!("kubepods/pod{pod_uid}"))).unwrap();
        let registry = tempfile::tempdir().unwrap();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: cgroup_root.path().to_string_lossy().to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: Some(registry.path().to_path_buf()),
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let annotations = HashMap::new();
        let make_event = |veth: &'static str| PodEvent {
            pod_uid,
            pod_name: "test-pod",
            namespace: "default",
            service_account: None,
            labels: &labels,
            annotations: &annotations,
            pod_ip_str: Some("10.0.0.5"),
            pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.5")),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some(veth),
            host_network: false,
        };
        let connect4_count = |b: &MockEbpfBackend| {
            b.cgroup_attachments
                .iter()
                .filter(|(_, p)| p == "ferrum_connect4")
                .count()
        };

        handle_pod_added(
            &mut backend,
            &pod_states,
            &config,
            &metrics,
            &make_event("veth-A"),
        );
        assert_eq!(
            connect4_count(&backend),
            1,
            "connect4 attached during first enrollment"
        );

        handle_pod_added(
            &mut backend,
            &pod_states,
            &config,
            &metrics,
            &make_event("veth-B"),
        );
        assert_eq!(
            connect4_count(&backend),
            2,
            "connect4 reattaches immediately during same-UID re-enrollment"
        );
    }

    #[test]
    fn handle_pod_removed_clears_readiness_marker() {
        // Pod teardown must drop the proxy's readiness markers too, so a
        // same-UID re-enroll can't see stale readiness for torn-down listeners.
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let registry = tempfile::tempdir().unwrap();
        let ready4_dir = registry.path().join(".ready4");
        let ready6_dir = registry.path().join(".ready6");
        std::fs::create_dir_all(&ready4_dir).unwrap();
        std::fs::create_dir_all(&ready6_dir).unwrap();
        let marker4 = ready4_dir.join("pod-x");
        let marker6 = ready6_dir.join("pod-x");
        std::fs::write(&marker4, b"").unwrap();
        std::fs::write(&marker6, b"").unwrap();
        std::fs::write(registry.path().join("pod-x"), "/cg/x\n").unwrap();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: Some(registry.path().to_path_buf()),
        };

        handle_pod_removed(&mut backend, &pod_states, &config, &metrics, "pod-x");

        assert!(
            !registry.path().join("pod-x").exists(),
            "registry entry removed on teardown"
        );
        assert!(
            !marker4.exists(),
            "IPv4 readiness marker removed on pod teardown"
        );
        assert!(
            !marker6.exists(),
            "IPv6 readiness marker removed on pod teardown"
        );
    }

    #[cfg(unix)]
    #[test]
    fn handle_pod_added_enrolls_identity_under_container_cgroup_leaves() {
        use std::os::unix::fs::MetadataExt;

        // Regression for the leaf-vs-pod cgroup bug (P1): the connect hook reads
        // `bpf_get_current_cgroup_id()`, which is the *container* leaf cgroup —
        // a child of the pod cgroup — so the node-agent must write
        // FERRUM_WORKLOAD_IDENTITY under the container cgroup inodes, not only
        // the pod cgroup inode, or the hook's lookup misses and node-waypoint
        // resolution fails closed in real pods.
        let _veth_guard = crate::ebpf::veth::tests::TestOverrideGuard::new("veth_test");
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();

        let cgroup_root = tempfile::tempdir().unwrap();
        // A valid UUID so the SPIFFE identity builds; cgroupfs driver layout.
        let pod_uid = "11111111-1111-1111-1111-111111111111";
        let pod_cgroup = cgroup_root.path().join(format!("kubepods/pod{pod_uid}"));
        let container_cgroup = pod_cgroup.join("crio-abc123.scope");
        std::fs::create_dir_all(&container_cgroup).unwrap();

        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: cgroup_root.path().to_string_lossy().to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let event = PodEvent {
            pod_uid,
            pod_name: "test-pod",
            namespace: "default",
            service_account: Some("api"),
            labels: &labels,
            annotations: &HashMap::new(),
            pod_ip_str: Some("10.0.0.5"),
            pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.5")),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-mock"),
            host_network: false,
        };

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        let pod_ino = std::fs::metadata(&pod_cgroup).unwrap().ino();
        let container_ino = std::fs::metadata(&container_cgroup).unwrap().ino();

        // The container leaf inode — the id the connect hook actually looks up —
        // must carry the identity, alongside the pod inode.
        assert!(
            backend.workload_identities.contains_key(&container_ino),
            "identity must be enrolled under the container (leaf) cgroup inode"
        );
        assert!(
            backend.workload_identities.contains_key(&pod_ino),
            "identity must also be enrolled under the pod cgroup inode"
        );
        // It is a real derived identity, not the all-zero fail-closed sentinel.
        let identity = backend.workload_identities.get(&container_ino).unwrap();
        assert_ne!(identity.pod_uid, [0u8; 16]);
        assert_ne!(identity.workload_spiffe_hash, 0);

        let state = pod_states.get(pod_uid).unwrap();
        assert!(state.workload_identity_cgroup_ids.contains(&container_ino));
        assert!(state.workload_identity_cgroup_ids.contains(&pod_ino));
    }

    #[cfg(unix)]
    #[test]
    fn reconcile_removes_stale_container_cgroup_identity_on_restart() {
        use std::os::unix::fs::MetadataExt;

        // Regression: a container restart replaces its leaf cgroup with a fresh
        // inode. Reconcile must drop the old leaf's FERRUM_WORKLOAD_IDENTITY
        // entry (from both the BPF map and state) and not just append the new
        // one, or stale entries accumulate in the fixed-size map across restarts
        // and eventually fail other pods' enrollments.
        let _veth_guard = crate::ebpf::veth::tests::TestOverrideGuard::new("veth_test");
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();

        let cgroup_root = tempfile::tempdir().unwrap();
        let pod_uid = "11111111-1111-1111-1111-111111111111";
        let pod_cgroup = cgroup_root.path().join(format!("kubepods/pod{pod_uid}"));
        let container1 = pod_cgroup.join("crio-aaaa.scope");
        std::fs::create_dir_all(&container1).unwrap();

        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: cgroup_root.path().to_string_lossy().to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let event = PodEvent {
            pod_uid,
            pod_name: "test-pod",
            namespace: "default",
            service_account: Some("api"),
            labels: &labels,
            annotations: &HashMap::new(),
            pod_ip_str: Some("10.0.0.5"),
            pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.5")),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-mock"),
            host_network: false,
        };

        // Initial enrollment writes the pod inode + container1's leaf inode.
        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);
        let container1_ino = std::fs::metadata(&container1).unwrap().ino();
        let pod_ino = std::fs::metadata(&pod_cgroup).unwrap().ino();
        assert!(backend.workload_identities.contains_key(&container1_ino));

        // Container restarts: a new leaf cgroup appears. Create it *before*
        // removing the old one so the two inodes are guaranteed distinct (a
        // freed inode can be reused immediately by the next mkdir).
        let container2 = pod_cgroup.join("crio-bbbb.scope");
        std::fs::create_dir_all(&container2).unwrap();
        let container2_ino = std::fs::metadata(&container2).unwrap().ino();
        assert_ne!(container1_ino, container2_ino);
        std::fs::remove_dir(&container1).unwrap();

        // Same pod cgroup path → the reconcile branch runs.
        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        // The new leaf is enrolled and the pod inode kept; the stale leaf is gone
        // from both the BPF map and the tracked id set.
        assert!(
            backend.workload_identities.contains_key(&container2_ino),
            "the restarted container's new leaf cgroup must be enrolled"
        );
        assert!(backend.workload_identities.contains_key(&pod_ino));
        assert!(
            !backend.workload_identities.contains_key(&container1_ino),
            "the restarted container's stale leaf cgroup entry must be removed"
        );
        let state = pod_states.get(pod_uid).unwrap();
        assert!(state.workload_identity_cgroup_ids.contains(&container2_ino));
        assert!(!state.workload_identity_cgroup_ids.contains(&container1_ino));
    }

    #[cfg(unix)]
    #[test]
    fn reconcile_skips_workload_identity_writes_when_cgroup_set_unchanged() {
        let _veth_guard = crate::ebpf::veth::tests::TestOverrideGuard::new("veth_test");
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();

        let cgroup_root = tempfile::tempdir().unwrap();
        let pod_uid = "22222222-2222-2222-2222-222222222222";
        let pod_cgroup = cgroup_root.path().join(format!("kubepods/pod{pod_uid}"));
        let container1 = pod_cgroup.join("crio-aaaa.scope");
        std::fs::create_dir_all(&container1).unwrap();

        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: cgroup_root.path().to_string_lossy().to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let event = PodEvent {
            pod_uid,
            pod_name: "test-pod",
            namespace: "default",
            service_account: Some("api"),
            labels: &labels,
            annotations: &HashMap::new(),
            pod_ip_str: Some("10.0.0.5"),
            pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.5")),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-mock"),
            host_network: false,
        };

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);
        let identity_ops_after_enroll = backend
            .operations
            .iter()
            .filter(|op| op.starts_with("update_workload_identity:"))
            .count();
        assert!(identity_ops_after_enroll >= 2);

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);
        let identity_ops_after_unchanged_apply = backend
            .operations
            .iter()
            .filter(|op| op.starts_with("update_workload_identity:"))
            .count();
        assert_eq!(
            identity_ops_after_unchanged_apply, identity_ops_after_enroll,
            "unchanged Apply must skip the workload identity writes"
        );

        let container2 = pod_cgroup.join("crio-bbbb.scope");
        std::fs::create_dir_all(&container2).unwrap();
        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        let identity_ops_after_changed_apply = backend
            .operations
            .iter()
            .filter(|op| op.starts_with("update_workload_identity:"))
            .count();
        assert!(
            identity_ops_after_changed_apply > identity_ops_after_unchanged_apply,
            "new container cgroup must still trigger workload identity reconciliation"
        );
    }

    /// Regression: a container cgroup created *below an intermediate child*
    /// (a grandchild of the pod cgroup) must still trigger reconciliation even
    /// though the pod cgroup's direct children are unchanged. A shallow
    /// direct-children fingerprint would miss this and leave the new container
    /// without a `FERRUM_WORKLOAD_IDENTITY` entry (fail-closed).
    #[cfg(unix)]
    #[test]
    fn reconcile_workload_identity_detects_nested_grandchild_cgroup() {
        let _veth_guard = crate::ebpf::veth::tests::TestOverrideGuard::new("veth_test");
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();

        let cgroup_root = tempfile::tempdir().unwrap();
        let pod_uid = "33333333-3333-3333-3333-333333333333";
        let pod_cgroup = cgroup_root.path().join(format!("kubepods/pod{pod_uid}"));
        // Container lives under an intermediate `burstable` QoS child, so the
        // pod cgroup's only direct child stays `burstable` across both Applies.
        let intermediate = pod_cgroup.join("burstable");
        std::fs::create_dir_all(intermediate.join("crio-aaaa.scope")).unwrap();

        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: cgroup_root.path().to_string_lossy().to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let event = PodEvent {
            pod_uid,
            pod_name: "test-pod",
            namespace: "default",
            service_account: Some("api"),
            labels: &labels,
            annotations: &HashMap::new(),
            pod_ip_str: Some("10.0.0.6"),
            pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.6")),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-mock"),
            host_network: false,
        };

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);
        let ops_after_enroll = backend
            .operations
            .iter()
            .filter(|op| op.starts_with("update_workload_identity:"))
            .count();

        // Add a second container as another grandchild. Pod's direct children
        // ({burstable}) are unchanged, but the full descendant set grew.
        std::fs::create_dir_all(intermediate.join("crio-bbbb.scope")).unwrap();
        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);
        let ops_after_grandchild = backend
            .operations
            .iter()
            .filter(|op| op.starts_with("update_workload_identity:"))
            .count();
        assert!(
            ops_after_grandchild > ops_after_enroll,
            "a deeply-nested (grandchild) container cgroup must trigger reconciliation"
        );
    }

    /// Regression: when enrollment writes some cgroups but the backend rejects
    /// one (e.g. a transient BPF map error), the missing entry must be retried
    /// on the next Apply with an unchanged tree, instead of being permanently
    /// skipped by a baseline that was seeded from the partial write.
    #[cfg(unix)]
    #[test]
    fn reconcile_workload_identity_retries_partial_write() {
        use std::os::unix::fs::MetadataExt;

        let _veth_guard = crate::ebpf::veth::tests::TestOverrideGuard::new("veth_test");
        let mut backend = MockEbpfBackend {
            // Fail exactly the first identity write (the pod cgroup root); the
            // container leaf write that follows succeeds.
            fail_workload_identity_writes: 1,
            ..MockEbpfBackend::default()
        };
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();

        let cgroup_root = tempfile::tempdir().unwrap();
        let pod_uid = "44444444-4444-4444-4444-444444444444";
        let pod_cgroup = cgroup_root.path().join(format!("kubepods/pod{pod_uid}"));
        let container = pod_cgroup.join("crio-aaaa.scope");
        std::fs::create_dir_all(&container).unwrap();
        let pod_ino = std::fs::metadata(&pod_cgroup).unwrap().ino();
        let container_ino = std::fs::metadata(&container).unwrap().ino();

        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: cgroup_root.path().to_string_lossy().to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let event = PodEvent {
            pod_uid,
            pod_name: "test-pod",
            namespace: "default",
            service_account: Some("api"),
            labels: &labels,
            annotations: &HashMap::new(),
            pod_ip_str: Some("10.0.0.7"),
            pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.7")),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-mock"),
            host_network: false,
        };

        // Enrollment: the pod-root write fails, the container write succeeds.
        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);
        assert!(
            backend.workload_identities.contains_key(&container_ino),
            "container cgroup should enroll despite the pod-root write failing"
        );
        assert!(
            !backend.workload_identities.contains_key(&pod_ino),
            "pod-root cgroup write was injected to fail on first enrollment"
        );

        // Next Apply over the same (unchanged) tree must retry the missing
        // pod-root write rather than treating the tree as fully enrolled.
        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);
        assert!(
            backend.workload_identities.contains_key(&pod_ino),
            "partial workload-identity write must be retried on the next Apply"
        );
    }

    #[test]
    fn handle_pod_added_missing_cgroup_does_not_poison_state() {
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let event = PodEvent {
            pod_uid: "pod-uid-1",
            pod_name: "test-pod",
            namespace: "default",
            service_account: None,
            labels: &labels,
            annotations: &HashMap::new(),
            pod_ip_str: Some("10.0.0.5"),
            pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.5")),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-mock"),
            host_network: false,
        };

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        assert!(!pod_states.contains_key("pod-uid-1"));
        assert_eq!(metrics.attach_errors.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn handle_pod_added_repeated_missing_cgroup_is_backed_off_but_late_cgroup_retries() {
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let cgroup_root = tempfile::tempdir().unwrap();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: cgroup_root.path().to_string_lossy().to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let event = PodEvent {
            pod_uid: "pod-uid-1",
            pod_name: "test-pod",
            namespace: "default",
            service_account: None,
            labels: &labels,
            annotations: &HashMap::new(),
            pod_ip_str: Some("10.0.0.5"),
            pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.5")),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-mock"),
            host_network: false,
        };

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);
        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);
        assert_eq!(
            metrics.attach_errors.load(Ordering::Relaxed),
            1,
            "unchanged failed Apply should not inflate attach_errors during backoff"
        );

        std::fs::create_dir_all(cgroup_root.path().join("kubepods/podpod-uid-1")).unwrap();
        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        assert!(pod_states.contains_key("pod-uid-1"));
        assert_eq!(metrics.pods_enrolled.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn retryable_pod_enrollment_reconstructs_equivalent_event() {
        // The owned snapshot stored for a failed enrollment must rebuild a
        // PodEvent that matches the original (minus the test-only veth override,
        // which production never sets and the retry path always re-resolves).
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let annotations = HashMap::from([(
            "ferrum.io/include-outbound-ports".to_string(),
            "8080".to_string(),
        )]);
        let event = PodEvent {
            pod_uid: "pod-uid-1",
            pod_name: "test-pod",
            namespace: "ns-a",
            service_account: Some("sa-a"),
            labels: &labels,
            annotations: &annotations,
            pod_ip_str: Some("10.0.0.5"),
            pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.5")),
            node_probe_ports: vec![8080],
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-mock"),
            host_network: false,
        };

        let snapshot = RetryablePodEnrollment::from_event(&event);
        let rebuilt = snapshot.as_event();

        assert_eq!(rebuilt.pod_uid, "pod-uid-1");
        assert_eq!(rebuilt.pod_name, "test-pod");
        assert_eq!(rebuilt.namespace, "ns-a");
        assert_eq!(rebuilt.service_account, Some("sa-a"));
        assert_eq!(rebuilt.labels, &labels);
        assert_eq!(rebuilt.annotations, &annotations);
        assert_eq!(rebuilt.pod_ip_str, Some("10.0.0.5"));
        assert_eq!(rebuilt.node_probe_ports, vec![8080]);
        // Production re-resolves the veth on every retry, so the snapshot never
        // carries the override.
        assert_eq!(rebuilt.veth_iface_override, None);
    }

    #[test]
    fn backed_off_pod_enrollment_is_retried_after_backoff_window() {
        // A transient inbound-tc attach failure lands AFTER the pod's cgroup and
        // veth have resolved. The pod is therefore never inserted into
        // `pod_states`, so nothing reconciles it from `pod_states`; only the
        // stored failed-enrollment snapshot + the periodic retry loop can
        // recover it. Drive that failure, confirm the gap, clear the transient
        // condition, then re-drive via the retry helper (force-bypassing the
        // 30s window so the test stays deterministic with no real sleeps).
        //
        // We use the production veth resolver (via the test override guard)
        // rather than `PodEvent::veth_iface_override`, because the stored retry
        // snapshot always carries `veth_iface_override: None` (matching
        // production, which re-resolves the veth on each retry). With the guard,
        // both the initial attempt and the re-drive resolve the same synthetic
        // interface, so the only failure is the injected attach_tc error.
        let _veth_guard = crate::ebpf::veth::tests::TestOverrideGuard::new("veth_test");
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        backend.fail_attach_tc = true;
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let cgroup_root = tempfile::tempdir().unwrap();
        // cgroup present => cgroup_path resolves; guard => veth resolves; so the
        // only failure is the injected attach_tc error (strictly post-resolve).
        std::fs::create_dir_all(cgroup_root.path().join("kubepods/podpod-uid-1")).unwrap();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: cgroup_root.path().to_string_lossy().to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let event = PodEvent {
            pod_uid: "pod-uid-1",
            pod_name: "test-pod",
            namespace: "default",
            service_account: None,
            labels: &labels,
            annotations: &HashMap::new(),
            pod_ip_str: Some("10.0.0.5"),
            pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.5")),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            // None mirrors production and the retry snapshot; veth resolves via
            // the override guard above.
            veth_iface_override: None,
            host_network: false,
        };

        // First enrollment fails transiently at attach_tc.
        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);
        assert!(
            !pod_states.contains_key("pod-uid-1"),
            "transiently-failed pod must not be inserted into pod_states"
        );
        assert_eq!(metrics.attach_errors.load(Ordering::Relaxed), 1);
        assert_eq!(
            metrics.snapshot().capture_state,
            NODE_AGENT_CAPTURE_STATE_PARTIALLY_ATTACHED
        );
        let state_key = pod_state_key(&pod_states, "pod-uid-1");
        assert!(
            FAILED_POD_ENROLLMENT_ATTEMPTS
                .get(&state_key)
                .map(|r| r.snapshot.is_some())
                .unwrap_or(false),
            "a failed record carrying an owned snapshot must exist for the retry loop"
        );

        // The transient condition clears (e.g., the kernel/map is now writable).
        backend.fail_attach_tc = false;

        // The retry loop re-drives the stored snapshot. `force = true` bypasses
        // the 30s elapsed gate that is otherwise unreachable without wall time.
        retry_backed_off_pod_enrollments(&mut backend, &pod_states, &config, &metrics, true);

        assert!(
            pod_states.contains_key("pod-uid-1"),
            "pod must enroll once the transient failure clears and the retry runs"
        );
        assert_eq!(metrics.pods_enrolled.load(Ordering::Relaxed), 1);
        assert_eq!(
            metrics.snapshot().capture_state,
            NODE_AGENT_CAPTURE_STATE_READY,
            "successful retry should clear a recovered partial-attach state"
        );
        assert!(
            !FAILED_POD_ENROLLMENT_ATTEMPTS.contains_key(&state_key),
            "successful re-drive must clear the failed-enrollment record"
        );

        // Clean up the global between tests sharing this static. Keying is by
        // pod_states pointer, but be explicit so a reused address can't leak.
        forget_failed_pod_enrollment(&state_key);
    }

    #[test]
    fn retry_backed_off_pod_enrollments_is_noop_when_none_pending() {
        // With no pending failures the retry pass must do nothing (no enroll, no
        // error churn) — the empty-map fast path.
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };

        retry_backed_off_pod_enrollments(&mut backend, &pod_states, &config, &metrics, true);

        assert!(pod_states.is_empty());
        assert_eq!(metrics.pods_enrolled.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.attach_errors.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn failed_enrollment_cleanup_keeps_ip_owned_by_tracked_pod() {
        let mut backend = MockEbpfBackend {
            fail_attach_tc: true,
            ..MockEbpfBackend::default()
        };
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let cgroup_root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(cgroup_root.path().join("kubepods/podpod-uid-new")).unwrap();
        let ip = std::net::Ipv4Addr::new(10, 0, 0, 5);

        pod_states.insert(
            "pod-uid-old".to_string(),
            PodAttachmentState {
                pod_uid: "pod-uid-old".to_string(),
                pod_name: "old-pod".to_string(),
                namespace: "default".to_string(),
                pod_ip: Some(ip),
                pod_ip6: None,
                cgroup_path: Some("/sys/fs/cgroup/kubepods/pod-old".to_string()),
                veth_iface: Some("veth-old".to_string()),
                attached: true,
                include_ports_cgroup_ids: Vec::new(),
                include_ports_policy: None,
                workload_identity_cgroup_ids: Vec::new(),
                node_probe_ports: Vec::new(),
                inbound_redirect_ports: Vec::new(),
            },
        );
        backend
            .update_pod_ip(
                ip,
                &PodInfo {
                    proxy_port: 15001,
                    capture_flags: 0,
                },
            )
            .unwrap();

        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: cgroup_root.path().to_string_lossy().to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let event = PodEvent {
            pod_uid: "pod-uid-new",
            pod_name: "new-pod",
            namespace: "default",
            service_account: None,
            labels: &labels,
            annotations: &HashMap::new(),
            pod_ip_str: Some("10.0.0.5"),
            pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.5")),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-new"),
            host_network: false,
        };

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        assert!(!pod_states.contains_key("pod-uid-new"));
        assert!(
            backend.pod_ips.contains_key(&ip),
            "rollback for failed new enrollment must not remove the old pod's IP map entry"
        );
        forget_failed_pod_enrollment(&pod_state_key(&pod_states, "pod-uid-new"));
    }

    #[test]
    fn existing_pod_ip_reconcile_writes_probe_ports_when_ip_appears() {
        let mut backend = MockEbpfBackend::default();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let ip = std::net::Ipv4Addr::new(10, 0, 0, 8);
        pod_states.insert(
            "pod-uid-1".to_string(),
            PodAttachmentState {
                pod_uid: "pod-uid-1".to_string(),
                pod_name: "existing".to_string(),
                namespace: "default".to_string(),
                pod_ip: None,
                pod_ip6: None,
                cgroup_path: None,
                veth_iface: Some("veth-mock".to_string()),
                attached: true,
                include_ports_cgroup_ids: Vec::new(),
                include_ports_policy: None,
                workload_identity_cgroup_ids: Vec::new(),
                node_probe_ports: vec![8080],
                inbound_redirect_ports: Vec::new(),
            },
        );
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let event = PodEvent {
            pod_uid: "pod-uid-1",
            pod_name: "existing",
            namespace: "default",
            service_account: None,
            labels: &labels,
            annotations: &HashMap::new(),
            pod_ip_str: Some("10.0.0.8"),
            pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.8")),
            node_probe_ports: vec![8080],
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-mock"),
            host_network: false,
        };

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        assert!(backend.pod_ips.contains_key(&ip));
        assert!(
            backend.node_probe_ports.contains(&(ip, 8080)),
            "late pod-IP reconcile must write the matching probe-port exemption"
        );
    }

    #[test]
    fn existing_pod_probe_port_reconcile_removes_stale_current_ip_port() {
        let mut backend = MockEbpfBackend::default();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let ip = std::net::Ipv4Addr::new(10, 0, 0, 8);
        pod_states.insert(
            "pod-uid-1".to_string(),
            PodAttachmentState {
                pod_uid: "pod-uid-1".to_string(),
                pod_name: "existing".to_string(),
                namespace: "default".to_string(),
                pod_ip: Some(ip),
                pod_ip6: None,
                cgroup_path: None,
                veth_iface: Some("veth-mock".to_string()),
                attached: true,
                include_ports_cgroup_ids: Vec::new(),
                include_ports_policy: None,
                workload_identity_cgroup_ids: Vec::new(),
                node_probe_ports: vec![8080, 9090],
                inbound_redirect_ports: Vec::new(),
            },
        );
        backend.update_node_probe_port(ip, 8080).unwrap();
        backend.update_node_probe_port(ip, 9090).unwrap();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let event = PodEvent {
            pod_uid: "pod-uid-1",
            pod_name: "existing",
            namespace: "default",
            service_account: None,
            labels: &labels,
            annotations: &HashMap::new(),
            pod_ip_str: Some("10.0.0.8"),
            pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.8")),
            node_probe_ports: vec![9090],
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-mock"),
            host_network: false,
        };

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        assert!(
            !backend.node_probe_ports.contains(&(ip, 8080)),
            "probe ports removed from the pod spec must lose their exemption"
        );
        assert!(
            backend.node_probe_ports.contains(&(ip, 9090)),
            "probe ports still owned by the pod must remain exempt"
        );
        assert_eq!(
            pod_states
                .get("pod-uid-1")
                .expect("pod state present")
                .node_probe_ports
                .as_slice(),
            &[9090]
        );
    }

    #[test]
    fn existing_pod_ip_and_probe_port_reconcile_removes_old_ip_old_port() {
        let mut backend = MockEbpfBackend::default();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let old_ip = std::net::Ipv4Addr::new(10, 0, 0, 8);
        let new_ip = std::net::Ipv4Addr::new(10, 0, 0, 9);
        pod_states.insert(
            "pod-uid-1".to_string(),
            PodAttachmentState {
                pod_uid: "pod-uid-1".to_string(),
                pod_name: "existing".to_string(),
                namespace: "default".to_string(),
                pod_ip: Some(old_ip),
                pod_ip6: None,
                cgroup_path: None,
                veth_iface: Some("veth-mock".to_string()),
                attached: true,
                include_ports_cgroup_ids: Vec::new(),
                include_ports_policy: None,
                workload_identity_cgroup_ids: Vec::new(),
                node_probe_ports: vec![8080],
                inbound_redirect_ports: Vec::new(),
            },
        );
        backend.update_node_probe_port(old_ip, 8080).unwrap();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let event = PodEvent {
            pod_uid: "pod-uid-1",
            pod_name: "existing",
            namespace: "default",
            service_account: None,
            labels: &labels,
            annotations: &HashMap::new(),
            pod_ip_str: Some("10.0.0.9"),
            pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.9")),
            node_probe_ports: vec![9090],
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-mock"),
            host_network: false,
        };

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        assert!(
            !backend.node_probe_ports.contains(&(old_ip, 8080)),
            "old pod-IP probe-port exemption must be removed using the previous port list"
        );
        assert!(
            backend.node_probe_ports.contains(&(new_ip, 9090)),
            "new pod-IP probe-port exemption must be written from the current pod spec"
        );
    }

    #[test]
    fn partial_probe_port_reconcile_tracks_written_port_for_cleanup() {
        let mut backend = MockEbpfBackend {
            fail_update_node_probe_port6: true,
            ..MockEbpfBackend::default()
        };
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let ip = std::net::Ipv4Addr::new(10, 0, 0, 8);
        let ip6 = std::net::Ipv6Addr::LOCALHOST;
        pod_states.insert(
            "pod-uid-1".to_string(),
            PodAttachmentState {
                pod_uid: "pod-uid-1".to_string(),
                pod_name: "existing".to_string(),
                namespace: "default".to_string(),
                pod_ip: Some(ip),
                pod_ip6: Some(ip6),
                cgroup_path: None,
                veth_iface: Some("veth-mock".to_string()),
                attached: true,
                include_ports_cgroup_ids: Vec::new(),
                include_ports_policy: None,
                workload_identity_cgroup_ids: Vec::new(),
                node_probe_ports: Vec::new(),
                inbound_redirect_ports: Vec::new(),
            },
        );
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let event = PodEvent {
            pod_uid: "pod-uid-1",
            pod_name: "existing",
            namespace: "default",
            service_account: None,
            labels: &labels,
            annotations: &HashMap::new(),
            pod_ip_str: Some("10.0.0.8"),
            pod_source_ips: PodSourceIps {
                ipv4: Some(ip),
                ipv6: Some(ip6),
            },
            node_probe_ports: vec![8080],
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-mock"),
            host_network: false,
        };

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        assert!(
            backend.node_probe_ports.contains(&(ip, 8080)),
            "IPv4 probe-port write should have happened before the IPv6 failure"
        );
        assert_eq!(
            pod_states
                .get("pod-uid-1")
                .expect("pod state present")
                .node_probe_ports
                .as_slice(),
            &[8080],
            "partially written probe port must stay tracked for later cleanup"
        );

        backend.fail_update_node_probe_port6 = false;
        handle_pod_removed(&mut backend, &pod_states, &config, &metrics, "pod-uid-1");

        assert!(
            !backend.node_probe_ports.contains(&(ip, 8080)),
            "tracked partial write must be removed when the pod is deleted"
        );
    }

    #[test]
    fn pending_node_probe_port_update_retry_writes_missing_exemption() {
        let mut backend = MockEbpfBackend {
            fail_update_node_probe_port: true,
            ..MockEbpfBackend::default()
        };
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let ip = std::net::Ipv4Addr::new(10, 0, 0, 8);
        pod_states.insert(
            "pod-uid-1".to_string(),
            PodAttachmentState {
                pod_uid: "pod-uid-1".to_string(),
                pod_name: "existing".to_string(),
                namespace: "default".to_string(),
                pod_ip: Some(ip),
                pod_ip6: None,
                cgroup_path: None,
                veth_iface: Some("veth-mock".to_string()),
                attached: true,
                include_ports_cgroup_ids: Vec::new(),
                include_ports_policy: None,
                workload_identity_cgroup_ids: Vec::new(),
                node_probe_ports: Vec::new(),
                inbound_redirect_ports: Vec::new(),
            },
        );
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let event = PodEvent {
            pod_uid: "pod-uid-1",
            pod_name: "existing",
            namespace: "default",
            service_account: None,
            labels: &labels,
            annotations: &HashMap::new(),
            pod_ip_str: Some("10.0.0.8"),
            pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.8")),
            node_probe_ports: vec![8080],
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-mock"),
            host_network: false,
        };

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        let state_key = pod_state_key(&pod_states, "pod-uid-1");
        let failure_key = CaptureFailureOp::NodeProbePortUpdate {
            desired_ports: vec![8080],
        };
        assert!(has_capture_failure(&state_key, &failure_key));
        assert!(
            !backend.node_probe_ports.contains(&(ip, 8080)),
            "failed update must leave the probe-port exemption absent until retry"
        );
        assert_eq!(
            metrics.snapshot().capture_state,
            NODE_AGENT_CAPTURE_STATE_PARTIALLY_ATTACHED
        );

        backend.fail_update_node_probe_port = false;
        retry_pending_node_probe_port_updates(&mut backend, &pod_states, &metrics);

        assert!(!has_capture_failure(&state_key, &failure_key));
        assert!(
            backend.node_probe_ports.contains(&(ip, 8080)),
            "retry must write the missing probe-port exemption without another pod event"
        );
        assert_eq!(
            pod_states
                .get("pod-uid-1")
                .expect("pod state present")
                .node_probe_ports
                .as_slice(),
            &[8080]
        );
        assert_eq!(
            metrics.snapshot().capture_state,
            NODE_AGENT_CAPTURE_STATE_READY
        );
    }

    #[test]
    fn probe_port_cleanup_removes_only_ports_not_owned_by_replacement() {
        let mut backend = MockEbpfBackend::default();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let ip = std::net::Ipv4Addr::new(10, 0, 0, 8);
        pod_states.insert(
            "old-pod".to_string(),
            PodAttachmentState {
                pod_uid: "old-pod".to_string(),
                pod_name: "old".to_string(),
                namespace: "default".to_string(),
                pod_ip: Some(ip),
                pod_ip6: None,
                cgroup_path: None,
                veth_iface: Some("veth-old".to_string()),
                attached: true,
                include_ports_cgroup_ids: Vec::new(),
                include_ports_policy: None,
                workload_identity_cgroup_ids: Vec::new(),
                node_probe_ports: vec![8080, 9090],
                inbound_redirect_ports: Vec::new(),
            },
        );
        pod_states.insert(
            "replacement-pod".to_string(),
            PodAttachmentState {
                pod_uid: "replacement-pod".to_string(),
                pod_name: "replacement".to_string(),
                namespace: "default".to_string(),
                pod_ip: Some(ip),
                pod_ip6: None,
                cgroup_path: None,
                veth_iface: Some("veth-new".to_string()),
                attached: true,
                include_ports_cgroup_ids: Vec::new(),
                include_ports_policy: None,
                workload_identity_cgroup_ids: Vec::new(),
                node_probe_ports: vec![9090],
                inbound_redirect_ports: Vec::new(),
            },
        );
        backend.update_node_probe_port(ip, 8080).unwrap();
        backend.update_node_probe_port(ip, 9090).unwrap();

        handle_pod_removed(&mut backend, &pod_states, &config, &metrics, "old-pod");

        assert!(
            !backend.node_probe_ports.contains(&(ip, 8080)),
            "old-only probe port must not survive IP reuse"
        );
        assert!(
            backend.node_probe_ports.contains(&(ip, 9090)),
            "probe port owned by replacement pod must remain"
        );
    }

    #[test]
    fn pre_enrollment_pod_ip_remove_failure_retries_stale_map_entry() {
        let mut backend = MockEbpfBackend {
            fail_remove_pod_ip: true,
            ..MockEbpfBackend::default()
        };
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let ip = std::net::Ipv4Addr::new(10, 0, 0, 8);
        let state = PodAttachmentState {
            pod_uid: "pod-uid-1".to_string(),
            pod_name: "partial".to_string(),
            namespace: "default".to_string(),
            pod_ip: Some(ip),
            pod_ip6: None,
            cgroup_path: None,
            veth_iface: Some("veth-mock".to_string()),
            attached: false,
            include_ports_cgroup_ids: Vec::new(),
            include_ports_policy: None,
            workload_identity_cgroup_ids: Vec::new(),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
        };
        backend
            .update_pod_ip(
                ip,
                &PodInfo {
                    proxy_port: 15001,
                    capture_flags: 0,
                },
            )
            .unwrap();

        cleanup_partial_pod_enrollment(&mut backend, &pod_states, &metrics, "pod-uid-1", &state);

        let state_key = pod_state_key(&pod_states, "pod-uid-1");
        let failure_key = CaptureFailureOp::PodIpRemove(std::net::IpAddr::from(ip));
        assert!(has_capture_failure(&state_key, &failure_key));
        assert_eq!(
            metrics.snapshot().capture_state,
            NODE_AGENT_CAPTURE_STATE_PARTIALLY_ATTACHED
        );

        backend.fail_remove_pod_ip = false;
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        retry_pending_pod_ip_removals(&mut backend, &pod_states, &config, &metrics);

        assert!(!has_capture_failure(&state_key, &failure_key));
        assert!(
            !backend.pod_ips.contains_key(&ip),
            "retry must remove stale pod IP left by partial enrollment cleanup"
        );
        assert_eq!(
            metrics.snapshot().capture_state,
            NODE_AGENT_CAPTURE_STATE_READY
        );
    }

    #[test]
    fn pre_enrollment_probe_port_cleanup_does_not_clear_partial_state() {
        let mut backend = MockEbpfBackend::default();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let ip = std::net::Ipv4Addr::new(10, 0, 0, 8);
        let state = PodAttachmentState {
            pod_uid: "pod-uid-1".to_string(),
            pod_name: "partial".to_string(),
            namespace: "default".to_string(),
            pod_ip: Some(ip),
            pod_ip6: None,
            cgroup_path: None,
            veth_iface: Some("veth-mock".to_string()),
            attached: false,
            include_ports_cgroup_ids: Vec::new(),
            include_ports_policy: None,
            workload_identity_cgroup_ids: Vec::new(),
            node_probe_ports: vec![8080],
            inbound_redirect_ports: Vec::new(),
        };
        backend.update_node_probe_port(ip, 8080).unwrap();
        metrics.record_attach_error();

        cleanup_partial_pod_enrollment(&mut backend, &pod_states, &metrics, "pod-uid-1", &state);

        assert!(
            !backend.node_probe_ports.contains(&(ip, 8080)),
            "pre-enrollment cleanup should still remove any partially written probe-port entry"
        );
        assert_eq!(
            metrics.snapshot().capture_state,
            NODE_AGENT_CAPTURE_STATE_PARTIALLY_ATTACHED,
            "rollback must not report ready before the failed-enrollment retry record is inserted"
        );
    }

    #[test]
    fn relist_prunes_failed_enrollment_for_vanished_pod_but_keeps_present_one() {
        // Codex finding: a pod that fails enrollment before it is inserted into
        // `pod_states` keeps an owned snapshot in FAILED_POD_ENROLLMENT_ATTEMPTS.
        // The InitDone sweep only reconciles `pod_states`, so if that pod
        // disappears across a watcher relist nothing clears the record and the
        // retry loop replays it forever (warn + attach_errors every ~30s for a
        // UID the API no longer reports). Pruning against the relist `seen` set
        // must drop the vanished pod's record — but never one still in `seen`.
        let _veth_guard = crate::ebpf::veth::tests::TestOverrideGuard::new("veth_test");
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        backend.fail_attach_tc = true; // transient failure lands post-resolve.
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let cgroup_root = tempfile::tempdir().unwrap();
        // Both pods resolve a cgroup so the only failure is the injected attach.
        std::fs::create_dir_all(cgroup_root.path().join("kubepods/podgone-uid")).unwrap();
        std::fs::create_dir_all(cgroup_root.path().join("kubepods/podstays-uid")).unwrap();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: cgroup_root.path().to_string_lossy().to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let mut failed_event = |uid: &'static str, ip: &'static str| {
            let event = PodEvent {
                pod_uid: uid,
                pod_name: "p",
                namespace: "default",
                service_account: None,
                labels: &labels,
                annotations: &HashMap::new(),
                pod_ip_str: Some(ip),
                pod_source_ips: PodSourceIps::from_primary_str(Some(ip)),
                node_probe_ports: Vec::new(),
                inbound_redirect_ports: Vec::new(),
                veth_iface_override: None,
                host_network: false,
            };
            handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);
        };
        failed_event("gone-uid", "10.0.0.1");
        failed_event("stays-uid", "10.0.0.2");

        let gone_key = pod_state_key(&pod_states, "gone-uid");
        let stays_key = pod_state_key(&pod_states, "stays-uid");
        assert!(FAILED_POD_ENROLLMENT_ATTEMPTS.contains_key(&gone_key));
        assert!(FAILED_POD_ENROLLMENT_ATTEMPTS.contains_key(&stays_key));
        assert_eq!(
            metrics.snapshot().capture_state,
            NODE_AGENT_CAPTURE_STATE_PARTIALLY_ATTACHED
        );

        // Relist saw `stays-uid` but not `gone-uid`.
        let mut seen = HashSet::new();
        seen.insert("stays-uid".to_string());
        prune_failed_enrollments_from_relist(&mut backend, &pod_states, &config, &metrics, &seen);

        assert!(
            !FAILED_POD_ENROLLMENT_ATTEMPTS.contains_key(&gone_key),
            "failed record for a pod absent from the relist must be pruned"
        );
        assert!(
            FAILED_POD_ENROLLMENT_ATTEMPTS.contains_key(&stays_key),
            "failed record for a pod still present in the relist must be retained for retry"
        );
        assert_eq!(
            backend
                .detached_pods
                .iter()
                .filter(|uid| uid.as_str() == "gone-uid")
                .count(),
            2,
            "relist removal must re-verify cleanup from the failed-attempt snapshot"
        );
        assert_eq!(
            backend
                .detached_pods
                .iter()
                .filter(|uid| uid.as_str() == "stays-uid")
                .count(),
            1,
            "a failed pod still present in the relist must not be removed"
        );
        assert_eq!(
            metrics.snapshot().capture_state,
            NODE_AGENT_CAPTURE_STATE_PARTIALLY_ATTACHED,
            "remaining failed enrollment should keep the node marked partially attached"
        );

        seen.clear();
        prune_failed_enrollments_from_relist(&mut backend, &pod_states, &config, &metrics, &seen);
        assert!(
            !FAILED_POD_ENROLLMENT_ATTEMPTS.contains_key(&stays_key),
            "second relist with no failed pods seen should prune the last failed record"
        );
        assert_eq!(
            metrics.snapshot().capture_state,
            NODE_AGENT_CAPTURE_STATE_READY,
            "pruning the last failed enrollment should clear the recovered partial state"
        );
        assert_eq!(
            backend
                .detached_pods
                .iter()
                .filter(|uid| uid.as_str() == "stays-uid")
                .count(),
            2,
            "a later missed delete must also consume cleanup evidence through removal"
        );

        // Clean up the global between tests sharing this static.
        forget_failed_pod_enrollment(&gone_key);
        forget_failed_pod_enrollment(&stays_key);
    }

    #[test]
    fn handle_pod_added_repeated_missing_veth_skips_bpf_attach_retry() {
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let cgroup_root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(cgroup_root.path().join("kubepods/podpod-uid-1")).unwrap();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: cgroup_root.path().to_string_lossy().to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let event = PodEvent {
            pod_uid: "pod-uid-1",
            pod_name: "test-pod",
            namespace: "default",
            service_account: None,
            labels: &labels,
            annotations: &HashMap::new(),
            pod_ip_str: Some("10.0.0.5"),
            pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.5")),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: None,
            host_network: false,
        };

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);
        let cgroup_attachments_after_first = backend.cgroup_attachments.len();
        assert!(cgroup_attachments_after_first > 0);
        assert_eq!(metrics.attach_errors.load(Ordering::Relaxed), 1);

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        assert_eq!(
            backend.cgroup_attachments.len(),
            cgroup_attachments_after_first,
            "unchanged failed Apply should not retry cgroup attaches during backoff"
        );
        assert_eq!(metrics.attach_errors.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn handle_pod_added_skips_non_matching() {
        let mut backend = MockEbpfBackend::default();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let event = PodEvent {
            pod_uid: "pod-uid-2",
            pod_name: "no-mesh-pod",
            namespace: "default",
            service_account: None,
            labels: &HashMap::new(),
            annotations: &HashMap::new(),
            pod_ip_str: None,
            pod_source_ips: PodSourceIps::default(),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-mock"),
            host_network: false,
        };

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        assert!(!pod_states.contains_key("pod-uid-2"));
        assert_eq!(metrics.pods_enrolled.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn handle_pod_added_unenrolls_existing_pod_when_labels_no_longer_match() {
        let mut backend = MockEbpfBackend::default();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        pod_states.insert(
            "pod-uid-2".to_string(),
            PodAttachmentState {
                pod_uid: "pod-uid-2".to_string(),
                pod_name: "mesh-pod".to_string(),
                namespace: "default".to_string(),
                pod_ip: None,
                pod_ip6: None,
                cgroup_path: Some("/sys/fs/cgroup/kubepods/poduid2".to_string()),
                veth_iface: None,
                attached: true,
                include_ports_cgroup_ids: Vec::new(),
                include_ports_policy: None,
                workload_identity_cgroup_ids: Vec::new(),
                node_probe_ports: Vec::new(),
                inbound_redirect_ports: Vec::new(),
            },
        );
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let event = PodEvent {
            pod_uid: "pod-uid-2",
            pod_name: "mesh-pod",
            namespace: "default",
            service_account: None,
            labels: &HashMap::new(),
            annotations: &HashMap::new(),
            pod_ip_str: None,
            pod_source_ips: PodSourceIps::default(),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-mock"),
            host_network: false,
        };

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        assert!(!pod_states.contains_key("pod-uid-2"));
        assert_eq!(backend.detached_pods, vec!["pod-uid-2"]);
        assert_eq!(metrics.pods_unenrolled.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn handle_pod_added_unenrolls_failed_untracked_pod_with_cleanup_evidence() {
        let mut backend = MockEbpfBackend::default();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let pod_uid = "pod-failed-opt-out";
        let state_key = pod_state_key(&pod_states, pod_uid);
        let ip = std::net::Ipv4Addr::new(10, 0, 0, 23);
        let cleanup_state = PodAttachmentState {
            pod_uid: pod_uid.to_string(),
            pod_name: pod_uid.to_string(),
            namespace: "default".to_string(),
            pod_ip: None,
            pod_ip6: None,
            cgroup_path: Some("/cg/failed-opt-out".to_string()),
            veth_iface: Some("veth-test".to_string()),
            attached: false,
            include_ports_cgroup_ids: Vec::new(),
            include_ports_policy: None,
            workload_identity_cgroup_ids: Vec::new(),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
        };
        remember_failed_pod_enrollment_with_cleanup_state(
            &state_key,
            test_failed_enrollment_signature(ip, Some("/cg/failed-opt-out")),
            test_retryable_enrollment(pod_uid, ip),
            &cleanup_state,
        );
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let event = PodEvent {
            pod_uid,
            pod_name: pod_uid,
            namespace: "default",
            service_account: None,
            labels: &HashMap::new(),
            annotations: &HashMap::new(),
            pod_ip_str: Some("10.0.0.23"),
            pod_source_ips: PodSourceIps::default(),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-test"),
            host_network: false,
        };

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        assert!(!has_failed_pod_enrollment_attempt(&state_key));
        assert_eq!(backend.detached_pods, vec![pod_uid]);
    }

    #[test]
    fn handle_pod_added_skips_excluded_namespace() {
        let mut backend = MockEbpfBackend::default();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let excluded = pod_watcher::build_excluded_namespaces(&[]);
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: excluded,
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let event = PodEvent {
            pod_uid: "pod-uid-3",
            pod_name: "system-pod",
            namespace: "kube-system",
            service_account: None,
            labels: &labels,
            annotations: &HashMap::new(),
            pod_ip_str: None,
            pod_source_ips: PodSourceIps::default(),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-mock"),
            host_network: false,
        };

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        assert!(!pod_states.contains_key("pod-uid-3"));
    }

    #[test]
    fn handle_pod_removed_cleans_up_attached() {
        let mut backend = MockEbpfBackend::default();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let ip = std::net::Ipv4Addr::new(10, 0, 0, 5);
        let ip6 = "fd00::5".parse().unwrap();

        pod_states.insert(
            "pod-uid-1".to_string(),
            PodAttachmentState {
                pod_uid: "pod-uid-1".to_string(),
                pod_name: "test-pod".to_string(),
                namespace: "default".to_string(),
                pod_ip: Some(ip),
                pod_ip6: Some(ip6),
                cgroup_path: Some("/sys/fs/cgroup/kubepods/poduid1".to_string()),
                veth_iface: Some("veth123".to_string()),
                attached: true,
                include_ports_cgroup_ids: Vec::new(),
                include_ports_policy: None,
                workload_identity_cgroup_ids: Vec::new(),
                node_probe_ports: vec![8080],
                inbound_redirect_ports: Vec::new(),
            },
        );
        backend
            .update_pod_ip(
                ip,
                &PodInfo {
                    proxy_port: 15001,
                    capture_flags: 0,
                },
            )
            .unwrap();
        backend
            .update_pod_ip6(
                ip6,
                &PodInfo {
                    proxy_port: 15001,
                    capture_flags: 0,
                },
            )
            .unwrap();
        backend.update_node_probe_port(ip, 8080).unwrap();
        backend.update_node_probe_port6(ip6, 8080).unwrap();

        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/sys/fs/cgroup".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        handle_pod_removed(&mut backend, &pod_states, &config, &metrics, "pod-uid-1");

        assert!(!pod_states.contains_key("pod-uid-1"));
        assert_eq!(backend.detached_pods, vec!["pod-uid-1"]);
        assert!(!backend.pod_ips.contains_key(&ip));
        assert!(!backend.pod_ips6.contains_key(&ip6));
        assert!(!backend.node_probe_ports.contains(&(ip, 8080)));
        assert!(!backend.node_probe_ports6.contains(&(ip6, 8080)));
        assert_eq!(metrics.pods_unenrolled.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn handle_pod_removed_keeps_ip_owned_by_another_pod() {
        let mut backend = MockEbpfBackend::default();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let ip = std::net::Ipv4Addr::new(10, 0, 0, 5);

        for pod_uid in ["pod-uid-old", "pod-uid-new"] {
            pod_states.insert(
                pod_uid.to_string(),
                PodAttachmentState {
                    pod_uid: pod_uid.to_string(),
                    pod_name: pod_uid.to_string(),
                    namespace: "default".to_string(),
                    pod_ip: Some(ip),
                    pod_ip6: None,
                    cgroup_path: Some(format!("/sys/fs/cgroup/kubepods/{pod_uid}")),
                    veth_iface: Some(format!("veth-{pod_uid}")),
                    attached: true,
                    include_ports_cgroup_ids: Vec::new(),
                    include_ports_policy: None,
                    workload_identity_cgroup_ids: Vec::new(),
                    node_probe_ports: Vec::new(),
                    inbound_redirect_ports: Vec::new(),
                },
            );
        }
        backend
            .update_pod_ip(
                ip,
                &PodInfo {
                    proxy_port: 15001,
                    capture_flags: 0,
                },
            )
            .unwrap();

        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/sys/fs/cgroup".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        handle_pod_removed(&mut backend, &pod_states, &config, &metrics, "pod-uid-old");

        assert!(!pod_states.contains_key("pod-uid-old"));
        assert!(pod_states.contains_key("pod-uid-new"));
        assert!(
            backend.pod_ips.contains_key(&ip),
            "delayed delete for old pod must not clobber recycled IP owned by new pod"
        );
    }

    #[test]
    fn handle_pod_removed_noop_for_unknown() {
        let mut backend = MockEbpfBackend::default();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/sys/fs/cgroup".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };

        handle_pod_removed(&mut backend, &pod_states, &config, &metrics, "nonexistent");

        assert!(backend.detached_pods.is_empty());
        assert_eq!(metrics.pods_unenrolled.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn publish_pod_registry_writes_file_with_cgroup_path() {
        let dir = tempfile::tempdir().unwrap();
        let registry = dir.path().join("node-waypoint-pods");
        // Directory does not exist yet — publish must create it.
        assert!(!registry.exists());
        let source_identity =
            crate::identity::SpiffeId::new("spiffe://cluster.local/ns/default/sa/api").unwrap();

        assert!(publish_pod_registry(
            &registry,
            "pod-uid-1",
            "/sys/fs/cgroup/kubepods/poduid1",
            PodSourceIps {
                ipv4: Some(std::net::Ipv4Addr::new(10, 1, 2, 3)),
                ipv6: Some("fd00::123".parse().unwrap()),
            },
            Some(&source_identity),
        ));

        let path = registry.join("pod-uid-1");
        assert!(path.exists(), "registry entry must be written");
        let contents = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            contents,
            "/sys/fs/cgroup/kubepods/poduid1\nspiffe_id=spiffe://cluster.local/ns/default/sa/api\nipv4=10.1.2.3\nipv6=fd00::123\n",
            "registry entry carries the workload identity and family-specific source pod IPs"
        );
    }

    fn synced_readiness_with_udp_proof(udp_proof: UdpRegistryProof) -> NodeAgentReadiness {
        NodeAgentReadiness {
            startup_ready: Arc::new(AtomicBool::new(false)),
            pod_sync: PodSyncState::Synced,
            topology_ready: true,
            udp_proof,
        }
    }

    #[test]
    fn udp_migration_marker_retracts_before_post_relist_mutation() {
        let registry = tempfile::tempdir().unwrap();
        assert!(
            crate::proxy::udp_placement_migration::publish_registry_sync_marker_for_pods(
                registry.path(),
                "generation-1",
                &HashSet::new(),
                None,
            )
            .unwrap()
        );
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/sys/fs/cgroup".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Fail,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: Some(registry.path().to_path_buf()),
        };
        let mut readiness = synced_readiness_with_udp_proof(UdpRegistryProof::Published);

        assert!(
            retract_udp_migration_registry_sync_for_mutation(
                true,
                &config,
                &mut readiness,
                UdpRegistryMutationLane::WatchApply,
            )
            .unwrap()
        );
        assert_eq!(readiness.udp_proof, UdpRegistryProof::Withheld);
        assert!(!readiness.startup_ready.load(Ordering::Acquire));
        assert!(!registry.path().join(".udp-registry-synced").exists());

        assert!(
            crate::proxy::udp_placement_migration::publish_registry_sync_marker_for_pods(
                registry.path(),
                "generation-1",
                &HashSet::new(),
                None,
            )
            .unwrap()
        );
        assert!(
            !retract_udp_migration_registry_sync_for_mutation(
                false,
                &config,
                &mut readiness,
                UdpRegistryMutationLane::WatchDelete,
            )
            .unwrap()
        );
        assert!(registry.path().join(".udp-registry-synced").is_file());
    }

    #[test]
    fn udp_migration_publication_failure_withholds_proof_and_recovers() {
        let registry = tempfile::tempdir().unwrap();
        std::fs::create_dir(registry.path().join("hostile-entry")).unwrap();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/sys/fs/cgroup".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Fail,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: Some(registry.path().to_path_buf()),
        };
        let pod_states = DashMap::new();
        let mut readiness = synced_readiness_with_udp_proof(UdpRegistryProof::Withheld);

        publish_udp_migration_registry_sync_with_recovery(
            "generation-1",
            &pod_states,
            &config,
            None,
            &mut readiness,
        );
        assert_eq!(readiness.udp_proof, UdpRegistryProof::Withheld);
        assert!(!readiness.startup_ready.load(Ordering::Acquire));
        assert!(!registry.path().join(".udp-registry-synced").exists());

        std::fs::remove_dir(registry.path().join("hostile-entry")).unwrap();
        publish_udp_migration_registry_sync_with_recovery(
            "generation-1",
            &pod_states,
            &config,
            None,
            &mut readiness,
        );
        assert_eq!(readiness.udp_proof, UdpRegistryProof::Published);
        assert!(readiness.startup_ready.load(Ordering::Acquire));
        assert!(registry.path().join(".udp-registry-synced").is_file());
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // the loop resets the process-global ownership store
    async fn udp_migration_publication_failure_does_not_terminate_watcher_loop() {
        let _cni_guard = lock_cni_ownership_tests();
        let registry = tempfile::tempdir().unwrap();
        std::fs::create_dir(registry.path().join("hostile-entry")).unwrap();
        let mut capture_config = CaptureConfig::explicit(15006, 15001);
        capture_config.mode = CaptureMode::Ebpf;
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config,
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Fail,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: Some(registry.path().to_path_buf()),
        };
        let mut backend = MockEbpfBackend::default();
        let metrics = Arc::new(NodeAgentMetrics::default());
        initialize_backend(&mut backend, &config, metrics.as_ref()).unwrap();
        let mut owner = InitializedBackendOwner::borrowed(&mut backend, false);
        let startup_ready = Arc::new(AtomicBool::new(false));
        let readiness = startup_ready.clone();
        let (shutdown_tx, _shutdown_rx) =
            crate::overload::ShutdownSender::channel(std::time::Duration::from_secs(30));
        let events = futures_util::stream::iter(vec![Ok(Event::Init), Ok(Event::InitDone)]);

        let error = run_with_pod_stream(
            &mut owner,
            &config,
            metrics,
            &shutdown_tx,
            startup_ready,
            CniListenerConfig {
                enabled: false,
                socket_path: DEFAULT_NODE_AGENT_SOCKET_PATH.to_string(),
            },
            None,
            None,
            IngressTopologyApplication {
                topology_ready: true,
                datapath_published: true,
            },
            Some("generation-1".to_string()),
            None,
            events,
            std::iter::empty(),
        )
        .await
        .expect_err("the finite watcher still ends unexpectedly");

        assert!(error.to_string().contains("Pod watcher ended unexpectedly"));
        assert!(!readiness.load(Ordering::Acquire));
        assert!(!registry.path().join(".udp-registry-synced").exists());
    }

    #[tokio::test(start_paused = true)]
    #[allow(clippy::await_holding_lock)] // the loop resets the process-global ownership store
    async fn udp_migration_startup_retraction_failure_recovers_before_watcher_mutation() {
        let _cni_guard = lock_cni_ownership_tests();
        let registry = tempfile::tempdir().unwrap();
        std::fs::create_dir(registry.path().join(".udp-registry-synced")).unwrap();
        let mut capture_config = CaptureConfig::explicit(15006, 15001);
        capture_config.mode = CaptureMode::Ebpf;
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config,
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Fail,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: Some(registry.path().to_path_buf()),
        };
        let mut backend = MockEbpfBackend::default();
        let metrics = Arc::new(NodeAgentMetrics::default());
        initialize_backend(&mut backend, &config, metrics.as_ref()).unwrap();
        let mut owner = InitializedBackendOwner::borrowed(&mut backend, false);
        let startup_ready = Arc::new(AtomicBool::new(false));
        let readiness = startup_ready.clone();
        let (shutdown_tx, _shutdown_rx) =
            crate::overload::ShutdownSender::channel(std::time::Duration::from_secs(30));
        let stop = shutdown_tx.clone();
        let events = futures_util::stream::iter(vec![Ok(Event::Init), Ok(Event::InitDone)])
            .chain(futures_util::stream::pending());

        let run = run_with_pod_stream(
            &mut owner,
            &config,
            metrics,
            &shutdown_tx,
            startup_ready,
            CniListenerConfig {
                enabled: false,
                socket_path: DEFAULT_NODE_AGENT_SOCKET_PATH.to_string(),
            },
            None,
            None,
            IngressTopologyApplication {
                topology_ready: true,
                datapath_published: true,
            },
            Some("generation-1".to_string()),
            None,
            events,
            std::iter::empty(),
        );
        let recover = async {
            tokio::task::yield_now().await;
            assert!(!readiness.load(Ordering::Acquire));
            std::fs::remove_dir(registry.path().join(".udp-registry-synced")).unwrap();
            tokio::time::advance(Duration::from_secs(2)).await;
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            assert!(readiness.load(Ordering::Acquire));
            assert!(registry.path().join(".udp-registry-synced").is_file());
            stop.shutdown();
        };

        let (result, ()) = tokio::join!(run, recover);
        result.expect("watcher exits cleanly after retraction recovery");
        assert!(!registry.path().join(".udp-registry-synced").exists());
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // the loop resets the process-global ownership store
    async fn udp_migration_shutdown_retraction_failure_preserves_backend_state() {
        let _cni_guard = lock_cni_ownership_tests();
        let registry = tempfile::tempdir().unwrap();
        // A directory at the marker path makes remove_file fail deterministically
        // at startup and shutdown, modeling an unretractable published proof.
        std::fs::create_dir(registry.path().join(".udp-registry-synced")).unwrap();
        let mut capture_config = CaptureConfig::explicit(15006, 15001);
        capture_config.mode = CaptureMode::Ebpf;
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config,
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Fail,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: Some(registry.path().to_path_buf()),
        };
        let mut backend = MockEbpfBackend::default();
        let metrics = Arc::new(NodeAgentMetrics::default());
        initialize_backend(&mut backend, &config, metrics.as_ref()).unwrap();
        {
            let mut owner = InitializedBackendOwner::borrowed(&mut backend, false);
            let startup_ready = Arc::new(AtomicBool::new(false));
            let (shutdown_tx, _shutdown_rx) =
                crate::overload::ShutdownSender::channel(std::time::Duration::from_secs(30));
            let events = futures_util::stream::pending::<Result<Event<Pod>, kube_watcher::Error>>();
            let run = run_with_pod_stream(
                &mut owner,
                &config,
                metrics,
                &shutdown_tx,
                startup_ready,
                CniListenerConfig {
                    enabled: false,
                    socket_path: DEFAULT_NODE_AGENT_SOCKET_PATH.to_string(),
                },
                None,
                None,
                IngressTopologyApplication {
                    topology_ready: true,
                    datapath_published: true,
                },
                Some("generation-1".to_string()),
                None,
                events,
                std::iter::empty(),
            );
            let stop = async {
                tokio::task::yield_now().await;
                shutdown_tx.shutdown();
            };
            let (result, ()) = tokio::join!(run, stop);
            result.expect("shutdown remains clean while fail-closed state is preserved");
        }

        assert_eq!(
            backend.cleanup_all_calls, 0,
            "Drop must not tear down capture underneath an unretracted registry proof"
        );
        assert!(registry.path().join(".udp-registry-synced").is_dir());
    }

    #[test]
    fn udp_migration_retraction_failure_fences_every_mutation_lane_until_recovery() {
        for lane in [
            UdpRegistryMutationLane::WatchApply,
            UdpRegistryMutationLane::WatchDelete,
            UdpRegistryMutationLane::WatchRelist,
            UdpRegistryMutationLane::Cni,
            UdpRegistryMutationLane::RetryTick,
            UdpRegistryMutationLane::Shutdown,
        ] {
            let registry = tempfile::tempdir().unwrap();
            std::fs::create_dir(registry.path().join(".udp-registry-synced")).unwrap();
            let config = NodeAgentConfig {
                node_name: "test-node".to_string(),
                capture_config: CaptureConfig::explicit(15006, 15001),
                cgroup_root: "/sys/fs/cgroup".to_string(),
                bpf_fs_path: "/nonexistent".to_string(),
                fallback_mode: FallbackMode::Fail,
                excluded_namespaces: HashSet::new(),
                capture_contract: CaptureContract::local_pod_defaults(),
                trust_domain: "cluster.local".to_string(),
                node_waypoint_pod_registry_dir: Some(registry.path().to_path_buf()),
            };
            let mut readiness = synced_readiness_with_udp_proof(UdpRegistryProof::Published);
            assert!(readiness.publish());

            assert!(
                retract_udp_migration_registry_sync_for_mutation(
                    true,
                    &config,
                    &mut readiness,
                    lane,
                )
                .is_err(),
                "{lane:?} must refuse its mutation when marker retraction fails"
            );
            // A possibly-visible stale marker is never a valid proof.
            assert_eq!(readiness.udp_proof, UdpRegistryProof::RetractionPending);
            assert!(!readiness.readiness());
            assert!(!readiness.startup_ready.load(Ordering::Acquire));

            std::fs::remove_dir(registry.path().join(".udp-registry-synced")).unwrap();
            assert!(
                retract_udp_migration_registry_sync_for_mutation(
                    true,
                    &config,
                    &mut readiness,
                    lane,
                )
                .unwrap(),
                "{lane:?} must resume only after retraction succeeds"
            );
            assert_eq!(readiness.udp_proof, UdpRegistryProof::Withheld);
            assert!(!readiness.startup_ready.load(Ordering::Acquire));
        }
    }

    #[test]
    fn udp_registry_proof_transition_table() {
        use UdpRegistryProof::{NotRequired, Published, RetractionPending, Withheld};
        use UdpRegistryProofEvent::{Absent, PublicationDeclined, RetractionFailed};
        let published = UdpRegistryProofEvent::Published;
        for (from, event, to) in [
            (NotRequired, Absent, NotRequired),
            (NotRequired, PublicationDeclined, NotRequired),
            (NotRequired, published, NotRequired),
            (NotRequired, RetractionFailed, NotRequired),
            (Withheld, Absent, Withheld),
            (Withheld, PublicationDeclined, Withheld),
            (Withheld, published, Published),
            (Withheld, RetractionFailed, RetractionPending),
            (Published, Absent, Withheld),
            (Published, PublicationDeclined, RetractionPending),
            (Published, published, Published),
            (Published, RetractionFailed, RetractionPending),
            (RetractionPending, Absent, Withheld),
            (RetractionPending, PublicationDeclined, RetractionPending),
            (RetractionPending, published, Published),
            (RetractionPending, RetractionFailed, RetractionPending),
        ] {
            assert_eq!(from.transition(event), to, "{from:?} --{event:?}-->");
        }
    }

    /// Without a migration generation the marker never gates readiness or
    /// mutations. On the base, the node-identity refresh's failed marker clear
    /// still set `retraction_pending`: `/health` was withdrawn and the pod
    /// event arm (gated on that flag) stalled for good, because the retry
    /// lane returned early for a missing generation without clearing it.
    #[test]
    fn udp_proof_failures_without_a_migration_generation_keep_readiness_and_pod_events() {
        let registry = tempfile::tempdir().unwrap();
        // A directory at the marker path makes every clear attempt fail.
        std::fs::create_dir(registry.path().join(".udp-registry-synced")).unwrap();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/sys/fs/cgroup".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Fail,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: Some(registry.path().to_path_buf()),
        };
        let mut readiness = synced_readiness_with_udp_proof(UdpRegistryProof::for_generation(None));
        assert_eq!(readiness.udp_proof, UdpRegistryProof::NotRequired);
        assert!(readiness.publish());

        // The identity-refresh closure records exactly this event when its
        // marker clear fails.
        readiness.record_udp_proof(UdpRegistryProofEvent::RetractionFailed);
        assert_eq!(readiness.udp_proof, UdpRegistryProof::NotRequired);
        assert!(
            !readiness.udp_proof.retraction_pending(),
            "the pod event arm and retraction retry are gated on a pending retraction"
        );
        assert!(readiness.startup_ready.load(Ordering::Acquire));

        // Every mutation lane proceeds without touching the marker.
        for mutation_requires_refresh in [false, true] {
            assert!(
                !retract_udp_migration_registry_sync_for_mutation(
                    mutation_requires_refresh,
                    &config,
                    &mut readiness,
                    UdpRegistryMutationLane::WatchApply,
                )
                .expect("no generation means no marker fence"),
                "no generation means nothing to republish"
            );
        }
        assert_eq!(readiness.udp_proof, UdpRegistryProof::NotRequired);
        assert!(readiness.startup_ready.load(Ordering::Acquire));
        assert!(registry.path().join(".udp-registry-synced").is_dir());
    }

    #[test]
    fn udp_enrollment_guard_opens_only_after_producer_ready_marker() {
        let registry = tempfile::tempdir().unwrap();
        let mut capture_config = CaptureConfig::explicit(15006, 15001);
        capture_config.udp_capture_enabled = true;
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config,
            cgroup_root: "/sys/fs/cgroup".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Fail,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: Some(registry.path().to_path_buf()),
        };
        let ip = std::net::Ipv4Addr::new(10, 0, 0, 5);
        let pod_states = DashMap::new();
        pod_states.insert(
            "pod-a".to_string(),
            PodAttachmentState {
                pod_uid: "pod-a".to_string(),
                pod_name: "pod-a".to_string(),
                namespace: "default".to_string(),
                pod_ip: Some(ip),
                pod_ip6: None,
                cgroup_path: Some("/cg/a".to_string()),
                veth_iface: Some("veth-a".to_string()),
                attached: true,
                include_ports_cgroup_ids: Vec::new(),
                include_ports_policy: None,
                workload_identity_cgroup_ids: Vec::new(),
                node_probe_ports: Vec::new(),
                inbound_redirect_ports: Vec::new(),
            },
        );
        let mut backend = MockEbpfBackend::default();
        backend
            .update_pod_ip(ip, &pod_map_info(&config, false))
            .unwrap();
        let mut ready_uids = HashSet::new();
        let metrics = NodeAgentMetrics::default();

        reconcile_udp_capture_readiness(
            &mut backend,
            &pod_states,
            &config,
            &metrics,
            &mut ready_uids,
        );
        assert!(
            backend.pod_ips[&ip].capture_flags & ferrum_ebpf_common::POD_CAPTURE_FLAG_UDP_READY
                == 0,
            "registry publication alone must leave UDP fail-closed"
        );

        let ready_dir = registry.path().join(".udp-ready");
        std::fs::create_dir_all(&ready_dir).unwrap();
        std::fs::write(ready_dir.join("pod-a"), b"").unwrap();
        reconcile_udp_capture_readiness(
            &mut backend,
            &pod_states,
            &config,
            &metrics,
            &mut ready_uids,
        );
        assert!(
            backend.pod_ips[&ip].capture_flags & ferrum_ebpf_common::POD_CAPTURE_FLAG_UDP_READY
                != 0,
            "only producer readiness may open the enrollment guard"
        );

        let stable = backend.pod_ips[&ip].clone();
        reconcile_udp_capture_readiness(
            &mut backend,
            &pod_states,
            &config,
            &metrics,
            &mut ready_uids,
        );
        assert_eq!(
            backend.pod_ips[&ip], stable,
            "ready reconcile is idempotent"
        );

        let required_dir = registry.path().join(".udp-ack-required");
        std::fs::create_dir_all(&required_dir).unwrap();
        std::fs::write(required_dir.join("pod-a"), b"stale-after-restart").unwrap();
        reconcile_udp_capture_readiness(
            &mut backend,
            &pod_states,
            &config,
            &metrics,
            &mut ready_uids,
        );
        assert!(
            required_dir.join("pod-a").exists(),
            "a fresh close request may be a producer mid-close (request persists before \
             the ready marker retracts), so the residue sweep must not delete it"
        );
        remove_udp_ack_requirement_older_than(registry.path(), "pod-a", Duration::ZERO);
        assert!(
            !required_dir.join("pod-a").exists(),
            "aged restart residue for a ready live pod is swept once past the orphan grace"
        );

        let ack_dir = registry.path().join(".udp-not-ready");
        std::fs::create_dir_all(&ack_dir).unwrap();
        std::fs::write(ack_dir.join("pod-a"), b"stale").unwrap();
        reconcile_udp_capture_readiness(
            &mut backend,
            &pod_states,
            &config,
            &metrics,
            &mut ready_uids,
        );
        assert!(
            !ack_dir.join("pod-a").exists(),
            "ready reconcile must retry removal of a stale close acknowledgement"
        );

        std::fs::remove_file(ready_dir.join("pod-a")).unwrap();
        backend.fail_update_pod_ip = true;
        reconcile_udp_capture_readiness(
            &mut backend,
            &pod_states,
            &config,
            &metrics,
            &mut ready_uids,
        );
        assert!(
            !registry
                .path()
                .join(".udp-not-ready")
                .join("pod-a")
                .exists(),
            "failed BPF closure must not acknowledge producer teardown"
        );
        assert_eq!(
            metrics.snapshot().capture_state,
            NODE_AGENT_CAPTURE_STATE_PARTIALLY_ATTACHED
        );

        backend.fail_update_pod_ip = false;
        reconcile_udp_capture_readiness(
            &mut backend,
            &pod_states,
            &config,
            &metrics,
            &mut ready_uids,
        );
        assert!(
            backend.pod_ips[&ip].capture_flags & ferrum_ebpf_common::POD_CAPTURE_FLAG_UDP_READY
                == 0,
            "marker removal must close the BPF gate again"
        );
        assert!(
            registry
                .path()
                .join(".udp-not-ready")
                .join("pod-a")
                .is_file()
        );
        std::fs::write(required_dir.join("pod-a"), b"close-in-progress").unwrap();
        reconcile_udp_capture_readiness(
            &mut backend,
            &pod_states,
            &config,
            &metrics,
            &mut ready_uids,
        );
        assert!(
            required_dir.join("pod-a").is_file(),
            "a live pod without producer readiness may be mid-close, so its request must remain"
        );
    }

    #[test]
    fn disabled_udp_rederives_cleanup_ack_from_live_pod_map_state() {
        let registry = tempfile::tempdir().unwrap();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/sys/fs/cgroup".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Fail,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: Some(registry.path().to_path_buf()),
        };
        let ip = std::net::Ipv4Addr::new(10, 0, 0, 6);
        let pod_states = DashMap::new();
        pod_states.insert(
            "pod-a".to_string(),
            PodAttachmentState {
                pod_uid: "pod-a".to_string(),
                pod_name: "pod-a".to_string(),
                namespace: "default".to_string(),
                pod_ip: Some(ip),
                pod_ip6: None,
                cgroup_path: Some("/cg/a".to_string()),
                veth_iface: Some("veth-a".to_string()),
                attached: true,
                include_ports_cgroup_ids: Vec::new(),
                include_ports_policy: None,
                workload_identity_cgroup_ids: Vec::new(),
                node_probe_ports: Vec::new(),
                inbound_redirect_ports: Vec::new(),
            },
        );
        let mut backend = MockEbpfBackend::default();
        backend
            .update_pod_ip(ip, &PodInfo::for_capture(15001, true, true))
            .unwrap();
        let ack_dir = registry.path().join(".udp-not-ready");
        std::fs::create_dir_all(&ack_dir).unwrap();
        std::fs::write(ack_dir.join("pod-a"), b"stale").unwrap();
        let mut verified_uids = HashSet::new();
        let metrics = NodeAgentMetrics::default();

        reconcile_udp_capture_readiness(
            &mut backend,
            &pod_states,
            &config,
            &metrics,
            &mut verified_uids,
        );

        let info = &backend.pod_ips[&ip];
        assert_eq!(
            info.capture_flags
                & (ferrum_ebpf_common::POD_CAPTURE_FLAG_UDP_ENABLED
                    | ferrum_ebpf_common::POD_CAPTURE_FLAG_UDP_READY),
            0,
            "disabled posture must be applied to the live pod map before cleanup"
        );
        assert_eq!(std::fs::read(ack_dir.join("pod-a")).unwrap(), b"");
        assert!(verified_uids.contains("pod-a"));
    }

    #[test]
    fn pod_source_ips_from_status_uses_dual_stack_pod_ips() {
        let status = PodStatus {
            pod_ip: Some("fd00::5".to_string()),
            pod_ips: Some(vec![
                k8s_openapi::api::core::v1::PodIP {
                    ip: "fd00::5".to_string(),
                },
                k8s_openapi::api::core::v1::PodIP {
                    ip: "10.0.0.5".to_string(),
                },
            ]),
            ..Default::default()
        };

        let ips = PodSourceIps::from_status(Some(&status));

        assert_eq!(ips.ipv4, Some(std::net::Ipv4Addr::new(10, 0, 0, 5)));
        assert_eq!(ips.ipv6, Some("fd00::5".parse().unwrap()));
    }

    #[test]
    fn remove_pod_registry_removes_entry_and_tolerates_absent() {
        let dir = tempfile::tempdir().unwrap();
        let registry = dir.path().join("node-waypoint-pods");
        assert!(publish_pod_registry(
            &registry,
            "pod-uid-1",
            "/cg/path",
            PodSourceIps::default(),
            None,
        ));
        let path = registry.join("pod-uid-1");
        assert!(path.exists());

        remove_pod_registry(&registry, "pod-uid-1");
        assert!(!path.exists(), "registry entry must be removed");

        // A second removal (file already gone) must be a no-op, not a panic.
        remove_pod_registry(&registry, "pod-uid-1");
        // Removing from a directory that never existed must also be tolerated.
        remove_pod_registry(&dir.path().join("missing-dir"), "pod-uid-1");
    }

    #[test]
    fn publish_pod_registry_rejects_path_traversal_uids() {
        let dir = tempfile::tempdir().unwrap();
        let registry = dir.path().join("node-waypoint-pods");

        // None of these may write anything; an escaping or noncanonical UID
        // must be refused before any directory is created or file written.
        for unsafe_uid in [
            "",
            "../escape",
            "a/b",
            "a\\b",
            "..",
            "foo/../bar",
            ".hidden",
            "foo bar",
            "pod;uid",
            "pod.uid",
        ] {
            assert!(!publish_pod_registry(
                &registry,
                unsafe_uid,
                "/cg/path",
                PodSourceIps::default(),
                None,
            ));
        }

        // The guard fires before `create_dir_all`, so nothing was created and
        // no traversal target was written.
        assert!(
            !registry.exists(),
            "unsafe pod UID must not create the registry directory"
        );
        assert!(
            !dir.path().join("escape").exists(),
            "'..' in pod UID must not write outside the registry directory"
        );

        // remove_pod_registry shares the guard: an unsafe UID is a no-op even
        // when the directory exists with a sibling file.
        std::fs::create_dir_all(&registry).unwrap();
        let keep = registry.join("real-pod");
        std::fs::write(&keep, "x").unwrap();
        remove_pod_registry(&registry, "../real-pod");
        remove_pod_registry(&registry, "..");
        assert!(keep.exists(), "unsafe UID must not delete a sibling entry");
    }

    /// `apply_cni_request` ADD without Kubernetes metadata cannot decide
    /// enrollment, so it fails closed and touches nothing
    /// (GHSA-7x6j-vmqm-xx2v).
    #[test]
    fn apply_cni_request_add_without_metadata_fails_closed_and_skips_enrollment() {
        use crate::cni::rpc::{CniRpcRequest, CniRpcResponse, RpcVerb};
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let req = CniRpcRequest {
            verb: RpcVerb::Add,
            network_name: "ferrum-mesh".to_string(),
            pod_namespace: "default".to_string(),
            pod_name: "alpha".to_string(),
            pod_uid: Some("pod-uid-1".to_string()),
            container_id: "ctr-1".to_string(),
            ifname: Some("eth0".to_string()),
            netns_path: Some("/var/run/netns/cni-1".to_string()),
            valid_attachments: Vec::new(),
            pod_ips: Vec::new(),
        };
        let resp = apply_cni_request(&mut backend, &pod_states, &config, &metrics, &req);
        assert!(
            matches!(resp, CniRpcResponse::Error { .. }),
            "a metadata-free ADD must fail closed, got {resp:?}"
        );
        assert!(
            !pod_states.contains_key("pod-uid-1"),
            "a metadata-free ADD must not enroll"
        );
        assert_eq!(
            metrics.pods_enrolled.load(Ordering::Relaxed),
            0,
            "no BPF attach should fire on the metadata-free fallback path"
        );
    }

    #[test]
    fn apply_cni_request_add_without_metadata_does_not_unenroll_existing_pod() {
        use crate::cni::rpc::{CniRpcRequest, CniRpcResponse, RpcVerb};
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let ip = std::net::Ipv4Addr::new(10, 0, 0, 9);
        pod_states.insert(
            "pod-uid-1".to_string(),
            PodAttachmentState {
                pod_uid: "pod-uid-1".to_string(),
                pod_name: "alpha".to_string(),
                namespace: "default".to_string(),
                attached: true,
                pod_ip: Some(ip),
                pod_ip6: None,
                cgroup_path: None,
                veth_iface: None,
                include_ports_cgroup_ids: Vec::new(),
                include_ports_policy: None,
                workload_identity_cgroup_ids: Vec::new(),
                node_probe_ports: Vec::new(),
                inbound_redirect_ports: Vec::new(),
            },
        );
        let req = CniRpcRequest {
            verb: RpcVerb::Add,
            network_name: "ferrum-mesh".to_string(),
            pod_namespace: "default".to_string(),
            pod_name: "alpha".to_string(),
            pod_uid: Some("pod-uid-1".to_string()),
            container_id: "ctr-1".to_string(),
            ifname: Some("eth0".to_string()),
            netns_path: Some("/var/run/netns/cni-1".to_string()),
            valid_attachments: Vec::new(),
            pod_ips: Vec::new(),
        };

        let resp = apply_cni_request(&mut backend, &pod_states, &config, &metrics, &req);
        assert!(matches!(resp, CniRpcResponse::Error { .. }), "got {resp:?}");
        assert!(pod_states.contains_key("pod-uid-1"));
        assert!(backend.detached_pods.is_empty());
        assert_eq!(metrics.pods_unenrolled.load(Ordering::Relaxed), 0);
    }

    fn enrolled_pod_state(uid: &str) -> PodAttachmentState {
        PodAttachmentState {
            pod_uid: uid.to_string(),
            pod_name: "alpha".to_string(),
            namespace: "default".to_string(),
            pod_ip: None,
            pod_ip6: None,
            cgroup_path: Some("/sys/fs/cgroup/kubepods/poduid1".to_string()),
            veth_iface: Some("veth123".to_string()),
            attached: true,
            include_ports_cgroup_ids: Vec::new(),
            include_ports_policy: None,
            workload_identity_cgroup_ids: Vec::new(),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
        }
    }

    #[test]
    fn cni_add_during_relist_marks_tracked_pod_seen() {
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        pod_states.insert("pod-uid-1".to_string(), enrolled_pod_state("pod-uid-1"));
        let mut pod_sync = PodSyncState::Relisting(HashSet::new());

        // The CNI apply path reports the UID it actually enrolled.
        mark_relist_seen_from_cni_add(&mut pod_sync, Some("pod-uid-1"));

        let PodSyncState::Relisting(seen) = pod_sync else {
            panic!("relist in progress");
        };
        assert!(
            watcher_init_stale_uids(&pod_states, &seen).is_empty(),
            "CNI-enrolled pod should survive the current watcher InitDone sweep"
        );
    }

    #[test]
    fn unrelated_cni_add_during_relist_does_not_mask_stale_pod() {
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        pod_states.insert("pod-uid-1".to_string(), enrolled_pod_state("pod-uid-1"));
        let mut pod_sync = PodSyncState::Relisting(HashSet::new());

        // A CNI ADD that enrolled a *different* pod marks only that UID.
        mark_relist_seen_from_cni_add(&mut pod_sync, Some("pod-uid-2"));

        let PodSyncState::Relisting(seen) = pod_sync else {
            panic!("relist in progress");
        };
        assert_eq!(
            watcher_init_stale_uids(&pod_states, &seen),
            vec!["pod-uid-1".to_string()],
            "unrelated CNI ADD must not protect a stale watcher entry"
        );
    }

    #[test]
    fn cni_add_with_metadata_free_request_marks_enrolled_api_uid_seen() {
        // Codex finding: when the CRI omits K8S_POD_UID, the pod still enrolls
        // under the Kubernetes API metadata.uid. The relist-preservation must
        // mark *that* UID so InitDone does not tear the CNI fast-path enrollment
        // back down. `apply_cni_add_from_pod` surfaces the enrolled UID even
        // though `request.pod_uid` is None.
        use crate::cni::rpc::{CniRpcRequest, RpcVerb};
        use k8s_openapi::api::core::v1::{Pod, PodSpec, PodStatus};
        use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

        let _cni_guard = lock_cni_ownership_tests();
        crate::cni::ownership::reset_cni_ownership_store_for_tests();
        let _veth_guard = crate::ebpf::veth::tests::TestOverrideGuard::new("veth_test");
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let cgroup_root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(cgroup_root.path().join("kubepods/podapi-uid-x")).unwrap();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: cgroup_root.path().to_string_lossy().to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let pod = Pod {
            metadata: ObjectMeta {
                name: Some("alpha".to_string()),
                namespace: Some("default".to_string()),
                uid: Some("api-uid-x".to_string()),
                labels: Some(
                    [("ferrum.io/mesh".to_string(), "enabled".to_string())]
                        .into_iter()
                        .collect(),
                ),
                ..Default::default()
            },
            spec: Some(PodSpec::default()),
            status: Some(PodStatus {
                pod_ip: Some("10.0.0.9".to_string()),
                ..Default::default()
            }),
        };
        // CRI omitted the pod UID.
        let req = CniRpcRequest {
            verb: RpcVerb::Add,
            network_name: "ferrum-mesh".to_string(),
            pod_namespace: "default".to_string(),
            pod_name: "alpha".to_string(),
            pod_uid: None,
            container_id: "ctr-1".to_string(),
            ifname: Some("eth0".to_string()),
            netns_path: Some("/var/run/netns/cni-1".to_string()),
            valid_attachments: Vec::new(),
            pod_ips: Vec::new(),
        };

        let (response, enrolled_uid) =
            apply_cni_add_from_pod(&mut backend, &pod_states, &config, &metrics, &req, &pod);
        assert!(matches!(response, CniRpcResponse::Ok));
        assert_eq!(enrolled_uid.as_deref(), Some("api-uid-x"));
        assert!(pod_states.contains_key("api-uid-x"));

        // And it survives the InitDone sweep once marked.
        let mut pod_sync = PodSyncState::Relisting(HashSet::new());
        mark_relist_seen_from_cni_add(&mut pod_sync, enrolled_uid.as_deref());
        let PodSyncState::Relisting(seen) = pod_sync else {
            panic!("relist in progress");
        };
        assert!(watcher_init_stale_uids(&pod_states, &seen).is_empty());
        CNI_OWNED_ATTACHMENTS.remove(&cni_owned_attachment_key(
            &pod_states,
            "ferrum-mesh",
            "ctr-1",
            "eth0",
        ));
    }

    fn cni_add_test_config(cgroup_root: &std::path::Path) -> NodeAgentConfig {
        NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: cgroup_root.to_string_lossy().to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        }
    }

    fn cni_add_test_pod(
        uid: &str,
        opted_in: bool,
        status_pod_ip: Option<&str>,
    ) -> k8s_openapi::api::core::v1::Pod {
        use k8s_openapi::api::core::v1::{Pod, PodSpec, PodStatus};
        use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
        Pod {
            metadata: ObjectMeta {
                name: Some("alpha".to_string()),
                namespace: Some("default".to_string()),
                uid: Some(uid.to_string()),
                labels: opted_in.then(|| {
                    [("ferrum.io/mesh".to_string(), "enabled".to_string())]
                        .into_iter()
                        .collect()
                }),
                ..Default::default()
            },
            spec: Some(PodSpec::default()),
            status: Some(PodStatus {
                pod_ip: status_pod_ip.map(str::to_string),
                ..Default::default()
            }),
        }
    }

    fn cni_add_test_request(
        uid: Option<&str>,
        pod_ips: Vec<std::net::IpAddr>,
    ) -> crate::cni::rpc::CniRpcRequest {
        crate::cni::rpc::CniRpcRequest {
            verb: crate::cni::rpc::RpcVerb::Add,
            network_name: "ferrum-mesh".to_string(),
            pod_namespace: "default".to_string(),
            pod_name: "alpha".to_string(),
            pod_uid: uid.map(str::to_string),
            container_id: "ctr-ghsa".to_string(),
            ifname: Some("eth0".to_string()),
            netns_path: Some("/var/run/netns/cni-ghsa".to_string()),
            valid_attachments: Vec::new(),
            pod_ips,
        }
    }

    /// GHSA-7x6j-vmqm-xx2v: `status.podIP` is not published until after ADD
    /// returns, so the primary CNI's `prevResult` address carried on the
    /// request is what enrolls the pod at ADD. It also wins over a stale status
    /// address left by a previous sandbox.
    #[test]
    fn cni_add_enrolls_from_the_prev_result_address_before_status_has_one() {
        let _cni_guard = lock_cni_ownership_tests();
        crate::cni::ownership::reset_cni_ownership_store_for_tests();
        let _veth_guard = crate::ebpf::veth::tests::TestOverrideGuard::new("veth_test");
        for (uid, status_ip) in [("ghsa-uid-1", None), ("ghsa-uid-2", Some("10.0.0.5"))] {
            let mut backend = MockEbpfBackend::default();
            backend.load_programs().unwrap();
            let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
            let metrics = NodeAgentMetrics::default();
            let cgroup_root = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(cgroup_root.path().join(format!("kubepods/pod{uid}"))).unwrap();
            let config = cni_add_test_config(cgroup_root.path());
            let pod = cni_add_test_pod(uid, true, status_ip);
            let req = cni_add_test_request(
                Some(uid),
                vec![std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 9))],
            );

            let (response, enrolled_uid) =
                apply_cni_add_from_pod(&mut backend, &pod_states, &config, &metrics, &req, &pod);
            assert_eq!(response, crate::cni::rpc::CniRpcResponse::Ok, "{uid}");
            assert_eq!(enrolled_uid.as_deref(), Some(uid));
            let state = pod_states.get(uid).expect("enrolled at ADD");
            assert_eq!(
                state.pod_ip,
                Some(std::net::Ipv4Addr::new(10, 0, 0, 9)),
                "{uid}: the CNI allocation for this sandbox is the enrolled address"
            );
            drop(state);
            CNI_OWNED_ATTACHMENTS.remove(&cni_owned_attachment_key(
                &pod_states,
                "ferrum-mesh",
                "ctr-ghsa",
                "eth0",
            ));
        }
    }

    /// An operator who reads only the node-agent log must see which limit the
    /// pod exceeds, so the bound, count and limit are plain fields.
    #[test]
    fn cni_add_refusal_logs_the_port_limit_the_pod_exceeds() {
        use k8s_openapi::api::core::v1::{Container, PodSpec, Probe, TCPSocketAction};
        use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;

        let _cni_guard = lock_cni_ownership_tests();
        let store_dir = tempfile::tempdir().unwrap();
        configure_cni_ownership_store(Some(store_dir.path().join("cni-owned-attachments.v2")));
        let _veth_guard = crate::ebpf::veth::tests::TestOverrideGuard::new("veth_test");
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let cgroup_root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(cgroup_root.path().join("kubepods/podlimit-uid")).unwrap();
        let config = cni_add_test_config(cgroup_root.path());
        let mut pod = cni_add_test_pod("limit-uid", true, None);
        pod.spec = Some(PodSpec {
            containers: (0..65)
                .map(|offset| Container {
                    name: format!("app-{offset}"),
                    readiness_probe: Some(Probe {
                        tcp_socket: Some(TCPSocketAction {
                            port: IntOrString::Int(20000 + offset),
                            ..TCPSocketAction::default()
                        }),
                        ..Probe::default()
                    }),
                    ..Container::default()
                })
                .collect(),
            ..PodSpec::default()
        });
        let req = cni_add_test_request(
            Some("limit-uid"),
            vec![std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 9))],
        );

        let ((response, _), logs) = crate::modes::tests::capture_logs(|| {
            apply_cni_add_from_pod(&mut backend, &pod_states, &config, &metrics, &req, &pod)
        });
        assert_eq!(
            response,
            crate::cni::rpc::CniRpcResponse::Error {
                reason: "refusing CNI ownership claim for default/alpha: pod has 65 distinct \
                         probe ports, above the limit of 64"
                    .to_string(),
            }
        );
        let refusal = logs
            .lines()
            .find(|line| line.contains("CNI ADD refused"))
            .unwrap_or_else(|| panic!("no refusal logged: {logs}"));
        for field in [
            "namespace=default",
            "pod_name=alpha",
            "entries=\"distinct probe ports\"",
            "count=65",
            "limit=64",
        ] {
            assert!(refusal.contains(field), "{field} missing from: {refusal}");
        }
        assert!(cni_owned_claims_for_pod(&pod_states, "limit-uid").is_empty());

        crate::cni::ownership::reset_cni_ownership_store_for_tests();
    }

    /// GHSA-7x6j-vmqm-xx2v: an opted-in pod whose enrollment does not land (no
    /// dedicated host route for its address here) fails ADD closed instead of
    /// starting outside the mesh. A pod that is not opted in is unaffected.
    #[test]
    fn cni_add_fails_closed_when_an_opted_in_pod_does_not_enroll() {
        let _cni_guard = lock_cni_ownership_tests();
        crate::cni::ownership::reset_cni_ownership_store_for_tests();
        // No veth override: the production resolver finds no route to the
        // documentation address on the test host.
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let cgroup_root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(cgroup_root.path().join("kubepods/podghsa-no-route")).unwrap();
        let config = cni_add_test_config(cgroup_root.path());
        let address = vec![std::net::IpAddr::V4(std::net::Ipv4Addr::new(
            203, 0, 113, 78,
        ))];

        let pod = cni_add_test_pod("ghsa-no-route", true, None);
        let req = cni_add_test_request(Some("ghsa-no-route"), address.clone());
        let (response, enrolled_uid) =
            apply_cni_add_from_pod(&mut backend, &pod_states, &config, &metrics, &req, &pod);
        assert_eq!(
            response,
            crate::cni::rpc::CniRpcResponse::Error {
                reason: CNI_ADD_ENROLLMENT_INCOMPLETE_REASON.to_string(),
            }
        );
        assert!(enrolled_uid.is_none());
        assert!(!pod_states.contains_key("ghsa-no-route"));
        assert!(backend.tc_attachments.is_empty());
        forget_failed_pod_enrollment(&pod_state_key(&pod_states, "ghsa-no-route"));

        let pod = cni_add_test_pod("ghsa-not-meshed", false, None);
        let req = cni_add_test_request(Some("ghsa-not-meshed"), address);
        let (response, enrolled_uid) =
            apply_cni_add_from_pod(&mut backend, &pod_states, &config, &metrics, &req, &pod);
        assert_eq!(response, crate::cni::rpc::CniRpcResponse::Ok);
        assert!(enrolled_uid.is_none());
    }

    /// GHSA-7x6j-vmqm-xx2v: a CNI UID the API pod does not carry means the API
    /// view does not describe this sandbox yet; ADD fails closed rather than
    /// passing the sandbox through unevaluated.
    #[test]
    fn cni_add_with_mismatched_pod_uid_fails_closed() {
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let config = cni_add_test_config(std::path::Path::new("/nonexistent"));
        let pod = cni_add_test_pod("api-uid", true, None);
        let req = cni_add_test_request(Some("other-uid"), Vec::new());
        let (response, enrolled_uid) =
            apply_cni_add_from_pod(&mut backend, &pod_states, &config, &metrics, &req, &pod);
        assert!(
            matches!(response, crate::cni::rpc::CniRpcResponse::Error { .. }),
            "got {response:?}"
        );
        assert!(enrolled_uid.is_none());
        assert!(pod_states.is_empty());
    }

    /// A metadata-free ADD without a pod UID also fails closed: ferrum-cni
    /// passes a `Rejected` ADD through, which would start the pod unevaluated.
    #[test]
    fn apply_cni_request_add_without_pod_uid_fails_closed() {
        use crate::cni::rpc::{CniRpcRequest, CniRpcResponse, RpcVerb};
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let req = CniRpcRequest {
            verb: RpcVerb::Add,
            network_name: "ferrum-mesh".to_string(),
            pod_namespace: "default".to_string(),
            pod_name: "alpha".to_string(),
            pod_uid: None,
            container_id: "ctr-1".to_string(),
            ifname: Some("eth0".to_string()),
            netns_path: Some("/var/run/netns/cni-1".to_string()),
            valid_attachments: Vec::new(),
            pod_ips: Vec::new(),
        };
        let resp = apply_cni_request(&mut backend, &pod_states, &config, &metrics, &req);
        match resp {
            CniRpcResponse::Error { reason } => {
                assert!(
                    reason.contains("fails closed"),
                    "refusal should explain why; got: {reason}"
                );
            }
            other => panic!("expected Error, got {other:?}"),
        }
        assert!(pod_states.is_empty());
    }

    /// `apply_cni_request` DEL tears down BPF state for a pod the watcher
    /// previously enrolled. Idempotent: a second DEL is a no-op (still
    /// returns Ok) so kubelet retries are safe.
    #[test]
    fn apply_cni_request_del_unenrolls_and_is_idempotent() {
        use crate::cni::rpc::{CniRpcRequest, CniRpcResponse, RpcVerb};
        let mut backend = MockEbpfBackend::default();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        // Pre-populate as if the watcher had already enrolled the pod.
        pod_states.insert(
            "pod-uid-1".to_string(),
            PodAttachmentState {
                pod_uid: "pod-uid-1".to_string(),
                pod_name: "alpha".to_string(),
                namespace: "default".to_string(),
                pod_ip: None,
                pod_ip6: None,
                cgroup_path: Some("/sys/fs/cgroup/kubepods/poduid1".to_string()),
                veth_iface: Some("veth123".to_string()),
                attached: true,
                include_ports_cgroup_ids: Vec::new(),
                include_ports_policy: None,
                workload_identity_cgroup_ids: Vec::new(),
                node_probe_ports: Vec::new(),
                inbound_redirect_ports: Vec::new(),
            },
        );
        let req = CniRpcRequest {
            verb: RpcVerb::Del,
            network_name: "ferrum-mesh".to_string(),
            pod_namespace: "default".to_string(),
            pod_name: "alpha".to_string(),
            pod_uid: Some("pod-uid-1".to_string()),
            container_id: "ctr-1".to_string(),
            ifname: Some("eth0".to_string()),
            netns_path: None,
            valid_attachments: Vec::new(),
            pod_ips: Vec::new(),
        };
        let resp = apply_cni_request(&mut backend, &pod_states, &config, &metrics, &req);
        assert_eq!(resp, CniRpcResponse::Ok);
        assert!(
            !pod_states.contains_key("pod-uid-1"),
            "DEL should remove the pod-state entry"
        );
        assert_eq!(backend.detached_pods, vec!["pod-uid-1".to_string()]);

        // Idempotency: a second DEL is a no-op.
        let resp2 = apply_cni_request(&mut backend, &pod_states, &config, &metrics, &req);
        assert_eq!(
            resp2,
            CniRpcResponse::Ok,
            "second DEL still returns Ok so kubelet retries are safe"
        );
        // Backend should not detach again — `handle_pod_removed` short-
        // circuits on the empty state map.
        assert_eq!(
            backend.detached_pods,
            vec!["pod-uid-1".to_string()],
            "second DEL must not double-detach"
        );
    }

    /// `apply_cni_request` CHECK on a tracked pod returns Ok; CHECK on an
    /// untracked pod returns Rejected. Kubelet uses Rejected as a hint to
    /// replay ADD.
    #[test]
    fn apply_cni_request_check_distinguishes_tracked_and_untracked() {
        use crate::cni::ownership::reset_cni_ownership_store_for_tests;
        use crate::cni::rpc::{CniRpcRequest, CniRpcResponse, RpcVerb};
        let _cni_guard = lock_cni_ownership_tests();
        reset_cni_ownership_store_for_tests();
        let mut backend = MockEbpfBackend::default();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };

        // Untracked pod: CHECK is Rejected.
        let req = CniRpcRequest {
            verb: RpcVerb::Check,
            network_name: "ferrum-mesh".to_string(),
            pod_namespace: "default".to_string(),
            pod_name: "alpha".to_string(),
            pod_uid: Some("pod-uid-1".to_string()),
            container_id: "ctr-1".to_string(),
            ifname: Some("eth0".to_string()),
            netns_path: Some("/var/run/netns/cni-1".to_string()),
            valid_attachments: Vec::new(),
            pod_ips: Vec::new(),
        };
        match apply_cni_request(&mut backend, &pod_states, &config, &metrics, &req) {
            CniRpcResponse::Rejected { reason } => {
                assert!(
                    reason.contains("not currently enrolled"),
                    "expected enrollment-miss reason, got: {reason}"
                );
            }
            other => panic!("expected Rejected for untracked pod, got {other:?}"),
        }

        // Tracked pod: CHECK is Ok.
        pod_states.insert(
            "pod-uid-1".to_string(),
            PodAttachmentState {
                pod_uid: "pod-uid-1".to_string(),
                pod_name: "alpha".to_string(),
                namespace: "default".to_string(),
                pod_ip: None,
                pod_ip6: None,
                cgroup_path: None,
                veth_iface: None,
                attached: true,
                include_ports_cgroup_ids: Vec::new(),
                include_ports_policy: None,
                workload_identity_cgroup_ids: Vec::new(),
                node_probe_ports: Vec::new(),
                inbound_redirect_ports: Vec::new(),
            },
        );
        let resp = apply_cni_request(&mut backend, &pod_states, &config, &metrics, &req);
        assert_eq!(resp, CniRpcResponse::Ok);

        // An exact attachment claim for another pod must override the legacy
        // tracked-pod fallback and fail closed.
        pod_states.insert("pod-uid-2".to_string(), enrolled_pod_state("pod-uid-2"));
        remember_cni_owned_attachment(&pod_states, "pod-uid-2", "ferrum-mesh", "ctr-1", "eth0")
            .expect("remember foreign claim");
        assert!(matches!(
            apply_cni_request(&mut backend, &pod_states, &config, &metrics, &req),
            CniRpcResponse::Rejected { .. }
        ));
        CNI_OWNED_ATTACHMENTS.remove(&cni_owned_attachment_key(
            &pod_states,
            "ferrum-mesh",
            "ctr-1",
            "eth0",
        ));
    }

    #[test]
    fn apply_cni_request_status_succeeds_without_attachment_fields() {
        use crate::cni::rpc::{CniRpcRequest, CniRpcResponse, RpcVerb};

        // STATUS consults the process-global durable ownership store.
        let _cni_guard = lock_cni_ownership_tests();
        crate::cni::ownership::reset_cni_ownership_store_for_tests();
        let mut backend = MockEbpfBackend::default();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };

        let req = CniRpcRequest {
            verb: RpcVerb::Status,
            network_name: "ferrum-mesh".to_string(),
            pod_namespace: String::new(),
            pod_name: String::new(),
            pod_uid: None,
            container_id: String::new(),
            ifname: None,
            netns_path: None,
            valid_attachments: Vec::new(),
            pod_ips: Vec::new(),
        };
        assert_eq!(
            apply_cni_request(&mut backend, &pod_states, &config, &metrics, &req),
            CniRpcResponse::Ok
        );
        assert!(pod_states.is_empty(), "STATUS must not mutate enrollment");

        let mut malformed = req;
        malformed.container_id = "ctr-1".to_string();
        assert!(matches!(
            apply_cni_request(&mut backend, &pod_states, &config, &metrics, &malformed),
            CniRpcResponse::Error { .. }
        ));
    }

    #[test]
    fn apply_cni_gc_removes_only_stale_ferrum_owned_attachments_and_is_idempotent() {
        use crate::cni::ownership::reset_cni_ownership_store_for_tests;
        use crate::cni::rpc::{CniRpcRequest, CniRpcResponse, RpcVerb};
        use crate::cni::spec::CniValidAttachment;

        let _cni_guard = lock_cni_ownership_tests();
        reset_cni_ownership_store_for_tests();
        let mut backend = MockEbpfBackend::default();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };

        // Stale CNI-owned attachment (missed DEL / crash).
        pod_states.insert("stale-uid".to_string(), enrolled_pod_state("stale-uid"));
        remember_cni_owned_attachment(&pod_states, "stale-uid", "ferrum-mesh", "ctr-stale", "eth0")
            .expect("remember stale");

        // Still-valid CNI-owned attachment.
        pod_states.insert("live-uid".to_string(), enrolled_pod_state("live-uid"));
        remember_cni_owned_attachment(&pod_states, "live-uid", "ferrum-mesh", "ctr-live", "eth0")
            .expect("remember live");

        // Watcher-only enrollment: no CNI ownership record → GC must not touch it.
        pod_states.insert("watcher-uid".to_string(), enrolled_pod_state("watcher-uid"));

        // Foreign generation ownership key must never be swept by this runtime.
        CNI_OWNED_ATTACHMENTS.insert(
            "0xdeadbeef:foreign-uid".to_string(),
            CniOwnedAttachment {
                network_name: "ferrum-mesh".to_string(),
                container_id: "ctr-foreign".to_string(),
                ifname: "eth0".to_string(),
                pod_uid: "foreign-uid".to_string(),
                cleanup: DurableCniCleanupSnapshot {
                    attached: true,
                    pod_ip: None,
                    pod_ip6: None,
                    include_ports_cgroup_ids: Vec::new(),
                    workload_identity_cgroup_ids: Vec::new(),
                    node_probe_ports: Vec::new(),
                    inbound_redirect_ports: Vec::new(),
                },
            },
        );

        let req = CniRpcRequest {
            verb: RpcVerb::Gc,
            network_name: "ferrum-mesh".to_string(),
            pod_namespace: String::new(),
            pod_name: String::new(),
            pod_uid: None,
            container_id: String::new(),
            ifname: None,
            netns_path: None,
            valid_attachments: vec![CniValidAttachment {
                container_id: "ctr-live".to_string(),
                ifname: "eth0".to_string(),
            }],
            pod_ips: Vec::new(),
        };
        assert_eq!(
            apply_cni_request(&mut backend, &pod_states, &config, &metrics, &req),
            CniRpcResponse::Ok
        );
        assert!(
            !pod_states.contains_key("stale-uid"),
            "stale Ferrum CNI attachment must be removed"
        );
        assert!(
            backend.detached_pods.contains(&"stale-uid".to_string()),
            "stale pod must be detached"
        );
        assert!(
            pod_states.contains_key("live-uid"),
            "valid attachment must be preserved"
        );
        assert!(
            pod_states.contains_key("watcher-uid"),
            "watcher-only enrollment must be preserved (fail closed)"
        );
        assert!(
            CNI_OWNED_ATTACHMENTS.contains_key("0xdeadbeef:foreign-uid"),
            "foreign generation ownership must never be removed"
        );

        // Repeat GC is idempotent.
        assert_eq!(
            apply_cni_request(&mut backend, &pod_states, &config, &metrics, &req),
            CniRpcResponse::Ok
        );
        assert!(pod_states.contains_key("live-uid"));
        assert!(pod_states.contains_key("watcher-uid"));

        CNI_OWNED_ATTACHMENTS.remove(&cni_owned_attachment_key(
            &pod_states,
            "ferrum-mesh",
            "ctr-live",
            "eth0",
        ));
        CNI_OWNED_ATTACHMENTS.remove("0xdeadbeef:foreign-uid");
    }

    #[test]
    fn apply_cni_gc_is_network_scoped_and_preserves_shared_pod_capture() {
        use crate::cni::ownership::reset_cni_ownership_store_for_tests;
        use crate::cni::rpc::{CniRpcRequest, CniRpcResponse, RpcVerb};

        let _cni_guard = lock_cni_ownership_tests();
        reset_cni_ownership_store_for_tests();
        let mut backend = MockEbpfBackend::default();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        pod_states.insert("pod-uid".to_string(), enrolled_pod_state("pod-uid"));
        remember_cni_owned_attachment(&pod_states, "pod-uid", "network-a", "ctr-a", "eth0")
            .expect("remember network-a claim");
        remember_cni_owned_attachment(&pod_states, "pod-uid", "network-b", "ctr-b", "net1")
            .expect("remember network-b claim");

        let gc = |network_name: &str| CniRpcRequest {
            verb: RpcVerb::Gc,
            network_name: network_name.to_string(),
            pod_namespace: String::new(),
            pod_name: String::new(),
            pod_uid: None,
            container_id: String::new(),
            ifname: None,
            netns_path: None,
            valid_attachments: Vec::new(),
            pod_ips: Vec::new(),
        };
        assert_eq!(
            apply_cni_request(
                &mut backend,
                &pod_states,
                &config,
                &metrics,
                &gc("network-a"),
            ),
            CniRpcResponse::Ok
        );
        assert!(pod_states.contains_key("pod-uid"));
        assert!(backend.detached_pods.is_empty());
        let remaining = cni_owned_claims_for_pod(&pod_states, "pod-uid");
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].1.network_name, "network-b");

        assert_eq!(
            apply_cni_request(
                &mut backend,
                &pod_states,
                &config,
                &metrics,
                &gc("network-b"),
            ),
            CniRpcResponse::Ok
        );
        assert!(!pod_states.contains_key("pod-uid"));
        assert_eq!(backend.detached_pods, vec!["pod-uid".to_string()]);
        assert!(cni_owned_claims_for_pod(&pod_states, "pod-uid").is_empty());
    }

    #[test]
    fn apply_cni_gc_partial_failure_retains_ownership_until_retry_succeeds() {
        use crate::cni::ownership::reset_cni_ownership_store_for_tests;
        use crate::cni::rpc::{CniRpcRequest, CniRpcResponse, RpcVerb};
        use crate::cni::spec::CniValidAttachment;

        let _cni_guard = lock_cni_ownership_tests();
        reset_cni_ownership_store_for_tests();
        let mut backend = MockEbpfBackend {
            fail_detach_pod: true,
            ..MockEbpfBackend::default()
        };
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };

        pod_states.insert("stale-uid".to_string(), enrolled_pod_state("stale-uid"));
        remember_cni_owned_attachment(&pod_states, "stale-uid", "ferrum-mesh", "ctr-stale", "eth0")
            .expect("remember stale");
        let state_key = pod_state_key(&pod_states, "stale-uid");

        let req = CniRpcRequest {
            verb: RpcVerb::Gc,
            network_name: "ferrum-mesh".to_string(),
            pod_namespace: String::new(),
            pod_name: String::new(),
            pod_uid: None,
            container_id: String::new(),
            ifname: None,
            netns_path: None,
            valid_attachments: vec![CniValidAttachment {
                container_id: "ctr-live".to_string(),
                ifname: "eth0".to_string(),
            }],
            pod_ips: Vec::new(),
        };

        match apply_cni_request(&mut backend, &pod_states, &config, &metrics, &req) {
            CniRpcResponse::Error { .. } => {}
            other => panic!("first GC must fail when BPF detach is blocked, got {other:?}"),
        }
        assert!(
            !cni_owned_claims_for_pod(&pod_states, "stale-uid").is_empty(),
            "partial teardown must retain Ferrum CNI ownership"
        );
        assert!(
            has_pending_removal_blocking_failure(&state_key),
            "detach failure must remain a removal blocker"
        );
        assert!(
            !pod_states.contains_key("stale-uid"),
            "first GC must still remove the tracked pod state"
        );

        match apply_cni_request(&mut backend, &pod_states, &config, &metrics, &req) {
            CniRpcResponse::Error { .. } => {}
            other => {
                panic!("repeated GC must not report success while blockers remain, got {other:?}")
            }
        }
        assert!(
            !cni_owned_claims_for_pod(&pod_states, "stale-uid").is_empty(),
            "repeated GC must retain ownership until cleanup completes"
        );

        backend.fail_detach_pod = false;
        assert_eq!(
            apply_cni_request(&mut backend, &pod_states, &config, &metrics, &req),
            CniRpcResponse::Ok,
            "GC must succeed once pending detach retry clears"
        );
        assert!(
            cni_owned_claims_for_pod(&pod_states, "stale-uid").is_empty(),
            "successful cleanup must clear Ferrum CNI ownership"
        );
        assert!(!has_pending_removal_blocking_failure(&state_key));

        assert_eq!(
            apply_cni_request(&mut backend, &pod_states, &config, &metrics, &req),
            CniRpcResponse::Ok,
            "repeat GC after successful cleanup must be idempotent"
        );
    }

    #[test]
    fn apply_cni_gc_fences_only_failed_uid_and_cleans_independent_stale_uid() {
        use crate::cni::ownership::reset_cni_ownership_store_for_tests;
        use crate::cni::rpc::{CniRpcRequest, CniRpcResponse, RpcVerb};

        let _cni_guard = lock_cni_ownership_tests();
        reset_cni_ownership_store_for_tests();
        let mut backend = MockEbpfBackend::default();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };

        let fenced_uid = "fenced-stale-uid";
        let removable_uid = "removable-stale-uid";
        pod_states.insert(fenced_uid.to_string(), enrolled_pod_state(fenced_uid));
        pod_states.insert(removable_uid.to_string(), enrolled_pod_state(removable_uid));
        remember_cni_owned_attachment(&pod_states, fenced_uid, "ferrum-mesh", "ctr-fenced", "eth0")
            .expect("remember fenced stale claim");
        remember_cni_owned_attachment(
            &pod_states,
            removable_uid,
            "ferrum-mesh",
            "ctr-removable",
            "eth0",
        )
        .expect("remember removable stale claim");

        let fenced_state_key = pod_state_key(&pod_states, fenced_uid);
        let fenced_ip = std::net::Ipv4Addr::new(10, 244, 0, 41);
        remember_failed_pod_enrollment(
            &fenced_state_key,
            test_failed_enrollment_signature(fenced_ip, Some("/cg/fenced-stale-uid")),
            test_retryable_enrollment(fenced_uid, fenced_ip),
        );

        let response = apply_cni_request(
            &mut backend,
            &pod_states,
            &config,
            &metrics,
            &CniRpcRequest {
                verb: RpcVerb::Gc,
                network_name: "ferrum-mesh".to_string(),
                pod_namespace: String::new(),
                pod_name: String::new(),
                pod_uid: None,
                container_id: String::new(),
                ifname: None,
                netns_path: None,
                valid_attachments: Vec::new(),
                pod_ips: Vec::new(),
            },
        );
        match response {
            CniRpcResponse::Error { reason } => assert!(
                reason.contains("could not complete cleanup"),
                "GC must report deferred stale work after continuing: {reason}"
            ),
            other => panic!("GC with a fenced stale UID must report incomplete work: {other:?}"),
        }
        assert!(
            !pod_states.contains_key(removable_uid),
            "independent stale UID must be removed despite another UID's refresh failure"
        );
        assert!(
            backend.detached_pods.contains(&removable_uid.to_string()),
            "independent stale UID must complete backend teardown"
        );
        assert!(
            cni_owned_claims_for_pod(&pod_states, removable_uid).is_empty(),
            "independent stale UID ownership must clear"
        );
        assert!(
            pod_states.contains_key(fenced_uid),
            "failed-refresh UID must remain fenced"
        );
        assert!(
            !backend.detached_pods.contains(&fenced_uid.to_string()),
            "failed-refresh UID must not be torn down from unresolved evidence"
        );
        assert!(
            !cni_owned_claims_for_pod(&pod_states, fenced_uid).is_empty(),
            "failed-refresh UID ownership must remain for retry"
        );

        forget_failed_pod_enrollment(&fenced_state_key);
        CNI_OWNED_ATTACHMENTS.remove(&cni_owned_attachment_key(
            &pod_states,
            "ferrum-mesh",
            "ctr-fenced",
            "eth0",
        ));
    }

    #[test]
    fn apply_cni_gc_rejects_malformed_valid_attachments() {
        use crate::cni::ownership::reset_cni_ownership_store_for_tests;
        use crate::cni::rpc::{CniRpcRequest, CniRpcResponse, RpcVerb};
        use crate::cni::spec::CniValidAttachment;

        let _cni_guard = lock_cni_ownership_tests();
        reset_cni_ownership_store_for_tests();
        let mut backend = MockEbpfBackend::default();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        pod_states.insert("live-uid".to_string(), enrolled_pod_state("live-uid"));
        remember_cni_owned_attachment(&pod_states, "live-uid", "ferrum-mesh", "ctr-live", "eth0")
            .expect("remember live");

        let req = CniRpcRequest {
            verb: RpcVerb::Gc,
            network_name: "ferrum-mesh".to_string(),
            pod_namespace: String::new(),
            pod_name: String::new(),
            pod_uid: None,
            container_id: String::new(),
            ifname: None,
            netns_path: None,
            valid_attachments: vec![CniValidAttachment {
                container_id: "../escape".to_string(),
                ifname: "eth0".to_string(),
            }],
            pod_ips: Vec::new(),
        };
        match apply_cni_request(&mut backend, &pod_states, &config, &metrics, &req) {
            CniRpcResponse::Error { reason } => {
                assert!(
                    reason.contains("forbidden") || reason.contains("containerID"),
                    "expected hostile-input rejection, got: {reason}"
                );
                assert!(
                    !reason.contains("../escape"),
                    "validation error must not echo hostile input, got: {reason}"
                );
            }
            other => panic!("expected Error for malformed GC input, got {other:?}"),
        }
        assert!(
            pod_states.contains_key("live-uid"),
            "malformed GC must fail closed without removing state"
        );
        CNI_OWNED_ATTACHMENTS.remove(&cni_owned_attachment_key(
            &pod_states,
            "ferrum-mesh",
            "ctr-live",
            "eth0",
        ));
    }

    #[test]
    fn cni_ownership_rehydrates_across_restart_and_drives_gc() {
        use crate::cni::ownership::{
            DurableCniCleanupSnapshot, reset_cni_ownership_store_for_tests,
            store_durable_cni_ownership,
        };
        use crate::cni::rpc::{CniRpcRequest, CniRpcResponse, RpcVerb};

        let _cni_guard = lock_cni_ownership_tests();
        let dir = tempfile::tempdir().expect("tempdir");
        let store_path = dir.path().join("cni-owned-attachments.test.v2");
        let stale_ip = std::net::Ipv4Addr::new(10, 244, 0, 55);
        let stale_ip6 = "fd00::55".parse().unwrap();
        store_durable_cni_ownership(
            &store_path,
            &[DurableCniOwnershipRecord {
                network_name: "ferrum-mesh".into(),
                container_id: "ctr-stale".into(),
                ifname: "eth0".into(),
                pod_uid: "stale-uid".into(),
                cleanup: DurableCniCleanupSnapshot {
                    attached: true,
                    pod_ip: Some(stale_ip),
                    pod_ip6: Some(stale_ip6),
                    include_ports_cgroup_ids: vec![101],
                    workload_identity_cgroup_ids: vec![202],
                    node_probe_ports: vec![8080],
                    inbound_redirect_ports: vec![80],
                },
            }],
        )
        .expect("seed durable ownership");

        configure_cni_ownership_store(Some(store_path.clone()));
        let mut backend = MockEbpfBackend::default();
        backend
            .update_pod_ip(
                stale_ip,
                &PodInfo {
                    proxy_port: 15001,
                    capture_flags: 0,
                },
            )
            .unwrap();
        backend
            .update_pod_ip6(
                stale_ip6,
                &PodInfo {
                    proxy_port: 15001,
                    capture_flags: 0,
                },
            )
            .unwrap();
        backend.update_node_probe_port(stale_ip, 8080).unwrap();
        backend.update_node_probe_port6(stale_ip6, 8080).unwrap();
        backend
            .update_pod_include_ports(101, &IncludePortsPolicy::all())
            .unwrap();
        backend
            .update_workload_identity(202, &crate::ebpf::WorkloadIdentity::unknown())
            .unwrap();
        backend.update_pod_inbound_ports(stale_ip, &[80]).unwrap();

        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };

        // Simulate process restart: empty in-memory ownership + empty pod_states,
        // durable store still names the missed-DEL attachment and cleanup keys.
        rehydrate_cni_owned_attachments(&pod_states).expect("rehydrate");
        assert!(
            !cni_owned_claims_for_pod(&pod_states, "stale-uid").is_empty(),
            "restart must rehydrate Ferrum CNI ownership"
        );

        let req = CniRpcRequest {
            verb: RpcVerb::Gc,
            network_name: "ferrum-mesh".to_string(),
            pod_namespace: String::new(),
            pod_name: String::new(),
            pod_uid: None,
            container_id: String::new(),
            ifname: None,
            netns_path: None,
            valid_attachments: Vec::new(),
            pod_ips: Vec::new(),
        };
        assert_eq!(
            apply_cni_request(&mut backend, &pod_states, &config, &metrics, &req),
            CniRpcResponse::Ok
        );
        assert!(
            backend.detached_pods.contains(&"stale-uid".to_string()),
            "GC after rehydrate must detach the stale pod via durable cleanup snapshot"
        );
        assert!(
            !backend.pod_ips.contains_key(&stale_ip),
            "GC after rehydrate must remove the stale pod IPv4 map entry"
        );
        assert!(
            !backend.pod_ips6.contains_key(&stale_ip6),
            "GC after rehydrate must remove the stale pod IPv6 map entry"
        );
        assert!(
            !backend.node_probe_ports.contains(&(stale_ip, 8080)),
            "GC after rehydrate must remove node probe-port entries"
        );
        assert!(
            !backend.node_probe_ports6.contains(&(stale_ip6, 8080)),
            "GC after rehydrate must remove IPv6 node probe-port entries"
        );
        assert!(
            !backend.include_ports.contains_key(&101),
            "GC after rehydrate must remove includeOutboundPorts cgroup entries"
        );
        assert!(
            !backend.workload_identities.contains_key(&202),
            "GC after rehydrate must remove workload-identity cgroup entries"
        );
        assert!(
            !backend.pod_inbound_ports.contains(&(stale_ip, 80)),
            "GC after rehydrate must clear inbound redirect scope"
        );
        assert!(
            cni_owned_claims_for_pod(&pod_states, "stale-uid").is_empty(),
            "GC after rehydrate must clear stale ownership once cleanup completes"
        );
        let loaded =
            crate::cni::ownership::load_durable_cni_ownership(&store_path).expect("reload durable");
        assert!(
            loaded.is_empty(),
            "successful GC must clear durable ownership"
        );

        reset_cni_ownership_store_for_tests();
    }

    #[test]
    fn cni_ownership_rehydrated_partial_failure_retains_durable_until_retry() {
        use crate::cni::ownership::{
            DurableCniCleanupSnapshot, load_durable_cni_ownership,
            reset_cni_ownership_store_for_tests, store_durable_cni_ownership,
        };
        use crate::cni::rpc::{CniRpcRequest, CniRpcResponse, RpcVerb};

        let _cni_guard = lock_cni_ownership_tests();
        let dir = tempfile::tempdir().expect("tempdir");
        let store_path = dir.path().join("cni-owned-attachments.retry.v2");
        let stale_ip = std::net::Ipv4Addr::new(10, 244, 0, 77);
        store_durable_cni_ownership(
            &store_path,
            &[DurableCniOwnershipRecord {
                network_name: "ferrum-mesh".into(),
                container_id: "ctr-stale".into(),
                ifname: "eth0".into(),
                pod_uid: "stale-uid".into(),
                cleanup: DurableCniCleanupSnapshot {
                    attached: true,
                    pod_ip: Some(stale_ip),
                    pod_ip6: None,
                    include_ports_cgroup_ids: Vec::new(),
                    workload_identity_cgroup_ids: Vec::new(),
                    node_probe_ports: Vec::new(),
                    inbound_redirect_ports: Vec::new(),
                },
            }],
        )
        .expect("seed durable ownership");

        configure_cni_ownership_store(Some(store_path.clone()));
        let mut backend = MockEbpfBackend {
            fail_detach_pod: true,
            ..MockEbpfBackend::default()
        };
        backend
            .update_pod_ip(
                stale_ip,
                &PodInfo {
                    proxy_port: 15001,
                    capture_flags: 0,
                },
            )
            .unwrap();

        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };

        rehydrate_cni_owned_attachments(&pod_states).expect("rehydrate");
        let state_key = pod_state_key(&pod_states, "stale-uid");

        let req = CniRpcRequest {
            verb: RpcVerb::Gc,
            network_name: "ferrum-mesh".to_string(),
            pod_namespace: String::new(),
            pod_name: String::new(),
            pod_uid: None,
            container_id: String::new(),
            ifname: None,
            netns_path: None,
            valid_attachments: Vec::new(),
            pod_ips: Vec::new(),
        };

        match apply_cni_request(&mut backend, &pod_states, &config, &metrics, &req) {
            CniRpcResponse::Error { .. } => {}
            other => panic!("first GC after rehydrate must fail on detach blocker, got {other:?}"),
        }
        assert!(
            !cni_owned_claims_for_pod(&pod_states, "stale-uid").is_empty(),
            "partial teardown must retain in-memory ownership"
        );
        assert!(
            has_pending_removal_blocking_failure(&state_key),
            "detach failure must remain a removal blocker"
        );
        let retained = load_durable_cni_ownership(&store_path).expect("reload");
        assert_eq!(
            retained.len(),
            1,
            "partial failure must retain the durable cleanup snapshot"
        );
        assert!(
            backend.detached_pods.is_empty(),
            "failed detach must not record success"
        );

        backend.fail_detach_pod = false;
        assert_eq!(
            apply_cni_request(&mut backend, &pod_states, &config, &metrics, &req),
            CniRpcResponse::Ok,
            "GC must succeed once pending detach retry clears"
        );
        assert!(
            backend.detached_pods.contains(&"stale-uid".to_string()),
            "retry must actually detach the rehydrated stale pod"
        );
        assert!(
            !backend.pod_ips.contains_key(&stale_ip),
            "retry must remove the stale pod IP map entry"
        );
        assert!(
            cni_owned_claims_for_pod(&pod_states, "stale-uid").is_empty(),
            "successful cleanup must clear Ferrum CNI ownership"
        );
        assert!(
            load_durable_cni_ownership(&store_path)
                .expect("reload")
                .is_empty(),
            "successful cleanup must clear durable ownership"
        );

        reset_cni_ownership_store_for_tests();
    }

    #[test]
    fn cni_ownership_remember_rolls_back_when_durable_persist_fails() {
        use crate::cni::ownership::reset_cni_ownership_store_for_tests;
        use crate::tls::private_file::{PrivateFileFault, inject_private_file_fault_for_tests};

        let _cni_guard = lock_cni_ownership_tests();
        let dir = tempfile::tempdir().expect("tempdir");
        let store_path = dir.path().join("cni-owned-attachments.v2");
        configure_cni_ownership_store(Some(store_path));
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        pod_states.insert("pod-uid".to_string(), enrolled_pod_state("pod-uid"));
        let _fault = inject_private_file_fault_for_tests(PrivateFileFault::Sync);

        let err =
            remember_cni_owned_attachment(&pod_states, "pod-uid", "ferrum-mesh", "ctr-1", "eth0")
                .expect_err("persist fault must fail closed")
                .to_string();
        assert!(
            err.contains("I/O") || err.contains("ownership"),
            "sanitized persist failure, got: {err}"
        );
        assert!(
            cni_owned_claims_for_pod(&pod_states, "pod-uid").is_empty(),
            "failed durable claim must not leave in-memory ownership"
        );

        reset_cni_ownership_store_for_tests();
    }

    #[test]
    fn cni_ownership_claim_names_the_port_limit_a_pod_exceeds() {
        use crate::cni::ownership::reset_cni_ownership_store_for_tests;

        let _cni_guard = lock_cni_ownership_tests();
        let dir = tempfile::tempdir().expect("tempdir");
        configure_cni_ownership_store(Some(dir.path().join("cni-owned-attachments.v2")));
        let ports = |count: u16| {
            (0..count)
                .map(|offset| 20000 + offset)
                .collect::<Vec<u16>>()
        };
        let claim = |inbound: u16, probes: u16| {
            let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
            let mut state = enrolled_pod_state("pod-uid-limits");
            state.inbound_redirect_ports = ports(inbound);
            state.node_probe_ports = ports(probes);
            pod_states.insert("pod-uid-limits".to_string(), state);
            let result = remember_cni_owned_attachment(
                &pod_states,
                "pod-uid-limits",
                "ferrum-mesh",
                "ctr-limits",
                "eth0",
            );
            let claims = cni_owned_claims_for_pod(&pod_states, "pod-uid-limits");
            for (key, _) in &claims {
                CNI_OWNED_ATTACHMENTS.remove(key);
            }
            (result, claims.len())
        };

        let (result, claims) = claim(65, 0);
        assert_eq!(
            result
                .expect_err("65 redirect ports exceed the limit")
                .to_string(),
            "refusing CNI ownership claim for default/alpha: pod has 65 distinct TCP container \
             ports to redirect, above the limit of 64"
        );
        assert_eq!(claims, 0, "a refused claim must not stay in memory");

        let (result, claims) = claim(0, 65);
        assert_eq!(
            result
                .expect_err("65 probe ports exceed the limit")
                .to_string(),
            "refusing CNI ownership claim for default/alpha: pod has 65 distinct probe ports, \
             above the limit of 64"
        );
        assert_eq!(claims, 0, "a refused claim must not stay in memory");

        let (result, claims) = claim(64, 64);
        result.expect("a pod at both limits is claimed");
        assert_eq!(claims, 1);

        reset_cni_ownership_store_for_tests();
    }

    #[test]
    fn cni_ownership_inconsistent_detached_snapshot_fails_gc_closed() {
        use crate::cni::ownership::reset_cni_ownership_store_for_tests;
        use crate::cni::rpc::{CniRpcRequest, CniRpcResponse, RpcVerb};

        let _cni_guard = lock_cni_ownership_tests();
        let dir = tempfile::tempdir().expect("tempdir");
        let store_path = dir.path().join("cni-owned-attachments.v2");
        let stale_ip = std::net::Ipv4Addr::new(10, 244, 0, 99);
        let durable_bytes = br#"{"version":2,"attachments":[{"network_name":"ferrum-mesh","container_id":"ctr-stale","ifname":"eth0","pod_uid":"stale-uid","cleanup":{"attached":false,"pod_ip":"10.244.0.99","include_ports_cgroup_ids":[909]}}]}"#;
        std::fs::write(&store_path, durable_bytes).expect("seed inconsistent durable state");
        configure_cni_ownership_store(Some(store_path.clone()));
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let err = rehydrate_cni_owned_attachments(&pod_states).expect_err("reject");
        assert!(
            err.contains("invalid"),
            "expected sanitized rejection: {err}"
        );
        assert!(matches!(
            cni_ownership_store_state(),
            crate::cni::ownership::CniOwnershipStoreState::Rejected { .. }
        ));

        let mut backend = MockEbpfBackend::default();
        backend
            .update_pod_ip(
                stale_ip,
                &PodInfo {
                    proxy_port: 15001,
                    capture_flags: 0,
                },
            )
            .expect("seed persisted pod IP key");
        backend
            .update_pod_include_ports(909, &IncludePortsPolicy::all())
            .expect("seed persisted cgroup key");
        let metrics = NodeAgentMetrics::default();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        match apply_cni_request(
            &mut backend,
            &pod_states,
            &config,
            &metrics,
            &CniRpcRequest {
                verb: RpcVerb::Gc,
                network_name: "ferrum-mesh".to_string(),
                pod_namespace: String::new(),
                pod_name: String::new(),
                pod_uid: None,
                container_id: String::new(),
                ifname: None,
                netns_path: None,
                valid_attachments: Vec::new(),
                pod_ips: Vec::new(),
            },
        ) {
            CniRpcResponse::Error { reason } => {
                assert!(
                    reason.contains("rejected"),
                    "GC must fail closed on rejected durable state, got: {reason}"
                );
            }
            other => panic!("expected GC error, got {other:?}"),
        }
        assert!(
            backend.pod_ips.contains_key(&stale_ip),
            "rejected detached snapshot must not authorize skipping persisted pod-IP cleanup"
        );
        assert!(
            backend.include_ports.contains_key(&909),
            "rejected detached snapshot must not authorize skipping persisted cgroup cleanup"
        );
        let retained_durable_bytes = std::fs::read(&store_path).expect("durable ownership remains");
        assert_eq!(
            retained_durable_bytes.as_slice(),
            &durable_bytes[..],
            "failed GC must not drop the durable ownership document"
        );

        reset_cni_ownership_store_for_tests();
    }

    #[test]
    fn handle_pod_added_skips_duplicate() {
        let mut backend = MockEbpfBackend::default();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);

        pod_states.insert(
            "pod-uid-1".to_string(),
            PodAttachmentState {
                pod_uid: "pod-uid-1".to_string(),
                pod_name: "existing".to_string(),
                namespace: "default".to_string(),
                pod_ip: None,
                pod_ip6: None,
                cgroup_path: None,
                veth_iface: Some("veth-mock".to_string()),
                attached: true,
                include_ports_cgroup_ids: Vec::new(),
                include_ports_policy: None,
                workload_identity_cgroup_ids: Vec::new(),
                node_probe_ports: Vec::new(),
                inbound_redirect_ports: Vec::new(),
            },
        );
        let event = PodEvent {
            pod_uid: "pod-uid-1",
            pod_name: "duplicate",
            namespace: "default",
            service_account: None,
            labels: &labels,
            annotations: &HashMap::new(),
            pod_ip_str: None,
            pod_source_ips: PodSourceIps::default(),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-mock"),
            host_network: false,
        };

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        assert_eq!(pod_states.get("pod-uid-1").unwrap().pod_name, "existing");
    }

    #[test]
    fn handle_pod_added_reattaches_when_veth_changes_for_existing_pod() {
        use crate::cni::ownership::reset_cni_ownership_store_for_tests;
        let _cni_guard = lock_cni_ownership_tests();
        reset_cni_ownership_store_for_tests();
        let mut backend = MockEbpfBackend::default();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let cgroup_root = tempfile::tempdir().unwrap();
        let cgroup_path = cgroup_root.path().join("kubepods/podpod-uid-1");
        std::fs::create_dir_all(&cgroup_path).unwrap();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: cgroup_root.path().to_string_lossy().to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);

        pod_states.insert(
            "pod-uid-1".to_string(),
            PodAttachmentState {
                pod_uid: "pod-uid-1".to_string(),
                pod_name: "existing".to_string(),
                namespace: "default".to_string(),
                pod_ip: None,
                pod_ip6: None,
                cgroup_path: Some(cgroup_path.to_string_lossy().to_string()),
                veth_iface: Some("veth-old".to_string()),
                attached: true,
                include_ports_cgroup_ids: Vec::new(),
                include_ports_policy: None,
                workload_identity_cgroup_ids: Vec::new(),
                node_probe_ports: Vec::new(),
                inbound_redirect_ports: Vec::new(),
            },
        );
        remember_cni_owned_attachment(
            &pod_states,
            "pod-uid-1",
            "ferrum-mesh",
            "ctr-update",
            "eth0",
        )
        .expect("remember attachment before sandbox replacement");
        let ownership_key =
            cni_owned_attachment_key(&pod_states, "ferrum-mesh", "ctr-update", "eth0");

        let event = PodEvent {
            pod_uid: "pod-uid-1",
            pod_name: "sandbox-recreated",
            namespace: "default",
            service_account: None,
            labels: &labels,
            annotations: &HashMap::new(),
            pod_ip_str: Some("10.0.0.9"),
            pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.9")),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-new"),
            host_network: false,
        };

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        assert_eq!(backend.detached_pods, vec!["pod-uid-1".to_string()]);
        for direction in [TcAttachDirection::Ingress, TcAttachDirection::Egress] {
            assert!(
                backend
                    .tc_attachments
                    .iter()
                    .any(|(iface, program, actual_direction)| {
                        iface == "veth-new"
                            && program == "ferrum_tc_inbound"
                            && *actual_direction == direction
                    }),
                "expected {direction:?} tc attach on recreated veth"
            );
        }
        let state = pod_states.get("pod-uid-1").unwrap();
        assert_eq!(state.pod_name, "sandbox-recreated");
        assert_eq!(state.veth_iface.as_deref(), Some("veth-new"));
        drop(state);
        assert!(
            !CNI_OWNED_ATTACHMENTS.contains_key(&ownership_key),
            "sandbox replacement must retire the prior generation's CNI ownership"
        );
    }

    #[test]
    fn handle_pod_added_updates_existing_pod_ip() {
        use crate::cni::ownership::reset_cni_ownership_store_for_tests;
        let _cni_guard = lock_cni_ownership_tests();
        reset_cni_ownership_store_for_tests();
        let mut backend = MockEbpfBackend::default();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);

        pod_states.insert(
            "pod-uid-1".to_string(),
            PodAttachmentState {
                pod_uid: "pod-uid-1".to_string(),
                pod_name: "existing".to_string(),
                namespace: "default".to_string(),
                pod_ip: None,
                pod_ip6: None,
                cgroup_path: None,
                veth_iface: Some("veth-mock".to_string()),
                attached: true,
                include_ports_cgroup_ids: Vec::new(),
                include_ports_policy: None,
                workload_identity_cgroup_ids: Vec::new(),
                node_probe_ports: Vec::new(),
                inbound_redirect_ports: Vec::new(),
            },
        );
        remember_cni_owned_attachment(
            &pod_states,
            "pod-uid-1",
            "ferrum-mesh",
            "ctr-update",
            "eth0",
        )
        .expect("remember attachment before IP update");
        let ownership_key =
            cni_owned_attachment_key(&pod_states, "ferrum-mesh", "ctr-update", "eth0");

        let event = PodEvent {
            pod_uid: "pod-uid-1",
            pod_name: "existing",
            namespace: "default",
            service_account: None,
            labels: &labels,
            annotations: &HashMap::new(),
            pod_ip_str: Some("10.0.0.8"),
            pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.8")),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-mock"),
            host_network: false,
        };

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        let ip = std::net::Ipv4Addr::new(10, 0, 0, 8);
        assert_eq!(pod_states.get("pod-uid-1").unwrap().pod_ip, Some(ip));
        assert!(backend.pod_ips.contains_key(&ip));
        assert_eq!(metrics.attach_errors.load(Ordering::Relaxed), 0);
        assert_eq!(
            CNI_OWNED_ATTACHMENTS
                .get(&ownership_key)
                .expect("IP update must retain ownership")
                .cleanup
                .pod_ip,
            Some(ip)
        );
        CNI_OWNED_ATTACHMENTS.remove(&ownership_key);
    }

    #[test]
    fn existing_pod_ip_update_failure_keeps_partial_state_until_recovered() {
        let mut backend = MockEbpfBackend {
            fail_update_pod_ip: true,
            ..MockEbpfBackend::default()
        };
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        pod_states.insert(
            "pod-uid-1".to_string(),
            PodAttachmentState {
                pod_uid: "pod-uid-1".to_string(),
                pod_name: "existing".to_string(),
                namespace: "default".to_string(),
                pod_ip: None,
                pod_ip6: None,
                cgroup_path: None,
                veth_iface: Some("veth-mock".to_string()),
                attached: true,
                include_ports_cgroup_ids: Vec::new(),
                include_ports_policy: None,
                workload_identity_cgroup_ids: Vec::new(),
                node_probe_ports: Vec::new(),
                inbound_redirect_ports: Vec::new(),
            },
        );
        let event = PodEvent {
            pod_uid: "pod-uid-1",
            pod_name: "existing",
            namespace: "default",
            service_account: None,
            labels: &labels,
            annotations: &HashMap::new(),
            pod_ip_str: Some("10.0.0.8"),
            pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.8")),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-mock"),
            host_network: false,
        };

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        let state_key = pod_state_key(&pod_states, "pod-uid-1");
        let failure_key = CaptureFailureOp::PodIpUpdate(std::net::Ipv4Addr::new(10, 0, 0, 8));
        assert!(has_capture_failure(&state_key, &failure_key));
        assert_eq!(
            metrics.snapshot().capture_state,
            NODE_AGENT_CAPTURE_STATE_PARTIALLY_ATTACHED
        );
        clear_partial_capture_state_if_recovered(&pod_states, &metrics);
        assert_eq!(
            metrics.snapshot().capture_state,
            NODE_AGENT_CAPTURE_STATE_PARTIALLY_ATTACHED,
            "untracked pod-IP update failures must not be cleared by enrollment recovery checks"
        );

        backend.fail_update_pod_ip = false;
        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        assert_eq!(
            pod_states.get("pod-uid-1").unwrap().pod_ip,
            Some(std::net::Ipv4Addr::new(10, 0, 0, 8))
        );
        assert!(!has_capture_failure(&state_key, &failure_key));
        assert_eq!(
            metrics.snapshot().capture_state,
            NODE_AGENT_CAPTURE_STATE_READY
        );
        forget_pending_capture_failures_for_pod(&state_key);
    }

    #[test]
    fn pod_ip_remove_failure_keeps_partial_state_pending() {
        let mut backend = MockEbpfBackend {
            fail_remove_pod_ip: true,
            ..MockEbpfBackend::default()
        };
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let ip = std::net::Ipv4Addr::new(10, 0, 0, 8);
        pod_states.insert(
            "pod-uid-1".to_string(),
            PodAttachmentState {
                pod_uid: "pod-uid-1".to_string(),
                pod_name: "existing".to_string(),
                namespace: "default".to_string(),
                pod_ip: Some(ip),
                pod_ip6: None,
                cgroup_path: None,
                veth_iface: Some("veth-mock".to_string()),
                attached: true,
                include_ports_cgroup_ids: Vec::new(),
                include_ports_policy: None,
                workload_identity_cgroup_ids: Vec::new(),
                node_probe_ports: Vec::new(),
                inbound_redirect_ports: Vec::new(),
            },
        );
        backend
            .update_pod_ip(
                ip,
                &PodInfo {
                    proxy_port: 15001,
                    capture_flags: 0,
                },
            )
            .unwrap();

        let state_key = pod_state_key(&pod_states, "pod-uid-1");
        handle_pod_removed(&mut backend, &pod_states, &config, &metrics, "pod-uid-1");

        let failure_key = CaptureFailureOp::PodIpRemove(std::net::IpAddr::from([10, 0, 0, 8]));
        assert!(has_capture_failure(&state_key, &failure_key));
        assert_eq!(
            metrics.snapshot().capture_state,
            NODE_AGENT_CAPTURE_STATE_PARTIALLY_ATTACHED
        );
        clear_partial_capture_state_if_recovered(&pod_states, &metrics);
        assert_eq!(
            metrics.snapshot().capture_state,
            NODE_AGENT_CAPTURE_STATE_PARTIALLY_ATTACHED,
            "pod-IP removal failures can leave stale map entries and must keep degraded readiness"
        );

        backend.fail_remove_pod_ip = false;
        retry_pending_pod_ip_removals(&mut backend, &pod_states, &config, &metrics);

        assert!(!has_capture_failure(&state_key, &failure_key));
        assert!(
            !backend.pod_ips.contains_key(&ip),
            "retry must remove the stale pod-IP map entry"
        );
        assert_eq!(
            metrics.snapshot().capture_state,
            NODE_AGENT_CAPTURE_STATE_READY
        );
    }

    #[test]
    fn tracked_pod_ip_scope_clear_failure_stays_pending_until_retry() {
        for (family, ip_v4, ip_v6) in [
            (
                "ipv4",
                Some(std::net::Ipv4Addr::new(10, 0, 0, 31)),
                None::<std::net::Ipv6Addr>,
            ),
            (
                "ipv6",
                None::<std::net::Ipv4Addr>,
                Some("fd00::31".parse::<std::net::Ipv6Addr>().unwrap()),
            ),
        ] {
            let registry = tempfile::tempdir().unwrap();
            let mut capture_config = CaptureConfig::explicit(15006, 15001);
            capture_config.udp_capture_enabled = true;
            let config = NodeAgentConfig {
                node_name: "test-node".to_string(),
                capture_config,
                cgroup_root: "/nonexistent".to_string(),
                bpf_fs_path: "/nonexistent".to_string(),
                fallback_mode: FallbackMode::Fail,
                excluded_namespaces: HashSet::new(),
                capture_contract: CaptureContract::local_pod_defaults(),
                trust_domain: "cluster.local".to_string(),
                node_waypoint_pod_registry_dir: Some(registry.path().to_path_buf()),
            };
            let pod_uid = format!("pod-scope-clear-{family}");
            let pod_states = DashMap::new();
            pod_states.insert(
                pod_uid.clone(),
                PodAttachmentState {
                    pod_uid: pod_uid.clone(),
                    pod_name: pod_uid.clone(),
                    namespace: "default".to_string(),
                    pod_ip: ip_v4,
                    pod_ip6: ip_v6,
                    cgroup_path: Some(format!("/cg/{pod_uid}")),
                    veth_iface: Some("veth-scope".to_string()),
                    attached: true,
                    include_ports_cgroup_ids: Vec::new(),
                    include_ports_policy: None,
                    workload_identity_cgroup_ids: Vec::new(),
                    node_probe_ports: Vec::new(),
                    inbound_redirect_ports: vec![8080],
                },
            );
            let state_key = pod_state_key(&pod_states, &pod_uid);
            let mut backend = MockEbpfBackend {
                fail_clear_pod_inbound_ports: true,
                ..MockEbpfBackend::default()
            };
            if let Some(ip) = ip_v4 {
                backend
                    .update_pod_ip(ip, &PodInfo::for_capture(15001, true, true))
                    .unwrap();
                backend.update_pod_inbound_ports(ip, &[8080]).unwrap();
            }
            if let Some(ip) = ip_v6 {
                backend
                    .update_pod_ip6(ip, &PodInfo::for_capture(15001, true, true))
                    .unwrap();
                backend.update_pod_inbound_ports6(ip, &[8080]).unwrap();
            }
            let metrics = NodeAgentMetrics::default();

            handle_pod_removed(&mut backend, &pod_states, &config, &metrics, &pod_uid);

            let failure_key = CaptureFailureOp::PodIpRemove(
                ip_v4
                    .map(std::net::IpAddr::V4)
                    .or_else(|| ip_v6.map(std::net::IpAddr::V6))
                    .unwrap(),
            );
            assert!(
                has_capture_failure(&state_key, &failure_key),
                "scope clear failure must keep the durable pod_ip_remove key ({family})"
            );
            assert!(has_pending_removal_blocking_failure(&state_key));
            assert!(
                !registry
                    .path()
                    .join(".udp-gate-cleaned")
                    .join(&pod_uid)
                    .exists(),
                "UDP cleaned-gate handoff must wait for scope clear ({family})"
            );
            if let Some(ip) = ip_v4 {
                assert!(!backend.pod_ips.contains_key(&ip));
                assert!(backend.pod_inbound_ports.contains(&(ip, 8080)));
            }
            if let Some(ip) = ip_v6 {
                assert!(!backend.pod_ips6.contains_key(&ip));
                assert!(backend.pod_inbound_ports6.contains(&(ip, 8080)));
            }

            // Retry while clear still fails: pod-IP is already absent (ENOENT
            // path) but scope remains, so the pending key must stay.
            retry_pending_pod_ip_removals(&mut backend, &pod_states, &config, &metrics);
            assert!(
                has_capture_failure(&state_key, &failure_key),
                "retry must keep the pending key while scope clear fails ({family})"
            );
            assert!(
                !registry
                    .path()
                    .join(".udp-gate-cleaned")
                    .join(&pod_uid)
                    .exists()
            );

            backend.fail_clear_pod_inbound_ports = false;
            retry_pending_pod_ip_removals(&mut backend, &pod_states, &config, &metrics);

            assert!(!has_capture_failure(&state_key, &failure_key));
            if let Some(ip) = ip_v4 {
                assert!(!backend.pod_inbound_ports.contains(&(ip, 8080)));
            }
            if let Some(ip) = ip_v6 {
                assert!(!backend.pod_inbound_ports6.contains(&(ip, 8080)));
            }
            assert!(
                registry
                    .path()
                    .join(".udp-gate-cleaned")
                    .join(&pod_uid)
                    .is_file(),
                "successful scope-clear retry must complete the UDP handoff ({family})"
            );
            assert_eq!(
                metrics.snapshot().capture_state,
                NODE_AGENT_CAPTURE_STATE_READY
            );
        }
    }

    #[test]
    fn pre_enrollment_pod_ip_scope_clear_failure_stays_pending_until_retry() {
        for (family, ip_v4, ip_v6) in [
            (
                "ipv4",
                Some(std::net::Ipv4Addr::new(10, 0, 0, 32)),
                None::<std::net::Ipv6Addr>,
            ),
            (
                "ipv6",
                None::<std::net::Ipv4Addr>,
                Some("fd00::32".parse::<std::net::Ipv6Addr>().unwrap()),
            ),
        ] {
            let pod_states = DashMap::new();
            let pod_uid = format!("pod-pre-enroll-scope-{family}");
            let state_key = pod_state_key(&pod_states, &pod_uid);
            let mut backend = MockEbpfBackend {
                fail_clear_pod_inbound_ports: true,
                ..MockEbpfBackend::default()
            };
            let metrics = NodeAgentMetrics::default();
            if let Some(ip) = ip_v4 {
                backend
                    .update_pod_ip(ip, &PodInfo::for_capture(15001, true, true))
                    .unwrap();
                backend.update_pod_inbound_ports(ip, &[9090]).unwrap();
                remove_pre_enrollment_pod_ip_if_unowned(
                    &mut backend,
                    &pod_states,
                    &metrics,
                    &pod_uid,
                    ip,
                    "failed enrollment cleanup",
                );
            }
            if let Some(ip) = ip_v6 {
                backend
                    .update_pod_ip6(ip, &PodInfo::for_capture(15001, true, true))
                    .unwrap();
                backend.update_pod_inbound_ports6(ip, &[9090]).unwrap();
                remove_pre_enrollment_pod_ip6_if_unowned(
                    &mut backend,
                    &pod_states,
                    &metrics,
                    &pod_uid,
                    ip,
                    "failed enrollment cleanup",
                );
            }

            let failure_key = CaptureFailureOp::PodIpRemove(
                ip_v4
                    .map(std::net::IpAddr::V4)
                    .or_else(|| ip_v6.map(std::net::IpAddr::V6))
                    .unwrap(),
            );
            assert!(
                has_capture_failure(&state_key, &failure_key),
                "pre-enrollment scope clear failure must stay pending ({family})"
            );
            if let Some(ip) = ip_v4 {
                assert!(!backend.pod_ips.contains_key(&ip));
                assert!(backend.pod_inbound_ports.contains(&(ip, 9090)));
            }
            if let Some(ip) = ip_v6 {
                assert!(!backend.pod_ips6.contains_key(&ip));
                assert!(backend.pod_inbound_ports6.contains(&(ip, 9090)));
            }

            let config = NodeAgentConfig {
                node_name: "test-node".to_string(),
                capture_config: CaptureConfig::explicit(15006, 15001),
                cgroup_root: "/nonexistent".to_string(),
                bpf_fs_path: "/nonexistent".to_string(),
                fallback_mode: FallbackMode::Fail,
                excluded_namespaces: HashSet::new(),
                capture_contract: CaptureContract::local_pod_defaults(),
                trust_domain: "cluster.local".to_string(),
                node_waypoint_pod_registry_dir: None,
            };
            backend.fail_clear_pod_inbound_ports = false;
            retry_pending_pod_ip_removals(&mut backend, &pod_states, &config, &metrics);
            assert!(!has_capture_failure(&state_key, &failure_key));
            if let Some(ip) = ip_v4 {
                assert!(!backend.pod_inbound_ports.contains(&(ip, 9090)));
            }
            if let Some(ip) = ip_v6 {
                assert!(!backend.pod_inbound_ports6.contains(&(ip, 9090)));
            }
        }
    }

    #[test]
    fn node_probe_port_remove_failure_retries_stale_map_entry() {
        let mut backend = MockEbpfBackend {
            fail_remove_node_probe_port: true,
            ..MockEbpfBackend::default()
        };
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let ip = std::net::Ipv4Addr::new(10, 0, 0, 8);
        pod_states.insert(
            "pod-uid-1".to_string(),
            PodAttachmentState {
                pod_uid: "pod-uid-1".to_string(),
                pod_name: "existing".to_string(),
                namespace: "default".to_string(),
                pod_ip: Some(ip),
                pod_ip6: None,
                cgroup_path: None,
                veth_iface: Some("veth-mock".to_string()),
                attached: true,
                include_ports_cgroup_ids: Vec::new(),
                include_ports_policy: None,
                workload_identity_cgroup_ids: Vec::new(),
                node_probe_ports: vec![8080],
                inbound_redirect_ports: Vec::new(),
            },
        );
        backend.update_node_probe_port(ip, 8080).unwrap();

        let state_key = pod_state_key(&pod_states, "pod-uid-1");
        handle_pod_removed(&mut backend, &pod_states, &config, &metrics, "pod-uid-1");

        let failure_key = CaptureFailureOp::NodeProbePortRemove {
            ip: std::net::IpAddr::V4(ip),
            port: 8080,
        };
        assert!(has_capture_failure(&state_key, &failure_key));
        assert_eq!(
            metrics.snapshot().capture_state,
            NODE_AGENT_CAPTURE_STATE_PARTIALLY_ATTACHED
        );

        backend.fail_remove_node_probe_port = false;
        retry_pending_node_probe_port_removals(&mut backend, &pod_states, &config, &metrics);

        assert!(!has_capture_failure(&state_key, &failure_key));
        assert!(
            !backend.node_probe_ports.contains(&(ip, 8080)),
            "retry must remove stale probe-port map entry"
        );
        assert_eq!(
            metrics.snapshot().capture_state,
            NODE_AGENT_CAPTURE_STATE_READY
        );
    }

    #[test]
    fn pending_ipv6_pod_ip_remove_retry_removes_stale_map_entry() {
        let mut backend = MockEbpfBackend::default();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let ip: std::net::Ipv6Addr = "fd00::8".parse().unwrap();
        backend
            .update_pod_ip6(
                ip,
                &PodInfo {
                    proxy_port: 15001,
                    capture_flags: 0,
                },
            )
            .unwrap();

        let state_key = pod_state_key(&pod_states, "pod-uid-1");
        remember_capture_failure(
            &state_key,
            CaptureFailureOp::PodIpRemove(std::net::IpAddr::from(ip)),
        );
        let failure_key = CaptureFailureOp::PodIpRemove(std::net::IpAddr::from(ip));
        assert!(has_capture_failure(&state_key, &failure_key));

        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        retry_pending_pod_ip_removals(&mut backend, &pod_states, &config, &metrics);

        assert!(!has_capture_failure(&state_key, &failure_key));
        assert!(
            !backend.pod_ips6.contains_key(&ip),
            "retry must remove stale IPv6 pod map entries"
        );
    }

    #[test]
    fn pod_ip_remove_failure_clears_when_ip_is_reowned() {
        let mut backend = MockEbpfBackend {
            fail_remove_pod_ip: true,
            ..MockEbpfBackend::default()
        };
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let ip = std::net::Ipv4Addr::new(10, 0, 0, 8);
        pod_states.insert(
            "pod-uid-1".to_string(),
            PodAttachmentState {
                pod_uid: "pod-uid-1".to_string(),
                pod_name: "old".to_string(),
                namespace: "default".to_string(),
                pod_ip: Some(ip),
                pod_ip6: None,
                cgroup_path: None,
                veth_iface: Some("veth-mock".to_string()),
                attached: true,
                include_ports_cgroup_ids: Vec::new(),
                include_ports_policy: None,
                workload_identity_cgroup_ids: Vec::new(),
                node_probe_ports: Vec::new(),
                inbound_redirect_ports: Vec::new(),
            },
        );
        backend
            .update_pod_ip(
                ip,
                &PodInfo {
                    proxy_port: 15001,
                    capture_flags: 0,
                },
            )
            .unwrap();

        let old_state_key = pod_state_key(&pod_states, "pod-uid-1");
        handle_pod_removed(&mut backend, &pod_states, &config, &metrics, "pod-uid-1");

        let failure_key = CaptureFailureOp::PodIpRemove(std::net::IpAddr::from([10, 0, 0, 8]));
        assert!(has_capture_failure(&old_state_key, &failure_key));
        assert_eq!(
            metrics.snapshot().capture_state,
            NODE_AGENT_CAPTURE_STATE_PARTIALLY_ATTACHED
        );

        pod_states.insert(
            "pod-uid-2".to_string(),
            PodAttachmentState {
                pod_uid: "pod-uid-2".to_string(),
                pod_name: "new".to_string(),
                namespace: "default".to_string(),
                pod_ip: Some(ip),
                pod_ip6: None,
                cgroup_path: None,
                veth_iface: Some("veth-mock".to_string()),
                attached: true,
                include_ports_cgroup_ids: Vec::new(),
                include_ports_policy: None,
                workload_identity_cgroup_ids: Vec::new(),
                node_probe_ports: Vec::new(),
                inbound_redirect_ports: Vec::new(),
            },
        );

        retry_pending_pod_ip_removals(&mut backend, &pod_states, &config, &metrics);

        assert!(
            !has_capture_failure(&old_state_key, &failure_key),
            "re-owned pod IP should clear stale removal failure instead of keeping readiness degraded"
        );
        assert_eq!(
            metrics.snapshot().capture_state,
            NODE_AGENT_CAPTURE_STATE_READY
        );
    }

    #[test]
    fn handle_pod_added_keeps_old_ip_when_another_pod_owns_it() {
        let mut backend = MockEbpfBackend::default();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/nonexistent".to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let old_ip = std::net::Ipv4Addr::new(10, 0, 0, 5);
        let new_ip = std::net::Ipv4Addr::new(10, 0, 0, 8);

        for (pod_uid, veth) in [("pod-uid-1", "veth-a"), ("pod-uid-2", "veth-b")] {
            pod_states.insert(
                pod_uid.to_string(),
                PodAttachmentState {
                    pod_uid: pod_uid.to_string(),
                    pod_name: pod_uid.to_string(),
                    namespace: "default".to_string(),
                    pod_ip: Some(old_ip),
                    pod_ip6: None,
                    cgroup_path: None,
                    veth_iface: Some(veth.to_string()),
                    attached: true,
                    include_ports_cgroup_ids: Vec::new(),
                    include_ports_policy: None,
                    workload_identity_cgroup_ids: Vec::new(),
                    node_probe_ports: Vec::new(),
                    inbound_redirect_ports: Vec::new(),
                },
            );
        }
        backend
            .update_pod_ip(
                old_ip,
                &PodInfo {
                    proxy_port: 15001,
                    capture_flags: 0,
                },
            )
            .unwrap();

        let event = PodEvent {
            pod_uid: "pod-uid-1",
            pod_name: "existing",
            namespace: "default",
            service_account: None,
            labels: &labels,
            annotations: &HashMap::new(),
            pod_ip_str: Some("10.0.0.8"),
            pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.8")),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-a"),
            host_network: false,
        };

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        assert_eq!(pod_states.get("pod-uid-1").unwrap().pod_ip, Some(new_ip));
        assert_eq!(pod_states.get("pod-uid-2").unwrap().pod_ip, Some(old_ip));
        assert!(
            backend.pod_ips.contains_key(&old_ip),
            "old IP should stay mapped because pod-uid-2 still owns it"
        );
        assert!(backend.pod_ips.contains_key(&new_ip));
    }

    #[tokio::test]
    async fn handle_fallback_fail_returns_error() {
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/sys/fs/cgroup".to_string(),
            bpf_fs_path: "/sys/fs/bpf".to_string(),
            fallback_mode: FallbackMode::Fail,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let probe = kernel_probe::KernelProbeResult {
            kernel_release: "4.19.0".to_string(),
            meets_version_requirement: false,
            cgroup_v2_available: false,
            bpf_fs_available: false,
        };
        let metrics = NodeAgentMetrics::default();

        let error = handle_fallback(&config, &probe, &metrics)
            .await
            .expect_err("fail mode refuses startup");
        assert!(
            !error.to_string().contains("FALLBACK_MODE=iptables"),
            "fail mode must not steer operators to the withdrawn iptables fallback: {error}"
        );
        // Even in fail mode the gauge briefly records the reason before
        // the process exits — operators scraping during the failure window
        // (or in tests like this) get a structured diagnostic.
        assert_eq!(
            metrics.snapshot().topology_degraded_reason,
            Some("kernel_too_old"),
        );
    }

    #[tokio::test]
    async fn handle_fallback_records_cgroup_v1_reason() {
        // Newer kernel but cgroup v2 unavailable — the gauge must report
        // cgroup_v1 so dashboards route the operator to remount the cgroup
        // hierarchy rather than to upgrade the kernel.
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: "/sys/fs/cgroup".to_string(),
            bpf_fs_path: "/sys/fs/bpf".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let probe = kernel_probe::KernelProbeResult {
            kernel_release: "6.1.0".to_string(),
            meets_version_requirement: true,
            cgroup_v2_available: false,
            bpf_fs_available: true,
        };
        let metrics = NodeAgentMetrics::default();

        let result = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            handle_fallback(&config, &probe, &metrics),
        )
        .await
        .expect("handle_fallback should complete within timeout");

        assert!(result.is_err(), "the iptables fallback refuses startup");
        assert_eq!(
            metrics.snapshot().topology_degraded_reason,
            Some("cgroup_v1"),
        );
        assert_eq!(
            metrics.snapshot().capture_state,
            NODE_AGENT_CAPTURE_STATE_UNAVAILABLE,
        );
    }

    #[tokio::test]
    async fn admin_listener_http_port_zero_spawns_no_tasks() {
        let env_config = EnvConfig {
            node_agent_admin_enabled: true,
            admin_http_port: 0,
            // Explicitly disable HTTPS so the default 9443 port cannot look like
            // a half-configured HTTPS listener under the shared planner.
            admin_https_port: 0,
            ..EnvConfig::default()
        };
        let (shutdown_tx, _) =
            crate::overload::ShutdownSender::channel(std::time::Duration::from_secs(30));
        let startup_ready = Arc::new(AtomicBool::new(false));

        let handles = start_node_agent_admin_listeners(&env_config, &shutdown_tx, startup_ready)
            .await
            .expect("port zero should be accepted");

        assert!(handles.is_empty());
    }

    #[tokio::test]
    async fn admin_listener_default_disabled_spawns_no_tasks() {
        let env_config = EnvConfig::default();
        let (shutdown_tx, _) =
            crate::overload::ShutdownSender::channel(std::time::Duration::from_secs(30));
        let startup_ready = Arc::new(AtomicBool::new(false));

        let handles = start_node_agent_admin_listeners(&env_config, &shutdown_tx, startup_ready)
            .await
            .expect("disabled admin listener should be accepted");

        assert!(handles.is_empty());
    }

    #[tokio::test]
    async fn admin_listener_invalid_allowed_cidrs_returns_error() {
        let env_config = EnvConfig {
            node_agent_admin_enabled: true,
            admin_http_port: 18081,
            admin_allowed_cidrs: "not-a-cidr".to_string(),
            ..EnvConfig::default()
        };
        let (shutdown_tx, _) =
            crate::overload::ShutdownSender::channel(std::time::Duration::from_secs(30));
        let startup_ready = Arc::new(AtomicBool::new(false));

        let err = start_node_agent_admin_listeners(&env_config, &shutdown_tx, startup_ready)
            .await
            .expect_err("invalid CIDR should fail before spawning");

        assert!(err.to_string().contains("FERRUM_ADMIN_ALLOWED_CIDRS"));
    }

    #[tokio::test]
    async fn admin_listener_bind_failure_aborts_startup() {
        let blocker = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("reserve node-agent admin port");
        let blocked_port = blocker.local_addr().expect("reserved address").port();
        let env_config = EnvConfig {
            node_agent_admin_enabled: true,
            admin_http_port: blocked_port,
            ..EnvConfig::default()
        };
        let (shutdown_tx, _) =
            crate::overload::ShutdownSender::channel(std::time::Duration::from_secs(30));
        let startup_ready = Arc::new(AtomicBool::new(false));

        let err =
            start_node_agent_admin_listeners(&env_config, &shutdown_tx, startup_ready.clone())
                .await
                .expect_err("occupied admin port must abort node-agent startup");

        assert!(
            err.to_string()
                .contains("Node agent admin HTTP listener exited before completing startup"),
            "unexpected startup error: {err}"
        );
        assert!(
            !startup_ready.load(Ordering::Acquire),
            "a failed admin bind must not report node-agent ready"
        );
    }

    fn signals(bind_explicit: bool, cidrs: bool) -> AdminBindSignals {
        AdminBindSignals {
            bind_address_explicit: bind_explicit,
            allowed_cidrs_set: cidrs,
        }
    }

    #[test]
    fn decide_admin_bind_defaults_to_loopback_when_no_signals() {
        // Default unspecified bind + no auth, no allowlist, no explicit bind →
        // override to 127.0.0.1 to avoid exposing unauthenticated /metrics.
        let addr = decide_admin_bind_address("0.0.0.0", 9000, &signals(false, false))
            .expect("default 0.0.0.0 bind should be valid");
        assert_eq!(
            addr,
            std::net::SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), 9000)
        );
    }

    #[test]
    fn decide_admin_bind_respects_explicit_bind_address() {
        // Operator explicitly set FERRUM_ADMIN_BIND_ADDRESS=0.0.0.0 → respected.
        let addr = decide_admin_bind_address("0.0.0.0", 9000, &signals(true, false))
            .expect("explicit bind should be valid");
        assert_eq!(
            addr,
            std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 9000)
        );
    }

    #[test]
    fn decide_admin_bind_does_not_treat_jwt_secret_as_network_exposure_signal() {
        // /metrics and /health are unauthenticated, so JWT alone must not make
        // an unspecified listener network-reachable.
        let addr = decide_admin_bind_address("0.0.0.0", 9000, &signals(false, false))
            .expect("0.0.0.0 with only JWT should still be valid");
        assert_eq!(
            addr,
            std::net::SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), 9000)
        );
    }

    #[test]
    fn decide_admin_bind_respects_allowed_cidrs_signal() {
        // Allowlist configured → operator scoped network exposure, respect 0.0.0.0.
        let addr = decide_admin_bind_address("0.0.0.0", 9000, &signals(false, true))
            .expect("0.0.0.0 with allowed cidrs should be valid");
        assert_eq!(
            addr,
            std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 9000)
        );
    }

    #[test]
    fn decide_admin_bind_allowlist_only_binds_unspecified_over_loopback_default() {
        // Codex finding: with the admin bind defaulting to loopback, an
        // allowlist-only opt-in (no explicit FERRUM_ADMIN_BIND_ADDRESS) must
        // still expose /metrics by binding 0.0.0.0 (restricted by the allowlist),
        // not stay on the loopback default.
        let addr = decide_admin_bind_address("127.0.0.1", 9000, &signals(false, true))
            .expect("loopback default + allowlist should be valid");
        assert_eq!(
            addr,
            std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 9000),
            "allowlist opt-in must bind 0.0.0.0 even when the configured bind is the loopback default"
        );
    }

    #[test]
    fn decide_admin_bind_respects_explicit_loopback() {
        // Operator explicitly set FERRUM_ADMIN_BIND_ADDRESS=127.0.0.1 → respected.
        let addr = decide_admin_bind_address("127.0.0.1", 9000, &signals(true, false))
            .expect("loopback should be valid");
        assert_eq!(
            addr,
            std::net::SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), 9000)
        );
    }

    #[test]
    fn decide_admin_bind_respects_explicit_v6_unspecified() {
        // IPv6 :: with explicit-bind signal → respected (don't override).
        let addr = decide_admin_bind_address("::", 9000, &signals(true, false))
            .expect("explicit :: should be valid");
        assert_eq!(
            addr,
            std::net::SocketAddr::new(std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 9000)
        );
    }

    #[test]
    fn decide_admin_bind_overrides_v6_unspecified_with_no_signals() {
        // IPv6 :: with NO signals → also unsafe, override to loopback.
        let addr = decide_admin_bind_address("::", 9000, &signals(false, false))
            .expect("default :: bind should be valid");
        assert_eq!(
            addr,
            std::net::SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), 9000)
        );
    }

    /// Issue #7785: the no-signal warning fires for the default loopback bind
    /// too, not only when a non-loopback bind is pinned back to loopback.
    #[test]
    fn decide_admin_bind_warns_on_every_no_signal_bind() {
        const OPT_INS: &str = "FERRUM_ADMIN_ALLOWED_CIDRS=<cidr-list>";
        for (configured, signals, expect_warn) in [
            ("127.0.0.1", signals(false, false), true),
            ("::1", signals(false, false), true),
            ("0.0.0.0", signals(false, false), true),
            ("127.0.0.1", signals(true, false), false),
            ("127.0.0.1", signals(false, true), false),
        ] {
            let (addr, logs) = crate::modes::tests::capture_logs(|| {
                decide_admin_bind_address(configured, 9000, &signals).expect("valid bind")
            });
            assert!(
                addr.ip().is_loopback()
                    || signals.allowed_cidrs_set
                    || signals.bind_address_explicit
            );
            let warned = logs
                .lines()
                .any(|line| line.trim_start().starts_with("WARN") && line.contains(OPT_INS));
            assert_eq!(warned, expect_warn, "{configured} {signals:?}:\n{logs}");
        }
        // A configured loopback address is kept as is.
        let addr = decide_admin_bind_address("::1", 9000, &signals(false, false)).unwrap();
        assert_eq!(addr, "[::1]:9000".parse().unwrap());
    }

    #[test]
    fn decide_admin_bind_rejects_invalid_address() {
        let err = decide_admin_bind_address("not-an-ip", 9000, &signals(true, false))
            .expect_err("invalid IP should be rejected");
        assert!(err.to_string().contains("FERRUM_ADMIN_BIND_ADDRESS"));
    }

    // --- GAP-2K: per-pod includeOutboundPorts narrowing on eBPF capture ---

    fn annotations_with(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn parse_pod_include_outbound_ports_absent_returns_none() {
        let result = parse_pod_include_outbound_ports(&HashMap::new())
            .expect("absent annotation must not error");
        assert!(result.is_none());
    }

    #[test]
    fn parse_pod_include_outbound_ports_wildcard() {
        let annotations =
            annotations_with(&[("traffic.sidecar.istio.io/includeOutboundPorts", "*")]);
        let result = parse_pod_include_outbound_ports(&annotations)
            .expect("wildcard annotation parses")
            .expect("wildcard is not absent");
        assert!(result.all_ports);
    }

    #[test]
    fn parse_pod_include_outbound_ports_explicit_ports() {
        let annotations =
            annotations_with(&[("traffic.sidecar.istio.io/includeOutboundPorts", "5432,8080")]);
        let result = parse_pod_include_outbound_ports(&annotations)
            .expect("explicit ports parse")
            .expect("explicit ports are not absent");
        assert!(!result.all_ports);
        assert_eq!(result.ports, vec![5432, 8080]);
    }

    #[test]
    fn parse_pod_include_outbound_ports_merges_alias() {
        let annotations = annotations_with(&[
            ("traffic.sidecar.istio.io/includeOutboundPorts", "80"),
            ("ferrum.io/includeOutboundPorts", "443"),
        ]);
        let result = parse_pod_include_outbound_ports(&annotations)
            .expect("aliases merge")
            .expect("merged is not absent");
        assert_eq!(result.ports, vec![80, 443]);
    }

    #[test]
    fn parse_pod_include_outbound_ports_surfaces_errors() {
        let annotations =
            annotations_with(&[("traffic.sidecar.istio.io/includeOutboundPorts", "0")]);
        let err =
            parse_pod_include_outbound_ports(&annotations).expect_err("port 0 must be rejected");
        assert!(err.contains("includeOutboundPorts"));
    }

    #[test]
    fn include_outbound_ports_to_policy_wildcard() {
        let include = IncludeOutboundPorts {
            all_ports: true,
            ports: Vec::new(),
        };
        let policy = include_outbound_ports_to_policy("pod-uid", &include);
        assert!(policy.is_all_ports());
    }

    #[test]
    fn include_outbound_ports_to_policy_explicit() {
        let include = IncludeOutboundPorts {
            all_ports: false,
            ports: vec![80, 443, 5432],
        };
        let policy = include_outbound_ports_to_policy("pod-uid", &include);
        assert!(!policy.is_all_ports());
        assert_eq!(policy.port_count, 3);
        assert_eq!(&policy.ports[..3], &[80, 443, 5432]);
    }

    #[test]
    fn include_outbound_ports_to_policy_captures_all_when_over_cap() {
        let ports = (1..=INCLUDE_PORTS_MAX as u16 + 1).collect::<Vec<_>>();
        let include = IncludeOutboundPorts {
            all_ports: false,
            ports,
        };
        let policy = include_outbound_ports_to_policy("pod-uid", &include);
        assert_eq!(policy, IncludePortsPolicy::all());
    }

    #[test]
    fn handle_pod_added_writes_include_ports_for_annotated_pod() {
        let _veth_guard = crate::ebpf::veth::tests::TestOverrideGuard::new("veth_test");
        // End-to-end happy path: an annotated pod gets a per-cgroup
        // includeOutboundPorts entry in the mock BPF backend keyed by the
        // resolved cgroup's inode (since this test uses a real tempdir for
        // the cgroup path, the inode is deterministic per-run via stat()).
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let cgroup_root = tempfile::tempdir().unwrap();
        let cgroup_path = cgroup_root.path().join("kubepods/podpod-uid-1");
        std::fs::create_dir_all(&cgroup_path).unwrap();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: cgroup_root.path().to_string_lossy().to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let annotations =
            annotations_with(&[("traffic.sidecar.istio.io/includeOutboundPorts", "5432,8080")]);
        let event = PodEvent {
            pod_uid: "pod-uid-1",
            pod_name: "test-pod",
            namespace: "default",
            service_account: None,
            labels: &labels,
            annotations: &annotations,
            pod_ip_str: Some("10.0.0.5"),
            pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.5")),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-mock"),
            host_network: false,
        };

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        let state = pod_states.get("pod-uid-1").expect("pod enrolled");
        let cgroup_id = state
            .include_ports_cgroup_ids
            .first()
            .copied()
            .expect("cgroup id stashed for annotated pod");
        let policy = backend
            .include_ports
            .get(&cgroup_id)
            .expect("BPF map populated for annotated pod");
        assert!(!policy.is_all_ports());
        assert_eq!(policy.port_count, 2);
        assert_eq!(&policy.ports[..2], &[5432, 8080]);
    }

    #[cfg(unix)]
    #[test]
    fn handle_pod_added_writes_include_ports_under_container_cgroup_leaves() {
        use std::os::unix::fs::MetadataExt;

        // Finding-1 regression: the connect4/connect6 gate looks up
        // FERRUM_INCLUDE_PORTS by `bpf_get_current_cgroup_id()` (the container
        // leaf cgroup), so the policy must be written under the container
        // cgroup inodes, not only the pod inode, or per-pod port narrowing
        // silently never engages on real pods.
        let _veth_guard = crate::ebpf::veth::tests::TestOverrideGuard::new("veth_test");
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();

        let cgroup_root = tempfile::tempdir().unwrap();
        let pod_uid = "pod-uid-1";
        let pod_cgroup = cgroup_root.path().join(format!("kubepods/pod{pod_uid}"));
        let container_cgroup = pod_cgroup.join("crio-abc123.scope");
        std::fs::create_dir_all(&container_cgroup).unwrap();

        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: cgroup_root.path().to_string_lossy().to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let annotations =
            annotations_with(&[("traffic.sidecar.istio.io/includeOutboundPorts", "5432,8080")]);
        let event = PodEvent {
            pod_uid,
            pod_name: "test-pod",
            namespace: "default",
            service_account: None,
            labels: &labels,
            annotations: &annotations,
            pod_ip_str: Some("10.0.0.5"),
            pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.5")),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-mock"),
            host_network: false,
        };

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        let pod_ino = std::fs::metadata(&pod_cgroup).unwrap().ino();
        let container_ino = std::fs::metadata(&container_cgroup).unwrap().ino();

        // The container leaf inode — the id the gate actually looks up — must
        // carry the narrowing policy, alongside the pod inode.
        let leaf_policy = backend
            .include_ports
            .get(&container_ino)
            .expect("includeOutboundPorts must be written under the container leaf inode");
        assert_eq!(leaf_policy.port_count, 2);
        assert!(backend.include_ports.contains_key(&pod_ino));

        let state = pod_states.get(pod_uid).unwrap();
        assert!(state.include_ports_cgroup_ids.contains(&container_ino));
        assert!(state.include_ports_cgroup_ids.contains(&pod_ino));
    }

    #[cfg(unix)]
    #[test]
    fn reconcile_enrolls_late_container_include_ports_under_unchanged_policy() {
        use std::os::unix::fs::MetadataExt;

        // Finding regression: a container leaf cgroup that appears AFTER the
        // initial pod event (the common case — containers start once the pod
        // cgroup exists) must pick up the includeOutboundPorts policy even
        // though the annotation is unchanged. The reconcile re-walks the tree on
        // every event, so a later Modified event enrolls the new leaf.
        let _veth_guard = crate::ebpf::veth::tests::TestOverrideGuard::new("veth_test");
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();

        let cgroup_root = tempfile::tempdir().unwrap();
        let pod_uid = "pod-uid-1";
        let pod_cgroup = cgroup_root.path().join(format!("kubepods/pod{pod_uid}"));
        // Only the pod cgroup exists at the initial event — no container yet.
        std::fs::create_dir_all(&pod_cgroup).unwrap();

        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: cgroup_root.path().to_string_lossy().to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let annotations =
            annotations_with(&[("traffic.sidecar.istio.io/includeOutboundPorts", "5432,8080")]);
        let event = PodEvent {
            pod_uid,
            pod_name: "test-pod",
            namespace: "default",
            service_account: None,
            labels: &labels,
            annotations: &annotations,
            pod_ip_str: Some("10.0.0.5"),
            pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.5")),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-mock"),
            host_network: false,
        };

        // Initial enrollment: only the pod inode is present.
        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);
        let pod_ino = std::fs::metadata(&pod_cgroup).unwrap().ino();
        assert!(backend.include_ports.contains_key(&pod_ino));

        // A container starts AFTER enrollment, creating its leaf cgroup.
        let container_cgroup = pod_cgroup.join("crio-late.scope");
        std::fs::create_dir_all(&container_cgroup).unwrap();
        let container_ino = std::fs::metadata(&container_cgroup).unwrap().ino();
        assert!(
            !backend.include_ports.contains_key(&container_ino),
            "the late container leaf is not enrolled until the next reconcile"
        );

        // A subsequent Modified event with the SAME annotation must still enroll
        // the new leaf (the reconcile re-walks despite the unchanged policy).
        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        let leaf_policy = backend
            .include_ports
            .get(&container_ino)
            .expect("late container leaf must be enrolled on reconcile under unchanged policy");
        assert_eq!(leaf_policy.port_count, 2);
        let state = pod_states.get(pod_uid).unwrap();
        assert!(state.include_ports_cgroup_ids.contains(&container_ino));
        assert!(state.include_ports_cgroup_ids.contains(&pod_ino));
    }

    #[test]
    fn handle_pod_added_wildcard_annotation_writes_all_ports() {
        // See note on `handle_pod_added_enrolls_matching_pod` for why
        // this guard is required.
        let _veth_guard = crate::ebpf::veth::tests::TestOverrideGuard::new("veth_test");
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let cgroup_root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(cgroup_root.path().join("kubepods/podpod-uid-1")).unwrap();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: cgroup_root.path().to_string_lossy().to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let annotations =
            annotations_with(&[("traffic.sidecar.istio.io/includeOutboundPorts", "*")]);
        let event = PodEvent {
            pod_uid: "pod-uid-1",
            pod_name: "test-pod",
            namespace: "default",
            service_account: None,
            labels: &labels,
            annotations: &annotations,
            pod_ip_str: Some("10.0.0.5"),
            pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.5")),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-mock"),
            host_network: false,
        };

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        let state = pod_states.get("pod-uid-1").expect("pod enrolled");
        let cgroup_id = state
            .include_ports_cgroup_ids
            .first()
            .copied()
            .expect("cgroup id stashed for wildcard annotation");
        let policy = backend
            .include_ports
            .get(&cgroup_id)
            .expect("BPF map populated for wildcard annotation");
        assert!(policy.is_all_ports());
    }

    #[test]
    fn handle_pod_added_unannotated_skips_include_ports_map() {
        // No annotation → no BPF map entry → no cgroup_id stashed. This is
        // the regression guard for the BPF fail-open path: pods without
        // includeOutboundPorts must remain captured exactly as they were
        // before GAP-2K.
        let _veth_guard = crate::ebpf::veth::tests::TestOverrideGuard::new("veth_test");
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let cgroup_root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(cgroup_root.path().join("kubepods/podpod-uid-1")).unwrap();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: cgroup_root.path().to_string_lossy().to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let event = PodEvent {
            pod_uid: "pod-uid-1",
            pod_name: "test-pod",
            namespace: "default",
            service_account: None,
            labels: &labels,
            annotations: &HashMap::new(),
            pod_ip_str: Some("10.0.0.5"),
            pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.5")),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-mock"),
            host_network: false,
        };

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        let state = pod_states.get("pod-uid-1").expect("pod enrolled");
        assert!(
            state.include_ports_cgroup_ids.is_empty(),
            "unannotated pod must not stash a cgroup id"
        );
        assert!(
            backend.include_ports.is_empty(),
            "unannotated pod must not write to FERRUM_INCLUDE_PORTS"
        );
    }

    #[test]
    fn handle_pod_added_malformed_annotation_does_not_block_enrollment() {
        // Malformed annotation → log a warning, leave the pod un-narrowed,
        // continue enrolling it. This matches the rest of the
        // node-agent's "degrade gracefully" policy.
        let _veth_guard = crate::ebpf::veth::tests::TestOverrideGuard::new("veth_test");
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let cgroup_root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(cgroup_root.path().join("kubepods/podpod-uid-1")).unwrap();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: cgroup_root.path().to_string_lossy().to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let annotations =
            annotations_with(&[("traffic.sidecar.istio.io/includeOutboundPorts", "bogus")]);
        let event = PodEvent {
            pod_uid: "pod-uid-1",
            pod_name: "test-pod",
            namespace: "default",
            service_account: None,
            labels: &labels,
            annotations: &annotations,
            pod_ip_str: Some("10.0.0.5"),
            pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.5")),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-mock"),
            host_network: false,
        };

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);

        let state = pod_states.get("pod-uid-1").expect("pod still enrolls");
        assert!(state.attached);
        assert!(
            state.include_ports_cgroup_ids.is_empty(),
            "malformed annotation must not write a BPF entry"
        );
        assert!(backend.include_ports.is_empty());
    }

    #[test]
    fn handle_pod_removed_removes_include_ports_entry() {
        let _veth_guard = crate::ebpf::veth::tests::TestOverrideGuard::new("veth_test");
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let cgroup_root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(cgroup_root.path().join("kubepods/podpod-uid-1")).unwrap();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: cgroup_root.path().to_string_lossy().to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let labels = HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())]);
        let annotations =
            annotations_with(&[("traffic.sidecar.istio.io/includeOutboundPorts", "5432")]);
        let event = PodEvent {
            pod_uid: "pod-uid-1",
            pod_name: "test-pod",
            namespace: "default",
            service_account: None,
            labels: &labels,
            annotations: &annotations,
            pod_ip_str: Some("10.0.0.5"),
            pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.5")),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-mock"),
            host_network: false,
        };

        handle_pod_added(&mut backend, &pod_states, &config, &metrics, &event);
        assert_eq!(backend.include_ports.len(), 1, "entry must be written");

        handle_pod_removed(&mut backend, &pod_states, &config, &metrics, "pod-uid-1");
        assert!(
            backend.include_ports.is_empty(),
            "removal must drop the include-ports entry"
        );
        assert!(!pod_states.contains_key("pod-uid-1"));
    }

    // --- T4-B: mid-life pod annotation updates (extends GAP-2K) ---
    //
    // `Event::Apply` from kube-rs covers both newly-added and modified pods,
    // so `handle_pod_added` is the watcher's single entry point for both.
    // The tests below exercise the diff-and-apply path inside the
    // "already enrolled" branch (`reconcile_existing_pod_include_ports`)
    // by calling `handle_pod_added` twice with the same `pod_uid` but
    // different annotations, simulating what kube-rs would emit for a
    // `kubectl annotate pod ...` against a live pod.

    /// Build the standard test config + cgroup tempdir layout used by
    /// every T4-B handle_pod_added round-trip test. Returns the tempdir
    /// (so the test scope keeps it alive), the resolved cgroup root
    /// path, and a `NodeAgentConfig` pointing at it.
    fn t4b_test_config(pod_uid: &str) -> (tempfile::TempDir, NodeAgentConfig) {
        let cgroup_root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(cgroup_root.path().join(format!("kubepods/pod{pod_uid}"))).unwrap();
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config: CaptureConfig::explicit(15006, 15001),
            cgroup_root: cgroup_root.path().to_string_lossy().to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Iptables,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        (cgroup_root, config)
    }

    /// Build a `PodEvent` referencing the supplied labels/annotations.
    /// Encapsulated so each T4-B test reads as "annotate this pod and
    /// run handle_pod_added" without inlining the same struct literal
    /// every time.
    fn t4b_pod_event<'a>(
        pod_uid: &'a str,
        labels: &'a HashMap<String, String>,
        annotations: &'a HashMap<String, String>,
    ) -> PodEvent<'a> {
        PodEvent {
            pod_uid,
            pod_name: "test-pod",
            namespace: "default",
            service_account: None,
            labels,
            annotations,
            pod_ip_str: Some("10.0.0.5"),
            pod_source_ips: PodSourceIps::from_primary_str(Some("10.0.0.5")),
            node_probe_ports: Vec::new(),
            inbound_redirect_ports: Vec::new(),
            veth_iface_override: Some("veth-mock"),
            host_network: false,
        }
    }

    fn t4b_mesh_labels() -> HashMap<String, String> {
        HashMap::from([("ferrum.io/mesh".to_string(), "enabled".to_string())])
    }

    #[test]
    fn handle_pod_updated_with_same_annotation_is_no_op() {
        // Diff-skip regression guard: Modified events fire many times
        // for unrelated reasons (status updates, condition flips, image
        // pull progress). If we wrote the BPF map on every Modified
        // event we'd burn syscalls and produce log noise.
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let (_cgroup_root, config) = t4b_test_config("pod-uid-1");
        let labels = t4b_mesh_labels();
        let annotations =
            annotations_with(&[("traffic.sidecar.istio.io/includeOutboundPorts", "80")]);

        // First Apply (the "added" event).
        handle_pod_added(
            &mut backend,
            &pod_states,
            &config,
            &metrics,
            &t4b_pod_event("pod-uid-1", &labels, &annotations),
        );
        assert_eq!(backend.include_ports.len(), 1, "initial write must occur");
        let snapshot_before = backend.include_ports.clone();

        // Second Apply with identical annotations (the "modified-but-
        // unchanged" event).
        handle_pod_added(
            &mut backend,
            &pod_states,
            &config,
            &metrics,
            &t4b_pod_event("pod-uid-1", &labels, &annotations),
        );

        assert_eq!(
            backend.include_ports, snapshot_before,
            "identical annotations must not mutate the BPF map"
        );
        assert_eq!(
            metrics
                .pod_annotation_updates_applied
                .load(Ordering::Relaxed),
            0,
            "no-op diff must not bump the applied counter"
        );
        assert_eq!(
            metrics
                .pod_annotation_updates_failed
                .load(Ordering::Relaxed),
            0
        );
    }

    #[test]
    fn handle_pod_updated_explicit_to_explicit_writes_new_ports() {
        // `80` → `80,443`: the parser sorts/dedupes, so the second policy
        // genuinely differs. The mock backend's HashMap-shaped
        // `include_ports` overwrites on insert, so we expect the entry
        // for this pod's cgroup id to reflect the NEW port set.
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let (_cgroup_root, config) = t4b_test_config("pod-uid-1");
        let labels = t4b_mesh_labels();

        let initial = annotations_with(&[("traffic.sidecar.istio.io/includeOutboundPorts", "80")]);
        handle_pod_added(
            &mut backend,
            &pod_states,
            &config,
            &metrics,
            &t4b_pod_event("pod-uid-1", &labels, &initial),
        );
        let cgroup_id = pod_states
            .get("pod-uid-1")
            .expect("pod enrolled")
            .include_ports_cgroup_ids
            .first()
            .copied()
            .expect("cgroup id stashed");
        assert_eq!(backend.include_ports.get(&cgroup_id).unwrap().port_count, 1);

        let updated =
            annotations_with(&[("traffic.sidecar.istio.io/includeOutboundPorts", "80,443")]);
        handle_pod_added(
            &mut backend,
            &pod_states,
            &config,
            &metrics,
            &t4b_pod_event("pod-uid-1", &labels, &updated),
        );

        // The entry for this pod's cgroup is replaced — same key, new
        // value — exactly the contract `update_pod_include_ports`
        // guarantees on the kernel side.
        let entry = backend
            .include_ports
            .get(&cgroup_id)
            .expect("entry replaced under same cgroup key");
        assert!(!entry.is_all_ports());
        assert_eq!(entry.port_count, 2);
        assert_eq!(&entry.ports[..2], &[80, 443]);
        let state = pod_states.get("pod-uid-1").unwrap();
        assert_eq!(
            state.include_ports_policy.as_ref().unwrap().port_count,
            2,
            "baseline must advance to the new policy for the next diff"
        );
        assert_eq!(
            metrics
                .pod_annotation_updates_applied
                .load(Ordering::Relaxed),
            1,
            "successful mid-life update must bump the applied counter"
        );
    }

    #[test]
    fn handle_pod_updated_explicit_to_wildcard_writes_all_ports_sentinel() {
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let (_cgroup_root, config) = t4b_test_config("pod-uid-1");
        let labels = t4b_mesh_labels();

        let initial = annotations_with(&[("traffic.sidecar.istio.io/includeOutboundPorts", "80")]);
        handle_pod_added(
            &mut backend,
            &pod_states,
            &config,
            &metrics,
            &t4b_pod_event("pod-uid-1", &labels, &initial),
        );

        let updated = annotations_with(&[("traffic.sidecar.istio.io/includeOutboundPorts", "*")]);
        handle_pod_added(
            &mut backend,
            &pod_states,
            &config,
            &metrics,
            &t4b_pod_event("pod-uid-1", &labels, &updated),
        );

        let cgroup_id = pod_states
            .get("pod-uid-1")
            .unwrap()
            .include_ports_cgroup_ids
            .first()
            .copied()
            .unwrap();
        let entry = backend.include_ports.get(&cgroup_id).unwrap();
        assert!(
            entry.is_all_ports(),
            "wildcard transition must write the all-ports sentinel"
        );
        assert_eq!(
            metrics
                .pod_annotation_updates_applied
                .load(Ordering::Relaxed),
            1
        );
    }

    #[test]
    fn handle_pod_updated_explicit_to_absent_removes_bpf_entry() {
        // When an operator removes the annotation entirely (e.g.
        // `kubectl annotate pod foo traffic.sidecar.istio.io/includeOutboundPorts-`),
        // the BPF gate should fail-open back to "capture everything"
        // for that pod. That's encoded by removing the map entry.
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let (_cgroup_root, config) = t4b_test_config("pod-uid-1");
        let labels = t4b_mesh_labels();

        let initial = annotations_with(&[("traffic.sidecar.istio.io/includeOutboundPorts", "80")]);
        handle_pod_added(
            &mut backend,
            &pod_states,
            &config,
            &metrics,
            &t4b_pod_event("pod-uid-1", &labels, &initial),
        );
        let cgroup_id_before = pod_states
            .get("pod-uid-1")
            .unwrap()
            .include_ports_cgroup_ids
            .first()
            .copied()
            .unwrap();
        assert!(backend.include_ports.contains_key(&cgroup_id_before));

        // Apply with empty annotations — the operator stripped the
        // includeOutboundPorts key.
        let empty = HashMap::new();
        handle_pod_added(
            &mut backend,
            &pod_states,
            &config,
            &metrics,
            &t4b_pod_event("pod-uid-1", &labels, &empty),
        );

        assert!(
            !backend.include_ports.contains_key(&cgroup_id_before),
            "removed annotation must drop the BPF entry"
        );
        let state = pod_states.get("pod-uid-1").unwrap();
        assert!(
            state.include_ports_cgroup_ids.is_empty(),
            "state must forget the cgroup id when the entry is removed"
        );
        assert!(state.include_ports_policy.is_none());
        assert_eq!(
            metrics
                .pod_annotation_updates_applied
                .load(Ordering::Relaxed),
            1
        );
    }

    #[test]
    fn handle_pod_updated_unannotated_to_explicit_enrolls_new_policy() {
        // The pod was originally unannotated → no BPF entry. Operator
        // adds `includeOutboundPorts: 80` → BPF entry should appear.
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let (_cgroup_root, config) = t4b_test_config("pod-uid-1");
        let labels = t4b_mesh_labels();

        let empty = HashMap::new();
        handle_pod_added(
            &mut backend,
            &pod_states,
            &config,
            &metrics,
            &t4b_pod_event("pod-uid-1", &labels, &empty),
        );
        assert!(
            backend.include_ports.is_empty(),
            "unannotated pod has no BPF entry initially"
        );

        let annotated =
            annotations_with(&[("traffic.sidecar.istio.io/includeOutboundPorts", "80")]);
        handle_pod_added(
            &mut backend,
            &pod_states,
            &config,
            &metrics,
            &t4b_pod_event("pod-uid-1", &labels, &annotated),
        );

        let state = pod_states.get("pod-uid-1").unwrap();
        let cgroup_id = state
            .include_ports_cgroup_ids
            .first()
            .copied()
            .expect("mid-life add must stash a cgroup id");
        let entry = backend
            .include_ports
            .get(&cgroup_id)
            .expect("mid-life add must populate the BPF map");
        assert!(!entry.is_all_ports());
        assert_eq!(entry.port_count, 1);
        assert_eq!(entry.ports[0], 80);
        assert_eq!(
            metrics
                .pod_annotation_updates_applied
                .load(Ordering::Relaxed),
            1
        );
    }

    #[test]
    fn handle_pod_updated_opt_out_to_opt_in_re_enrolls() {
        // `ferrum.io/inject: false` → `ferrum.io/inject: true`. This is
        // handled by the existing enrollment-decision path (the
        // un-enrolled pod is not in `pod_states`, so the second Apply
        // hits the cold enrollment branch). The point of this test is
        // to confirm the watcher doesn't get stuck on a stale "skip"
        // decision once the operator flips opt-out off.
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let (_cgroup_root, config) = t4b_test_config("pod-uid-1");

        let opt_out_labels = t4b_mesh_labels();
        let opt_out_annotations = annotations_with(&[("ferrum.io/inject", "false")]);
        handle_pod_added(
            &mut backend,
            &pod_states,
            &config,
            &metrics,
            &t4b_pod_event("pod-uid-1", &opt_out_labels, &opt_out_annotations),
        );
        assert!(
            !pod_states.contains_key("pod-uid-1"),
            "opt-out annotation must skip enrollment"
        );

        let opt_in_annotations = annotations_with(&[("ferrum.io/inject", "true")]);
        handle_pod_added(
            &mut backend,
            &pod_states,
            &config,
            &metrics,
            &t4b_pod_event("pod-uid-1", &opt_out_labels, &opt_in_annotations),
        );

        let state = pod_states
            .get("pod-uid-1")
            .expect("opt-in flip must enroll the pod");
        assert!(state.attached);
        assert_eq!(metrics.pods_enrolled.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn handle_pod_updated_opt_in_to_opt_out_unenrolls() {
        // The opposite: a previously enrolled pod gets `ferrum.io/inject:
        // false` mid-life. The watcher must call the un-enroll path
        // (which is what `evaluate_enrollment` returning `Skip` for an
        // already-tracked pod_uid triggers in `handle_pod_added`).
        //
        // Long-lived-flow caveat: this test asserts the BPF map and
        // pod_states are cleaned up. It does NOT assert anything about
        // already-established TCP connections — those keep flowing
        // through the rewrite chosen at their original connect(2) call,
        // because BPF cgroup_sockaddr only runs on new connects.
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let (_cgroup_root, config) = t4b_test_config("pod-uid-1");

        let labels = t4b_mesh_labels();
        let opt_in_annotations =
            annotations_with(&[("traffic.sidecar.istio.io/includeOutboundPorts", "80")]);
        handle_pod_added(
            &mut backend,
            &pod_states,
            &config,
            &metrics,
            &t4b_pod_event("pod-uid-1", &labels, &opt_in_annotations),
        );
        assert!(pod_states.contains_key("pod-uid-1"));
        assert_eq!(backend.include_ports.len(), 1);

        let opt_out_annotations = annotations_with(&[("ferrum.io/inject", "false")]);
        handle_pod_added(
            &mut backend,
            &pod_states,
            &config,
            &metrics,
            &t4b_pod_event("pod-uid-1", &labels, &opt_out_annotations),
        );

        assert!(
            !pod_states.contains_key("pod-uid-1"),
            "opt-out flip must un-enroll the pod"
        );
        assert!(
            backend.include_ports.is_empty(),
            "un-enrollment must drop the BPF includeOutboundPorts entry"
        );
        assert_eq!(metrics.pods_unenrolled.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn handle_pod_updated_malformed_annotation_keeps_previous_policy() {
        // The pod was enrolled with a valid `80` policy. Operator then
        // applies a malformed annotation (e.g. typo in port number).
        // The previous policy MUST be retained — silently widening
        // capture to "all ports" on a typo would be a surprise.
        let mut backend = MockEbpfBackend::default();
        backend.load_programs().unwrap();
        let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
        let metrics = NodeAgentMetrics::default();
        let (_cgroup_root, config) = t4b_test_config("pod-uid-1");
        let labels = t4b_mesh_labels();

        let good = annotations_with(&[("traffic.sidecar.istio.io/includeOutboundPorts", "80")]);
        handle_pod_added(
            &mut backend,
            &pod_states,
            &config,
            &metrics,
            &t4b_pod_event("pod-uid-1", &labels, &good),
        );
        let cgroup_id = pod_states
            .get("pod-uid-1")
            .unwrap()
            .include_ports_cgroup_ids
            .first()
            .copied()
            .unwrap();
        let before = *backend.include_ports.get(&cgroup_id).unwrap();

        let bad = annotations_with(&[("traffic.sidecar.istio.io/includeOutboundPorts", "bogus")]);
        handle_pod_added(
            &mut backend,
            &pod_states,
            &config,
            &metrics,
            &t4b_pod_event("pod-uid-1", &labels, &bad),
        );

        let after = *backend.include_ports.get(&cgroup_id).unwrap();
        assert_eq!(
            before, after,
            "malformed annotation must NOT rewrite the BPF entry"
        );
        let state = pod_states.get("pod-uid-1").unwrap();
        assert!(
            state.include_ports_cgroup_ids.contains(&cgroup_id),
            "previous cgroup id must be retained"
        );
        assert!(state.include_ports_policy.is_some());
        assert_eq!(
            metrics
                .pod_annotation_updates_failed
                .load(Ordering::Relaxed),
            1,
            "parse failure must bump the failed counter"
        );
        assert_eq!(
            metrics
                .pod_annotation_updates_applied
                .load(Ordering::Relaxed),
            0
        );
    }

    /// GAP-1b: on a build without `--features ebpf`, `create_backend` must set
    /// the degraded gauge to `ebpf_feature_disabled` so the "no capture
    /// occurs" condition is observable instead of a silent mock no-op. On
    /// eBPF builds the kernel-probe path owns degradation, so this assertion
    /// only applies to the non-eBPF fallback.
    #[cfg(not(all(feature = "ebpf", target_os = "linux")))]
    #[test]
    fn create_backend_sets_degraded_gauge_without_ebpf_feature() {
        let mut capture_config = CaptureConfig::explicit(15006, 15001);
        capture_config.mode = CaptureMode::Ebpf;
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config,
            cgroup_root: "/sys/fs/cgroup".to_string(),
            bpf_fs_path: "/sys/fs/bpf".to_string(),
            fallback_mode: FallbackMode::Fail,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: None,
        };
        let metrics = Arc::new(NodeAgentMetrics::default());
        assert_eq!(metrics.snapshot().topology_degraded_reason, None);

        let err = match create_backend(&config, &metrics) {
            Ok(_) => panic!("mock backend must not start for enabled eBPF capture"),
            Err(err) => err,
        };

        assert_eq!(
            metrics.snapshot().topology_degraded_reason,
            Some("ebpf_feature_disabled"),
            "mock-backend fallback must mark the node topology degraded"
        );
        assert_eq!(
            metrics.snapshot().capture_state,
            NODE_AGENT_CAPTURE_STATE_UNAVAILABLE
        );
        assert!(err.to_string().contains("--features ebpf"));
    }

    /// GAP-1b: the workload identity the node-agent writes to
    /// `FERRUM_WORKLOAD_IDENTITY` must hash to the SAME value the
    /// node-waypoint resolver computes for the corresponding SPIFFE ID,
    /// otherwise the connect-stamped record never matches the enrolled
    /// identity and resolution always fails closed. This pins the
    /// producer/consumer agreement without needing a kernel.
    #[test]
    fn build_workload_identity_hash_matches_resolver() {
        use crate::identity::spiffe::{SpiffeId, TrustDomain};
        use crate::modes::mesh::node_waypoint::workload_spiffe_hash;

        let pod_uid = "11111111-2222-3333-4444-555555555555";
        let identity = build_workload_identity(pod_uid, "prod", "api", "cluster.local")
            .expect("identity should build for valid inputs");

        // Independently derive the expected hash exactly as the CP/resolver do.
        let td = TrustDomain::new("cluster.local").expect("trust domain");
        let spiffe = SpiffeId::from_parts(&td, "ns/prod/sa/api").expect("spiffe id");
        assert_eq!(identity.workload_spiffe_hash, workload_spiffe_hash(&spiffe));
        assert_ne!(identity.workload_spiffe_hash, 0);

        // Pod UID bytes match the parsed UUID.
        let expected_uid =
            crate::modes::mesh::node_waypoint::parse_pod_uid(pod_uid).expect("parse uid");
        assert_eq!(identity.pod_uid, expected_uid);
    }

    #[test]
    fn build_workload_identity_rejects_bad_pod_uid() {
        assert!(build_workload_identity("not-a-uuid", "prod", "api", "cluster.local").is_none());
    }

    /// A missing `serviceAccountName` defaults to the `default` SA, matching
    /// Kubernetes semantics, so resolution still works for pods that don't set
    /// one explicitly.
    #[test]
    fn build_workload_identity_defaults_service_account_via_caller() {
        use crate::identity::spiffe::{SpiffeId, TrustDomain};
        use crate::modes::mesh::node_waypoint::workload_spiffe_hash;

        // `apply_workload_identity` passes `service_account.unwrap_or("default")`,
        // so build_workload_identity is called with "default" here.
        let identity = build_workload_identity(
            "11111111-2222-3333-4444-555555555555",
            "prod",
            "default",
            "cluster.local",
        )
        .expect("identity builds");
        let td = TrustDomain::new("cluster.local").expect("trust domain");
        let spiffe = SpiffeId::from_parts(&td, "ns/prod/sa/default").expect("spiffe id");
        assert_eq!(identity.workload_spiffe_hash, workload_spiffe_hash(&spiffe));
    }
}

#[cfg(all(test, unix))]
#[path = "../../tests/unit/gateway_core/node_agent_provider_diagnostics_tests.rs"]
mod provider_diagnostic_tests;
