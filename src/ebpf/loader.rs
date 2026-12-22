//! aya-based eBPF program loader and attachment manager.
//!
//! `AyaEbpfBackend` implements `EbpfBackend` using the `aya` crate to load
//! BPF ELF bytes, attach programs to pod cgroups and veth interfaces, and
//! manage BPF map contents. Available only on Linux with `--features ebpf`:
//! `ebpf/mod.rs` gates the whole module on that cfg, so items here carry no
//! per-item copy of it.

use std::collections::HashMap;
use std::ffi::CString;
use std::fs::{self, File};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};

use aya::maps::SockHash;
use aya::programs::cgroup_sock_addr::CgroupSockAddrLink;
use aya::programs::sock_ops::SockOpsLinkId;
use aya::programs::tc::SchedClassifierLink;
// `Link` is the trait that owns `SchedClassifierLink::detach` and
// `CgroupSockAddrLink::detach`; the ingress-redirect and per-pod teardowns own
// their links rather than tracking link ids, so they call that method directly.
use aya::programs::links::{FdLink, LinkError};
use aya::programs::{
    CgroupAttachMode, CgroupSockAddr, Link, SchedClassifier, SkSkb, SockOps, TcAttachType,
};
use aya::util::KernelVersion;
use aya::{Ebpf, EbpfLoader};
use tracing::{debug, info, warn};

use super::cgroup::{UnconfirmedCgroupDetaches, cgroup_path_may_exist};
use super::maps::BpfMaps;
use super::{
    BPF_ACCEPT_FIRST_BYTE_SOCKETS_PIN_PATH, BPF_MAP_ACCEPT_FIRST_BYTE_SOCKETS, BPF_MAP_ORIG_DST4,
    BPF_MAP_ORIG_DST6, BPF_MAP_SOCK_OPS_EVENTS, BPF_MAP_SOCK_OPS_STATS, BPF_ORIG_DST4_PIN_PATH,
    BPF_ORIG_DST6_PIN_PATH, BPF_POD_LINK_PIN_DIR, BPF_PROGRAM_FIRST_BYTE_PARSER,
    BPF_PROGRAM_FIRST_BYTE_VERDICT, BPF_PROGRAM_SOCK_OPS, BPF_SOCK_OPS_EVENTS_PIN_PATH,
    BPF_SOCK_OPS_STATS_PIN_PATH, EbpfBackend, IncludePortsPolicy, PodInfo, TcAttachDirection,
};
use ferrum_ebpf_common::{BpfCaptureConfig, SOCK_OPS_RINGBUF_DEFAULT_BYTES};

const DEFAULT_BPF_ELF_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/ebpf/target/bpfel-unknown-none/release/ferrum-ebpf"
);

const CGROUP_PROGRAMS: &[&str] = &[
    "ferrum_bind4",
    "ferrum_bind6",
    "ferrum_connect4",
    "ferrum_connect6",
    "ferrum_getpeername4",
    "ferrum_getpeername6",
];

const TC_PROGRAM: &str = super::BPF_PROGRAM_TC_INBOUND;

const INGRESS_REDIRECT_PROGRAM: &str = super::BPF_PROGRAM_TC_INGRESS_REDIRECT;

/// Tracks per-pod attachment state for cleanup.
///
/// The links are owned, taken out of each program's link map right after
/// attach. A link id is only a key into that map: dropping it forgets the
/// attachment while the program stays on the pod cgroup and veth until the
/// whole `Ebpf` object is dropped, so a removed or un-meshed pod would stay
/// captured and guarded. Owned links are detached explicitly by
/// `detach_pod`, and their own `Drop` is the final best-effort detach.
#[derive(Default)]
struct PodLinks {
    cgroup_links: Vec<PodCgroupLink>,
    tc_links: Vec<PodTcLink>,
    /// Cgroup program detaches that FAILED; see `cgroup::UnconfirmedCgroupDetaches`.
    ///
    /// Deliberately NOT cleared by a same-UID re-enrollment (`attach_cgroup`
    /// reuses this entry via `or_default`): a same-UID pod usually has the same
    /// cgroup path, where the program whose detach failed may still be
    /// attached. Keeping the path fails closed — the next `detach_pod` keeps
    /// reporting it until the kernel releases it with the cgroup — whereas
    /// clearing it would let that teardown report a clean detach.
    unconfirmed_cgroup_detaches: UnconfirmedCgroupDetaches,
}

/// One per-pod cgroup program attachment, with the cgroup path it is bound to
/// so a failed detach can be tracked until that cgroup is gone.
struct PodCgroupLink {
    cgroup_path: String,
    link: CgroupSockAddrLink,
    /// bpffs pin keeping the link attached after this process exits
    /// (GHSA-7q68-vc4h-r27x); `None` when the link could not be pinned.
    pin: Option<PathBuf>,
}

/// One per-pod tc classifier attachment, with the interface it is attached to
/// so a failed detach can rebuild a retryable handle from its netlink filter
/// identity, as [`IngressRedirectLink`] does.
struct PodTcLink {
    iface: String,
    link: SchedClassifierLink,
    /// bpffs pin keeping the TCX link attached after this process exits
    /// (GHSA-7q68-vc4h-r27x); `None` for a legacy netlink filter or a failed pin.
    pin: Option<PathBuf>,
}

/// One node-level tc ingress-redirect classifier attachment.
///
/// The link is **owned here**, taken out of the program's link map right after
/// attach, instead of being tracked by `SchedClassifierLinkId` alone. That is
/// load-bearing for retry: aya's `SchedClassifier::detach(id)` removes the link
/// from the program's map and then consumes it, so after a FAILED detach the id
/// refers to nothing (`ProgramError::NotAttached` on any retry) and the failure
/// is unrecoverable and — worse — invisible. Owning the link lets a failed
/// detach reconstruct an equivalent one from its netlink filter identity
/// (`ifname`, attach type, priority, handle) so `cleanup_all` really is the
/// backstop its callers treat it as.
///
/// Owning it also means the link is NOT torn down when the `Ebpf` object is
/// dropped; this struct's own `Drop` (via `SchedClassifierLink`) is the final
/// best-effort detach.
struct IngressRedirectLink {
    /// Interface the classifier is attached to, so failures are reported (and
    /// retried) per interface.
    iface: String,
    /// The owned link, or `None` when a failed detach consumed it and no
    /// equivalent could be rebuilt (the interface disappeared, or the link was
    /// a TCX fd link — whose detach is infallible, so this is unreachable in
    /// practice). The entry is still RETAINED in that case: the kernel filter
    /// may be live, and reporting "detached" would let the node-agent pull the
    /// local-delivery routing out from under a classifier that is still
    /// assigning sockets — the exact harmful half-state.
    link: Option<SchedClassifierLink>,
}

/// Real aya-backed eBPF loader. Only available on Linux with `--features ebpf`.
pub struct AyaEbpfBackend {
    bpf: Option<Ebpf>,
    maps: Option<BpfMaps>,
    pod_links: HashMap<String, PodLinks>,
    /// Link id for the global SOCK_OPS attach. Set on first successful
    /// `attach_sock_ops`; cleared by `cleanup_all` (the link is detached
    /// implicitly when `Ebpf` is dropped, but holding the id lets future
    /// callers detach explicitly if needed).
    sock_ops_link_id: Option<SockOpsLinkId>,
    /// Both SK_SKB programs are attached to the accepted-socket sockhash.
    /// Their link ownership stays in `Ebpf` and is released on cleanup/drop.
    first_byte_hooks_attached: bool,
    /// Node-level tc ingress redirect attachments, keyed by interface so a
    /// detach can be reported (and retried) per interface. These are
    /// node-scoped, not per-pod, so they deliberately live outside `pod_links`.
    /// An entry survives a failed detach — see [`IngressRedirectLink`].
    ingress_redirect_links: Vec<IngressRedirectLink>,
    orig_dst_maps_pinned: bool,
    /// Tracks whether at least one trusted node source IP has been installed
    /// for each family, so enrollment can surface a per-family gap (the
    /// source-bound inbound guard drops the relay dial to pods of a family with
    /// no configured node source IP). Set when `update_node_ip*` succeeds.
    node_source_ipv4_present: bool,
    node_source_ipv6_present: bool,
    /// Per-pod link pins an EARLIER node-agent generation left under
    /// [`BPF_POD_LINK_PIN_DIR`], keyed by pod UID (GHSA-7q68-vc4h-r27x).
    ///
    /// They are what kept the pod captured and guarded while no node-agent ran,
    /// so they are released only once this generation has re-enrolled the pod
    /// with its own links, or the pod is proven removed. Only the pin paths are
    /// tracked: the pin itself holds the kernel link, and removing it is the
    /// release. `cleanup_all` forgets them but leaves the pins, so they stay
    /// attached. An EMPTY list means the load-time scan could not read that
    /// pod's directory; the release then lists it again (see
    /// `release_adopted_pod_links`).
    adopted_pod_links: HashMap<String, Vec<PathBuf>>,
}

impl AyaEbpfBackend {
    pub fn new() -> Self {
        Self {
            bpf: None,
            maps: None,
            pod_links: HashMap::new(),
            adopted_pod_links: HashMap::new(),
            sock_ops_link_id: None,
            first_byte_hooks_attached: false,
            ingress_redirect_links: Vec::new(),
            orig_dst_maps_pinned: false,
            node_source_ipv4_present: false,
            node_source_ipv6_present: false,
        }
    }

    fn bpf(&self) -> Result<&Ebpf, String> {
        self.bpf
            .as_ref()
            .ok_or_else(|| "BPF programs not loaded".to_string())
    }

    fn bpf_mut(&mut self) -> Result<&mut Ebpf, String> {
        self.bpf
            .as_mut()
            .ok_or_else(|| "BPF programs not loaded".to_string())
    }
}

impl EbpfBackend for AyaEbpfBackend {
    fn load_programs(&mut self) -> Result<(), String> {
        // GHSA-7q68-vc4h-r27x: adopt the per-pod enforcement links an earlier
        // generation pinned. Nothing is detached here; each is released only
        // once its pod is re-enrolled by this generation or proven removed.
        // Scanned first and fatal: a generation that cannot see them would
        // stack its own hooks on links nothing releases. Failing the load
        // leaves them enforcing while the node-agent restarts.
        let adopted_pod_links = scan_pinned_pod_links(Path::new(BPF_POD_LINK_PIN_DIR))
            .inspect_err(|error| warn!(%error, "Refusing to load BPF programs"))?;
        let bpf_elf_path =
            crate::config::conf_file::resolve_ferrum_var("FERRUM_NODE_AGENT_BPF_ELF_PATH")
                .unwrap_or_else(|| DEFAULT_BPF_ELF_PATH.to_string());
        let bpf_elf = fs::read(&bpf_elf_path)
            .map_err(|e| format!("Failed to read BPF ELF '{bpf_elf_path}': {e}"))?;

        // Size the SOCK_OPS event ringbuf from operator config. The kernel
        // baked a 4 MiB default into the ELF; `set_max_entries` rewrites
        // the descriptor at load time so the actual kernel object honors
        // FERRUM_BPF_SOCK_OPS_RINGBUF_BYTES without rebuilding the ELF.
        let ringbuf_bytes = resolve_sock_ops_ringbuf_bytes();
        let mut bpf = EbpfLoader::new()
            .set_max_entries(BPF_MAP_SOCK_OPS_EVENTS, ringbuf_bytes)
            .load(&bpf_elf)
            .map_err(|e| format!("Failed to load BPF ELF: {e}"))?;

        if let Err(e) = aya_log::EbpfLogger::init(&mut bpf) {
            warn!("Failed to initialize eBPF logger (non-fatal): {e}");
        }

        for name in CGROUP_PROGRAMS {
            let prog: &mut CgroupSockAddr = bpf
                .program_mut(name)
                .ok_or_else(|| format!("BPF program '{name}' not found in ELF"))?
                .try_into()
                .map_err(|e| format!("'{name}' is not a CgroupSockAddr program: {e}"))?;
            prog.load()
                .map_err(|e| format!("Failed to load BPF program '{name}': {e}"))?;
            debug!(program = name, "BPF cgroup program loaded");
        }

        let tc: &mut SchedClassifier = bpf
            .program_mut(TC_PROGRAM)
            .ok_or_else(|| format!("BPF program '{TC_PROGRAM}' not found in ELF"))?
            .try_into()
            .map_err(|e| format!("'{TC_PROGRAM}' is not a SchedClassifier: {e}"))?;
        tc.load()
            .map_err(|e| format!("Failed to load BPF program '{TC_PROGRAM}': {e}"))?;
        debug!(program = TC_PROGRAM, "BPF tc program loaded");

        // The inbound ingress-redirect classifier is loaded (and therefore
        // verifier-checked) unconditionally, even when the redirect is not
        // enabled: a load failure must surface at startup rather than at the
        // first attach, and the program is inert until the capture config
        // publishes a non-zero redirect mark.
        let ingress_redirect: &mut SchedClassifier = bpf
            .program_mut(INGRESS_REDIRECT_PROGRAM)
            .ok_or_else(|| format!("BPF program '{INGRESS_REDIRECT_PROGRAM}' not found in ELF"))?
            .try_into()
            .map_err(|e| format!("'{INGRESS_REDIRECT_PROGRAM}' is not a SchedClassifier: {e}"))?;
        ingress_redirect
            .load()
            .map_err(|e| format!("Failed to load BPF program '{INGRESS_REDIRECT_PROGRAM}': {e}"))?;
        debug!(
            program = INGRESS_REDIRECT_PROGRAM,
            "BPF tc ingress redirect program loaded"
        );

        // Load the SOCK_OPS observability program. Best-effort: failing
        // to load this program does NOT break capture — it only loses
        // TCP-layer telemetry. The attach + pin happens in
        // `attach_sock_ops`, which the node-agent calls once at startup.
        if let Some(prog_ref) = bpf.program_mut(BPF_PROGRAM_SOCK_OPS) {
            match TryInto::<&mut SockOps>::try_into(prog_ref) {
                Ok(prog) => {
                    if let Err(e) = prog.load() {
                        warn!(
                            program = BPF_PROGRAM_SOCK_OPS,
                            error = %e,
                            "Failed to load SOCK_OPS program (TCP-layer observability disabled)"
                        );
                    } else {
                        debug!(
                            program = BPF_PROGRAM_SOCK_OPS,
                            ringbuf_bytes, "BPF sock_ops program loaded"
                        );
                    }
                }
                Err(e) => warn!(
                    program = BPF_PROGRAM_SOCK_OPS,
                    error = %e,
                    "SOCK_OPS program type mismatch (TCP-layer observability disabled)"
                ),
            }
        } else {
            warn!(
                program = BPF_PROGRAM_SOCK_OPS,
                "SOCK_OPS program not present in ELF (TCP-layer observability disabled)"
            );
        }

        // The platform hook that actually observes application data is SK_SKB,
        // not SOCK_OPS. Load and attach parser+verdict to the bounded sockhash
        // before SOCK_OPS can enroll any accepted sockets. This telemetry hook
        // remains best-effort: failure does not weaken the orig-dst identity
        // bridge or alter traffic.
        self.first_byte_hooks_attached = match attach_first_byte_hooks(&mut bpf) {
            Ok(()) => true,
            Err(e) => {
                warn!(
                    error = %e,
                    "Failed to attach accept-to-first-byte SK_SKB hooks (latency metric disabled)"
                );
                false
            }
        };

        self.maps = Some(BpfMaps::from_ebpf(&mut bpf)?);

        // GAP-1b: pin the original-destination maps so the node-waypoint
        // mesh-proxy can open them by path through the orig-dst bridge.
        // A pin failure is captured here and rejected by startup readiness in
        // NodeWaypoint mode, where source identity is required for policy scope.
        self.orig_dst_maps_pinned = match pin_orig_dst_maps(&mut bpf) {
            Ok(()) => true,
            Err(e) => {
                warn!(
                    error = %e,
                    "Failed to pin original-destination maps; node-waypoint source-identity \
                     resolution will be unavailable until startup readiness rejects this topology"
                );
                false
            }
        };

        self.bpf = Some(bpf);

        self.adopted_pod_links = adopted_pod_links;
        if !self.adopted_pod_links.is_empty() {
            info!(
                pods = self.adopted_pod_links.len(),
                links = self.adopted_pod_links.values().map(Vec::len).sum::<usize>(),
                pin_dir = BPF_POD_LINK_PIN_DIR,
                "Adopted per-pod capture and direct-pod guard links pinned by a previous \
                 node-agent generation; they stay attached until each pod is re-enrolled or \
                 removed"
            );
        }

        info!("All BPF programs loaded successfully");
        Ok(())
    }

    fn update_capture_config(&mut self, config: &BpfCaptureConfig) -> Result<(), String> {
        let maps = self.maps.as_mut().ok_or("BPF maps not initialized")?;
        maps.update_capture_config(config)
    }

    fn attach_cgroup(
        &mut self,
        pod_uid: &str,
        cgroup_path: &str,
        program: &str,
    ) -> Result<(), String> {
        let cgroup_fd = File::open(cgroup_path)
            .map_err(|e| format!("Failed to open cgroup '{cgroup_path}': {e}"))?;

        let bpf = self.bpf_mut()?;
        let prog: &mut CgroupSockAddr = bpf
            .program_mut(program)
            .ok_or_else(|| format!("BPF program '{program}' not found"))?
            .try_into()
            .map_err(|e| format!("'{program}' type mismatch: {e}"))?;

        let attach = |prog: &mut CgroupSockAddr| -> Result<CgroupSockAddrLink, String> {
            let link_id = prog
                .attach(cgroup_fd.as_fd(), CgroupAttachMode::Single)
                .map_err(|e| format!("Failed to attach '{program}' to '{cgroup_path}': {e}"))?;
            // `take_link` can only fail for an id `attach` did not just return.
            // The link then stays owned by the program and is detached with
            // `Ebpf`.
            prog.take_link(link_id).map_err(|e| {
                format!(
                    "Attached '{program}' to '{cgroup_path}' but could not take ownership of \
                     its link: {e}"
                )
            })
        };
        let link = attach(prog)?;

        // GHSA-7q68-vc4h-r27x: pin the capture hook so it outlives this
        // process. aya creates a kernel `bpf_link` (pinnable) for cgroup hooks
        // on exactly the kernels this check admits; below it the attachment is
        // a legacy `BPF_PROG_ATTACH` that cannot be pinned, and converting it
        // would drop (detach) it.
        let (link, pin) = if cgroup_links_are_fd_links() {
            match pin_pod_link(pod_uid, &format!("cgroup-{program}"), link) {
                Ok(pinned) => pinned,
                Err(PinPodLinkError::Kept(link, reason)) => {
                    if self.adopted_pod_links.contains_key(pod_uid) {
                        // An unpinned hook must not replace the earlier
                        // generation's pinned one: releasing that after this
                        // enrollment would make the pod's capture die with this
                        // process again. Fail the enrollment for retry; the
                        // adopted hook keeps enforcing.
                        drop(link);
                        return Err(format!(
                            "Could not pin the pod's '{program}' capture hook on \
                             '{cgroup_path}' ({reason}); keeping the previous node-agent \
                             generation's pinned hook"
                        ));
                    }
                    warn!(
                        program,
                        cgroup_path,
                        reason = %reason,
                        "Could not pin the pod's cgroup capture hook; it stays attached but will \
                         be removed if this node-agent exits"
                    );
                    (link, None)
                }
                Err(PinPodLinkError::Lost(reason)) => {
                    if self.adopted_pod_links.contains_key(pod_uid) {
                        return Err(format!(
                            "Pinning the pod's '{program}' capture hook on '{cgroup_path}' \
                             failed ({reason}); keeping the previous node-agent generation's \
                             pinned hook"
                        ));
                    }
                    // The failed pin consumed the only handle and detached it.
                    // Attach once more, unpinned: the pod must be captured now.
                    warn!(
                        program,
                        cgroup_path,
                        reason = %reason,
                        "Pinning the pod's cgroup capture hook failed; re-attached it unpinned, so \
                         it will be removed if this node-agent exits"
                    );
                    let prog: &mut CgroupSockAddr = self
                        .bpf_mut()?
                        .program_mut(program)
                        .ok_or_else(|| format!("BPF program '{program}' not found"))?
                        .try_into()
                        .map_err(|e| format!("'{program}' type mismatch: {e}"))?;
                    (attach(prog)?, None)
                }
            }
        } else {
            (link, None)
        };

        self.pod_links
            .entry(pod_uid.to_string())
            .or_default()
            .cgroup_links
            .push(PodCgroupLink {
                cgroup_path: cgroup_path.to_string(),
                link,
                pin,
            });

        debug!(program, cgroup_path, "BPF cgroup program attached");
        Ok(())
    }

    fn attach_tc(
        &mut self,
        pod_uid: &str,
        iface: &str,
        program: &str,
        direction: TcAttachDirection,
    ) -> Result<(), String> {
        let bpf = self.bpf_mut()?;
        let prog: &mut SchedClassifier = bpf
            .program_mut(program)
            .ok_or_else(|| format!("BPF program '{program}' not found"))?
            .try_into()
            .map_err(|e| format!("'{program}' type mismatch: {e}"))?;
        let attach_type = match direction {
            TcAttachDirection::Ingress => TcAttachType::Ingress,
            TcAttachDirection::Egress => TcAttachType::Egress,
        };

        let iface_name = interface_cstring(iface)?;
        let attach = |prog: &mut SchedClassifier| -> Result<SchedClassifierLink, String> {
            let link_id = prog.attach(&iface_name, attach_type).map_err(|e| {
                format!(
                    "Failed to attach '{program}' to '{iface}' {}: {e}",
                    direction.as_str()
                )
            })?;
            prog.take_link(link_id).map_err(|e| {
                format!(
                    "Attached '{program}' to '{iface}' {} but could not take ownership of its \
                     link: {e}",
                    direction.as_str()
                )
            })
        };
        let link = attach(prog)?;

        // GHSA-7q68-vc4h-r27x: pin the direct-pod guard so it outlives this
        // process. Only a TCX link (kernel >= 6.6) is a pinnable `bpf_link`; a
        // legacy netlink/`clsact` filter is left as it was.
        let is_tcx = <&FdLink>::try_from(&link).is_ok();
        let (link, pin) = if is_tcx {
            match pin_pod_link(pod_uid, &format!("tc-{}", direction.as_str()), link) {
                Ok(pinned) => pinned,
                Err(PinPodLinkError::Kept(link, reason)) => {
                    if self.adopted_pod_links.contains_key(pod_uid) {
                        // As for the capture hook: never trade the earlier
                        // generation's pinned guard for one that dies with
                        // this process.
                        drop(link);
                        return Err(format!(
                            "Could not pin the pod's direct-pod guard on '{iface}' {} \
                             ({reason}); keeping the previous node-agent generation's pinned \
                             guard",
                            direction.as_str()
                        ));
                    }
                    warn!(
                        program,
                        iface,
                        direction = direction.as_str(),
                        reason = %reason,
                        "Could not pin the pod's direct-pod guard; it stays attached but will be \
                         removed if this node-agent exits"
                    );
                    (link, None)
                }
                Err(PinPodLinkError::Lost(reason)) => {
                    if self.adopted_pod_links.contains_key(pod_uid) {
                        return Err(format!(
                            "Pinning the pod's direct-pod guard on '{iface}' {} failed \
                             ({reason}); keeping the previous node-agent generation's pinned \
                             guard",
                            direction.as_str()
                        ));
                    }
                    warn!(
                        program,
                        iface,
                        direction = direction.as_str(),
                        reason = %reason,
                        "Pinning the pod's direct-pod guard failed; re-attached it unpinned, so it \
                         will be removed if this node-agent exits"
                    );
                    let prog: &mut SchedClassifier = self
                        .bpf_mut()?
                        .program_mut(program)
                        .ok_or_else(|| format!("BPF program '{program}' not found"))?
                        .try_into()
                        .map_err(|e| format!("'{program}' type mismatch: {e}"))?;
                    (attach(prog)?, None)
                }
            }
        } else {
            (link, None)
        };

        self.pod_links
            .entry(pod_uid.to_string())
            .or_default()
            .tc_links
            .push(PodTcLink {
                iface: iface.to_string(),
                link,
                pin,
            });

        debug!(
            program,
            iface,
            direction = direction.as_str(),
            "BPF tc program attached"
        );
        Ok(())
    }

    fn detach_pod(&mut self, pod_uid: &str) -> Result<(), String> {
        let Some(links) = self.pod_links.remove(pod_uid) else {
            return Ok(());
        };

        // Detach every link, collecting failures instead of returning on the
        // first one, so each remaining attachment still gets its attempt.
        let mut errors = Vec::new();
        // An earlier failed cgroup detach left no handle to retry with. The
        // attachment cannot outlive the cgroup it is bound to, so it is
        // confirmed gone only once that cgroup no longer exists; until then
        // the failure is reported again (and retained) on every retry.
        let mut unconfirmed_cgroup_detaches = links.unconfirmed_cgroup_detaches;
        errors.extend(unconfirmed_cgroup_detaches.recheck(cgroup_path_may_exist));
        let mut retained_cgroup_links = Vec::new();
        for PodCgroupLink {
            cgroup_path,
            link,
            pin,
        } in links.cgroup_links
        {
            // A pinned link stays attached for as long as its pin exists, so
            // the pin goes first. If it cannot be removed the link is still
            // live: keep the handle and report it, so the removal retries.
            if let Some(pin_path) = &pin
                && let Err(e) = remove_pod_link_pin(pin_path)
            {
                errors.push(format!("cgroup program on '{cgroup_path}': {e}"));
                retained_cgroup_links.push(PodCgroupLink {
                    cgroup_path,
                    link,
                    pin,
                });
                continue;
            }
            // A failed cgroup detach consumes the link and leaves no handle to
            // retry with. It is reported and its cgroup path retained, so the
            // pending POD_DETACH retry cannot succeed vacuously.
            if let Err(e) = link.detach() {
                errors.push(format!("cgroup program on '{cgroup_path}': {e}"));
                unconfirmed_cgroup_detaches.record(cgroup_path);
            }
        }
        let mut retained = Vec::new();
        for PodTcLink { iface, link, pin } in links.tc_links {
            if let Some(pin_path) = &pin
                && let Err(e) = remove_pod_link_pin(pin_path)
            {
                errors.push(format!("{iface}: {e}"));
                retained.push(PodTcLink { iface, link, pin });
                continue;
            }
            // Capture the netlink filter identity before `detach` consumes the
            // link, so a failure can be retried.
            let rebuild = match (
                link.parent(),
                link.priority(),
                link.handle(),
                link.classid(),
            ) {
                (Ok(parent), Ok(priority), Ok(handle), Ok(classid)) => {
                    Some((parent, priority, handle, classid))
                }
                // A TCX fd link, whose detach is infallible.
                _ => None,
            };
            let Err(e) = link.detach() else {
                continue;
            };
            // Rebuilding fails when the interface no longer exists, and the
            // kernel removed its filters with the device. Anything that still
            // resolves keeps a handle and is reported, so the removal retries.
            let rebuilt = rebuild.and_then(|(parent, priority, handle, classid)| {
                let name = CString::new(iface.as_str()).ok()?;
                SchedClassifierLink::attached(&name, parent, priority, handle, classid).ok()
            });
            if let Some(link) = rebuilt {
                errors.push(format!("{iface}: {e}"));
                retained.push(PodTcLink {
                    iface,
                    link,
                    pin: None,
                });
            }
        }
        if !retained_cgroup_links.is_empty()
            || !retained.is_empty()
            || !unconfirmed_cgroup_detaches.is_empty()
        {
            self.pod_links.insert(
                pod_uid.to_string(),
                PodLinks {
                    cgroup_links: retained_cgroup_links,
                    tc_links: retained,
                    unconfirmed_cgroup_detaches,
                },
            );
        } else if !self.adopted_pod_links.contains_key(pod_uid) {
            remove_pod_link_dir_if_empty(pod_uid);
        }

        if errors.is_empty() {
            debug!(pod_uid, "BPF programs detached for pod");
            Ok(())
        } else {
            Err(format!(
                "Failed to detach BPF programs for pod: {}",
                errors.join(", ")
            ))
        }
    }

    fn retain_pod_for_restart(&mut self, pod_uid: &str) -> Result<(), String> {
        let Some(mut links) = self.pod_links.remove(pod_uid) else {
            return Ok(());
        };
        let before = links.cgroup_links.len() + links.tc_links.len();
        // Dropping a pinned link closes only this process's handle; the pin
        // keeps the kernel link (and the maps its program reads) alive, so the
        // pod stays captured and guarded until the next generation adopts it.
        links.cgroup_links.retain(|link| link.pin.is_none());
        links.tc_links.retain(|link| link.pin.is_none());
        let unpinned = links.cgroup_links.len() + links.tc_links.len();
        debug!(
            pod_uid,
            pinned = before - unpinned,
            unpinned,
            "Leaving the pod's pinned links attached for the next node-agent generation"
        );
        if unpinned == 0 && links.unconfirmed_cgroup_detaches.is_empty() {
            return Ok(());
        }
        // An unpinned link dies with this process anyway and no later
        // generation could adopt or release it: detach it explicitly, with the
        // same failure reporting as any other removal.
        self.pod_links.insert(pod_uid.to_string(), links);
        self.detach_pod(pod_uid)
    }

    fn adopted_pod_uids(&self) -> Vec<String> {
        let mut uids: Vec<String> = self.adopted_pod_links.keys().cloned().collect();
        uids.sort();
        uids
    }

    fn release_adopted_pod_links(&mut self, pod_uid: &str) -> Result<(), String> {
        let Some(mut pins) = self.adopted_pod_links.remove(pod_uid) else {
            return Ok(());
        };
        if pins.is_empty() {
            // The load-time scan could not read this pod's pin directory. List
            // it now; by this point it may also hold this generation's own
            // pins for the pod, which must stay.
            let own: Vec<PathBuf> = self
                .pod_links
                .get(pod_uid)
                .map(|links| {
                    links
                        .cgroup_links
                        .iter()
                        .filter_map(|link| link.pin.clone())
                        .chain(links.tc_links.iter().filter_map(|link| link.pin.clone()))
                        .collect()
                })
                .unwrap_or_default();
            let Some(dir) = pod_link_pin_dir(pod_uid) else {
                return Ok(());
            };
            match list_pod_link_pins(&dir) {
                Ok(found) => pins = found.into_iter().filter(|pin| !own.contains(pin)).collect(),
                Err(e) => {
                    self.adopted_pod_links
                        .insert(pod_uid.to_string(), Vec::new());
                    return Err(format!(
                        "Failed to list the previous generation's pinned links for pod in {}: {e}",
                        dir.display()
                    ));
                }
            }
        }
        let mut errors = Vec::new();
        let mut kept = Vec::new();
        for pin in pins {
            // Removing the pin drops the last reference to the earlier
            // generation's link, which detaches it.
            if let Err(e) = remove_pod_link_pin(&pin) {
                errors.push(e);
                kept.push(pin);
            }
        }
        if !kept.is_empty() {
            self.adopted_pod_links.insert(pod_uid.to_string(), kept);
        } else if !self.pod_links.contains_key(pod_uid) {
            remove_pod_link_dir_if_empty(pod_uid);
        }
        if errors.is_empty() {
            debug!(
                pod_uid,
                "Released the previous generation's pinned links for pod"
            );
            Ok(())
        } else {
            Err(format!(
                "Failed to release the previous generation's pinned links for pod: {}",
                errors.join(", ")
            ))
        }
    }

    fn update_pod_ip(&mut self, ip: Ipv4Addr, info: &PodInfo) -> Result<(), String> {
        let maps = self.maps.as_mut().ok_or("BPF maps not initialized")?;
        maps.insert_pod_ip(ip, info)
    }

    fn remove_pod_ip(&mut self, ip: Ipv4Addr) -> Result<(), String> {
        let maps = self.maps.as_mut().ok_or("BPF maps not initialized")?;
        maps.remove_pod_ip(ip)
    }

    fn update_pod_ip6(&mut self, ip: Ipv6Addr, info: &PodInfo) -> Result<(), String> {
        let maps = self.maps.as_mut().ok_or("BPF maps not initialized")?;
        maps.insert_pod_ip6(ip, info)
    }

    fn remove_pod_ip6(&mut self, ip: Ipv6Addr) -> Result<(), String> {
        let maps = self.maps.as_mut().ok_or("BPF maps not initialized")?;
        maps.remove_pod_ip6(ip)
    }

    fn update_node_ip(&mut self, ip: Ipv4Addr) -> Result<(), String> {
        let maps = self.maps.as_mut().ok_or("BPF maps not initialized")?;
        maps.insert_node_ip(ip)?;
        self.node_source_ipv4_present = true;
        Ok(())
    }

    fn update_node_ip6(&mut self, ip: Ipv6Addr) -> Result<(), String> {
        let maps = self.maps.as_mut().ok_or("BPF maps not initialized")?;
        maps.insert_node_ip6(ip)?;
        self.node_source_ipv6_present = true;
        Ok(())
    }

    fn has_node_source_ipv4(&self) -> bool {
        self.node_source_ipv4_present
    }

    fn has_node_source_ipv6(&self) -> bool {
        self.node_source_ipv6_present
    }

    fn attach_ingress_redirect(&mut self, iface: &str) -> Result<(), String> {
        let bpf = self.bpf_mut()?;
        let prog: &mut SchedClassifier = bpf
            .program_mut(INGRESS_REDIRECT_PROGRAM)
            .ok_or_else(|| format!("BPF program '{INGRESS_REDIRECT_PROGRAM}' not found"))?
            .try_into()
            .map_err(|e| format!("'{INGRESS_REDIRECT_PROGRAM}' type mismatch: {e}"))?;

        // `bpf_sk_assign` is ingress-only, so this classifier is never attached
        // on egress. Attaching it there would silently no-op the redirect while
        // still consuming a filter slot.
        let iface_name = interface_cstring(iface)?;
        let link_id = prog
            .attach(&iface_name, TcAttachType::Ingress)
            .map_err(|e| {
                format!("Failed to attach '{INGRESS_REDIRECT_PROGRAM}' to '{iface}' ingress: {e}")
            })?;
        // Take ownership of the link immediately. See [`IngressRedirectLink`]:
        // a link id alone is single-use, so keeping it in the program's map
        // would make a failed detach unrecoverable and unobservable.
        //
        // `take_link` can only fail if the id is absent from the map, which
        // cannot happen for an id `attach` just returned; treat it as an attach
        // failure and record nothing, so no phantom "attached" entry pins the
        // local-delivery routing. The link stays owned by the program and is
        // detached when `Ebpf` is dropped by `cleanup_all`.
        let link = prog.take_link(link_id).map_err(|e| {
            format!(
                "Attached '{INGRESS_REDIRECT_PROGRAM}' to '{iface}' ingress but could not take \
                 ownership of its link: {e}"
            )
        })?;
        self.ingress_redirect_links.push(IngressRedirectLink {
            iface: iface.to_string(),
            link: Some(link),
        });

        info!(
            program = INGRESS_REDIRECT_PROGRAM,
            iface, "NodeWaypoint inbound tc ingress redirect attached"
        );
        Ok(())
    }

    /// Detach every attached ingress-redirect classifier, **retaining every
    /// attachment that did not provably come down**.
    ///
    /// Needs no program lookup at all: the links are owned here (see
    /// [`IngressRedirectLink`]), so there is no `program_mut` / type-conversion
    /// step that could drop the whole set before a single detach was attempted.
    ///
    /// A per-interface failure keeps its entry — rebuilt from the link's netlink
    /// filter identity when possible, so `cleanup_all`'s retry is a real second
    /// attempt rather than a no-op — and keeps
    /// [`Self::ingress_redirect_attached`] reporting `true`, which is what stops
    /// the node-agent from removing the local-delivery routing while a
    /// classifier may still be assigning sockets.
    fn detach_ingress_redirect(&mut self) -> Result<(), String> {
        if self.ingress_redirect_links.is_empty() {
            return Ok(());
        }

        // Detach every interface, collecting failures instead of returning on
        // the first one: a partially-detached redirect is the dangerous state,
        // so each remaining link must still get its detach attempt.
        let mut errors = Vec::new();
        let mut retained = Vec::new();
        for entry in std::mem::take(&mut self.ingress_redirect_links) {
            let IngressRedirectLink { iface, link } = entry;
            let Some(link) = link else {
                // A previous detach consumed the link without succeeding and
                // nothing could be rebuilt. There is no handle to retry with,
                // but the kernel filter may still be live, so keep reporting it.
                errors.push(format!(
                    "{iface}: no retryable link handle remains after an earlier failed detach"
                ));
                retained.push(IngressRedirectLink { iface, link: None });
                continue;
            };
            // Capture the netlink filter identity BEFORE `detach` consumes the
            // link. `Link::detach` takes `self`, so without this the handle is
            // gone the moment the netlink delete fails.
            let rebuild = match (
                link.parent(),
                link.priority(),
                link.handle(),
                link.classid(),
            ) {
                (Ok(parent), Ok(priority), Ok(handle), Ok(classid)) => {
                    Some((parent, priority, handle, classid))
                }
                // A TCX fd link, whose detach is infallible — it can never reach
                // the rebuild path below.
                _ => None,
            };
            match link.detach() {
                Ok(()) => debug!(
                    program = INGRESS_REDIRECT_PROGRAM,
                    iface, "NodeWaypoint inbound tc ingress redirect detached"
                ),
                Err(e) => {
                    errors.push(format!("{iface}: {e}"));
                    let rebuilt = rebuild.and_then(|(parent, priority, handle, classid)| {
                        let name = CString::new(iface.as_str()).ok()?;
                        SchedClassifierLink::attached(&name, parent, priority, handle, classid).ok()
                    });
                    if rebuilt.is_none() {
                        warn!(
                            program = INGRESS_REDIRECT_PROGRAM,
                            iface,
                            "Could not rebuild a retryable handle for the failed ingress redirect \
                             detach; the classifier is still reported attached so its \
                             local-delivery routing is retained"
                        );
                    }
                    retained.push(IngressRedirectLink {
                        iface,
                        link: rebuilt,
                    });
                }
            }
        }
        self.ingress_redirect_links = retained;

        if errors.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "Failed to detach '{INGRESS_REDIRECT_PROGRAM}' from {}",
                errors.join(", ")
            ))
        }
    }

    fn ingress_redirect_attached(&self) -> bool {
        !self.ingress_redirect_links.is_empty()
    }

    fn update_pod_inbound_ports(&mut self, ip: Ipv4Addr, ports: &[u16]) -> Result<(), String> {
        let maps = self.maps.as_mut().ok_or("BPF maps not initialized")?;
        maps.replace_pod_inbound_ports(ip, ports)
    }

    fn clear_pod_inbound_ports(&mut self, ip: Ipv4Addr) -> Result<(), String> {
        let maps = self.maps.as_mut().ok_or("BPF maps not initialized")?;
        maps.replace_pod_inbound_ports(ip, &[])
    }

    fn update_pod_inbound_ports6(&mut self, ip: Ipv6Addr, ports: &[u16]) -> Result<(), String> {
        let maps = self.maps.as_mut().ok_or("BPF maps not initialized")?;
        maps.replace_pod_inbound_ports6(ip, ports)
    }

    fn clear_pod_inbound_ports6(&mut self, ip: Ipv6Addr) -> Result<(), String> {
        let maps = self.maps.as_mut().ok_or("BPF maps not initialized")?;
        maps.replace_pod_inbound_ports6(ip, &[])
    }

    fn replace_udp_reply_sources(&mut self, sources: &[(IpAddr, u16)]) -> Result<(), String> {
        let maps = self.maps.as_mut().ok_or("BPF maps not initialized")?;
        maps.replace_udp_reply_sources(sources)
    }

    fn replace_udp_relay_cgroups(&mut self, cgroup_ids: &[u64]) -> Result<(), String> {
        let maps = self.maps.as_mut().ok_or("BPF maps not initialized")?;
        maps.replace_udp_relay_cgroups(cgroup_ids)
    }

    fn set_udp_reply_sources_enabled(&mut self, enabled: bool) -> Result<(), String> {
        let maps = self.maps.as_mut().ok_or("BPF maps not initialized")?;
        maps.set_udp_reply_sources_enabled(enabled)
    }

    fn update_node_probe_port(&mut self, ip: Ipv4Addr, port: u16) -> Result<(), String> {
        let maps = self.maps.as_mut().ok_or("BPF maps not initialized")?;
        maps.insert_node_probe_port(ip, port)
    }

    fn remove_node_probe_port(&mut self, ip: Ipv4Addr, port: u16) -> Result<(), String> {
        let maps = self.maps.as_mut().ok_or("BPF maps not initialized")?;
        maps.remove_node_probe_port(ip, port)
    }

    fn update_node_probe_port6(&mut self, ip: Ipv6Addr, port: u16) -> Result<(), String> {
        let maps = self.maps.as_mut().ok_or("BPF maps not initialized")?;
        maps.insert_node_probe_port6(ip, port)
    }

    fn remove_node_probe_port6(&mut self, ip: Ipv6Addr, port: u16) -> Result<(), String> {
        let maps = self.maps.as_mut().ok_or("BPF maps not initialized")?;
        maps.remove_node_probe_port6(ip, port)
    }

    fn update_bypass_uid(&mut self, uid: u32) -> Result<(), String> {
        let maps = self.maps.as_mut().ok_or("BPF maps not initialized")?;
        maps.insert_bypass_uid(uid)
    }

    fn update_cidr_exclude(&mut self, cidr: &str) -> Result<(), String> {
        let maps = self.maps.as_mut().ok_or("BPF maps not initialized")?;
        maps.insert_cidr_exclude(cidr)
    }

    fn update_cidr_include(&mut self, cidr: &str) -> Result<(), String> {
        let maps = self.maps.as_mut().ok_or("BPF maps not initialized")?;
        maps.insert_cidr_include(cidr)
    }

    fn update_port_exclude(&mut self, port: u16) -> Result<(), String> {
        let maps = self.maps.as_mut().ok_or("BPF maps not initialized")?;
        maps.insert_port_exclude(port)
    }

    fn update_pod_include_ports(
        &mut self,
        cgroup_id: u64,
        policy: &IncludePortsPolicy,
    ) -> Result<(), String> {
        let maps = self.maps.as_mut().ok_or("BPF maps not initialized")?;
        maps.insert_include_ports(cgroup_id, policy)
    }

    fn remove_pod_include_ports(&mut self, cgroup_id: u64) -> Result<(), String> {
        let maps = self.maps.as_mut().ok_or("BPF maps not initialized")?;
        maps.remove_include_ports(cgroup_id)
    }

    fn update_workload_identity(
        &mut self,
        cgroup_id: u64,
        identity: &ferrum_ebpf_common::WorkloadIdentity,
    ) -> Result<(), String> {
        let maps = self.maps.as_mut().ok_or("BPF maps not initialized")?;
        maps.insert_workload_identity(cgroup_id, identity)
    }

    fn remove_workload_identity(&mut self, cgroup_id: u64) -> Result<(), String> {
        let maps = self.maps.as_mut().ok_or("BPF maps not initialized")?;
        maps.remove_workload_identity(cgroup_id)
    }

    fn attach_sock_ops(&mut self, cgroup_root: &str) -> Result<(), String> {
        if self.sock_ops_link_id.is_some() {
            // Already attached — idempotent, no-op.
            return Ok(());
        }

        let cgroup_fd = File::open(cgroup_root)
            .map_err(|e| format!("Failed to open cgroup root '{cgroup_root}': {e}"))?;

        let bpf = self.bpf_mut()?;

        // Look up the program before we try to attach. The program may
        // not be present (load failed best-effort above) — that's
        // surfaced as a clean error instead of an unwrap panic.
        let Some(prog_ref) = bpf.program_mut(BPF_PROGRAM_SOCK_OPS) else {
            return Err(format!(
                "SOCK_OPS program '{BPF_PROGRAM_SOCK_OPS}' not loaded; cannot attach"
            ));
        };
        let prog: &mut SockOps = prog_ref
            .try_into()
            .map_err(|e| format!("'{BPF_PROGRAM_SOCK_OPS}' is not a SockOps program: {e}"))?;

        let link_id = prog
            .attach(cgroup_fd.as_fd(), CgroupAttachMode::Single)
            .map_err(|e| format!("Failed to attach SOCK_OPS to '{cgroup_root}': {e}"))?;

        // Pin BEFORE storing link_id so a pinning failure can detach the
        // program atomically. Without this, a pinning failure (bpffs not
        // mounted, ENOSPC, permission denied on /sys/fs/bpf/ferrum/) leaves
        // the SOCK_OPS program attached and burning kernel CPU on every TCP
        // socket op cluster-wide, while writing into a ringbuf no userspace
        // process can ever drain. Better to fail closed.
        if let Err(e) = pin_sock_ops_maps(bpf) {
            warn!(
                error = %e,
                "Failed to pin SOCK_OPS maps; detaching program to avoid leaking an unreachable ringbuf"
            );
            // Re-fetch prog_mut because the previous binding's borrow ended
            // when pin_sock_ops_maps returned (it took &mut Ebpf).
            if let Some(prog_ref) = bpf.program_mut(BPF_PROGRAM_SOCK_OPS) {
                if let Ok(prog) = TryInto::<&mut SockOps>::try_into(prog_ref) {
                    if let Err(detach_err) = prog.detach(link_id) {
                        warn!(
                            error = %detach_err,
                            "Best-effort detach of SOCK_OPS after pin failure also failed"
                        );
                    }
                }
            }
            return Err(e);
        }
        // Only record the link_id once pinning has succeeded — keeps the
        // recorded lifecycle state consistent with what's actually live.
        self.sock_ops_link_id = Some(link_id);

        info!(
            cgroup_root,
            pin_path = BPF_SOCK_OPS_EVENTS_PIN_PATH,
            "SOCK_OPS program attached and event ringbuf pinned"
        );
        Ok(())
    }

    fn validate_startup_ready(&self, require_sock_ops: bool) -> Result<(), String> {
        if self.bpf.is_none() {
            return Err("BPF programs are not loaded".to_string());
        }
        // `BpfMaps::from_ebpf` refuses an ELF missing any Ferrum map, so
        // initialized maps are complete for every capture topology.
        if self.maps.is_none() {
            return Err("BPF maps are not initialized".to_string());
        }
        if require_sock_ops && self.sock_ops_link_id.is_none() {
            return Err("SOCK_OPS identity bridge is not attached".to_string());
        }
        if require_sock_ops && !self.orig_dst_maps_pinned {
            return Err("original-destination identity maps are not pinned".to_string());
        }
        Ok(())
    }

    fn cleanup_all(&mut self) -> Result<(), String> {
        // Close the shared authorization lane before detaching classifiers or
        // dropping map ownership. Cleanup continues even if this write fails:
        // dropping the tc links/program is the stronger revocation, but the
        // gate failure is still returned rather than hidden.
        let reply_source_gate_error = self
            .maps
            .as_mut()
            .and_then(|maps| maps.set_udp_reply_sources_enabled(false).err());
        // Detach the node-level ingress redirect explicitly and BEFORE dropping
        // `Ebpf`. This is the genuine retry the callers treat it as: the links
        // are owned by this backend (not by the program's link map, which
        // `self.bpf = None` below would tear down), so a link that failed to
        // detach earlier is attempted again here — and if it fails again it
        // STAYS recorded. `ingress_redirect_attached()` therefore keeps
        // reporting a possibly-live classifier after cleanup, which is what the
        // node-agent keys its routing teardown off: a classifier left steering
        // traffic at a listener that is shutting down would black-hole inbound
        // traffic for every enrolled pod on the node, and removing its
        // local-delivery routing first would strand assigned packets.
        if let Err(e) = self.detach_ingress_redirect() {
            warn!(
                error = %e,
                "Failed to detach the inbound tc ingress redirect during cleanup; it stays \
                 recorded as attached so its local-delivery routing is retained"
            );
        }
        // Pinned per-pod links (and adopted ones) stay attached: dropping a
        // handle closes only this process's fd. That is the point of pinning
        // them (GHSA-7q68-vc4h-r27x): a node-agent that stops, crashes, or
        // fails startup must leave enrolled pods captured and guarded. Unpinned
        // links are detached by their `Drop`.
        self.pod_links.clear();
        self.adopted_pod_links.clear();
        self.sock_ops_link_id = None;
        self.first_byte_hooks_attached = false;
        self.orig_dst_maps_pinned = false;
        self.maps = None;
        self.bpf = None;
        // Best-effort: unpin the SOCK_OPS and orig-dst maps so a stale pin
        // doesn't mislead a future mesh-proxy start. Missing pin is fine.
        let _ = fs::remove_file(BPF_SOCK_OPS_EVENTS_PIN_PATH);
        let _ = fs::remove_file(BPF_SOCK_OPS_STATS_PIN_PATH);
        let _ = fs::remove_file(BPF_ACCEPT_FIRST_BYTE_SOCKETS_PIN_PATH);
        let _ = fs::remove_file(BPF_ORIG_DST4_PIN_PATH);
        let _ = fs::remove_file(BPF_ORIG_DST6_PIN_PATH);
        info!("BPF programs and maps cleaned up");
        match reply_source_gate_error {
            Some(error) => Err(format!(
                "BPF cleanup detached the programs after the NodeWaypoint UDP reply-source gate could not be disabled: {error}"
            )),
            None => Ok(()),
        }
    }
}

fn attach_first_byte_hooks(bpf: &mut Ebpf) -> Result<(), String> {
    for name in [
        BPF_PROGRAM_FIRST_BYTE_PARSER,
        BPF_PROGRAM_FIRST_BYTE_VERDICT,
    ] {
        let prog: &mut SkSkb = bpf
            .program_mut(name)
            .ok_or_else(|| format!("BPF program '{name}' not found in ELF"))?
            .try_into()
            .map_err(|e| format!("'{name}' is not an SkSkb program: {e}"))?;
        prog.load()
            .map_err(|e| format!("Failed to load BPF program '{name}': {e}"))?;
    }

    let map_fd = {
        let sockets =
            SockHash::<_, u64>::try_from(bpf.map(BPF_MAP_ACCEPT_FIRST_BYTE_SOCKETS).ok_or_else(
                || format!("BPF map '{BPF_MAP_ACCEPT_FIRST_BYTE_SOCKETS}' not found"),
            )?)
            .map_err(|e| format!("'{BPF_MAP_ACCEPT_FIRST_BYTE_SOCKETS}' is not a SockHash: {e}"))?;
        sockets
            .fd()
            .try_clone()
            .map_err(|e| format!("Failed to clone first-byte sockhash fd: {e}"))?
    };

    let parser_link = {
        let parser: &mut SkSkb = bpf
            .program_mut(BPF_PROGRAM_FIRST_BYTE_PARSER)
            .ok_or_else(|| "first-byte parser disappeared after load".to_string())?
            .try_into()
            .map_err(|e| format!("first-byte parser type changed after load: {e}"))?;
        parser
            .attach(&map_fd)
            .map_err(|e| format!("Failed to attach first-byte stream parser: {e}"))?
    };

    let verdict_result = {
        let verdict: &mut SkSkb = bpf
            .program_mut(BPF_PROGRAM_FIRST_BYTE_VERDICT)
            .ok_or_else(|| "first-byte verdict disappeared after load".to_string())?
            .try_into()
            .map_err(|e| format!("first-byte verdict type changed after load: {e}"))?;
        verdict.attach(&map_fd)
    };
    if let Err(e) = verdict_result {
        if let Some(parser_ref) = bpf.program_mut(BPF_PROGRAM_FIRST_BYTE_PARSER)
            && let Ok(parser) = TryInto::<&mut SkSkb>::try_into(parser_ref)
        {
            let _ = parser.detach(parser_link);
        }
        return Err(format!("Failed to attach first-byte stream verdict: {e}"));
    }

    debug!(
        parser = BPF_PROGRAM_FIRST_BYTE_PARSER,
        verdict = BPF_PROGRAM_FIRST_BYTE_VERDICT,
        map = BPF_MAP_ACCEPT_FIRST_BYTE_SOCKETS,
        "BPF accept-to-first-byte SK_SKB hooks attached"
    );
    Ok(())
}

/// Resolve `FERRUM_BPF_SOCK_OPS_RINGBUF_BYTES` with the kernel-default
/// fallback. Invalid (non-numeric / zero / non-power-of-two) values are
/// rejected with a `warn!` and silently fall back to the default so the
/// gateway never refuses to start over an observability tuning knob.
fn resolve_sock_ops_ringbuf_bytes() -> u32 {
    let Some(raw) =
        crate::config::conf_file::resolve_ferrum_var("FERRUM_BPF_SOCK_OPS_RINGBUF_BYTES")
    else {
        return SOCK_OPS_RINGBUF_DEFAULT_BYTES;
    };
    // 256 MiB is a generous ceiling for a per-node TCP-event ringbuf.
    // Stops operator typos (e.g., 2147483648 instead of 4194304) from
    // claiming a gigabyte of locked kernel memory on every mesh-proxy
    // node. Plenty of headroom for high-traffic node-waypoints.
    const MAX_BYTES: u32 = 256 * 1024 * 1024;
    match raw.trim().parse::<u32>() {
        Ok(n) if n >= 4096 && n <= MAX_BYTES && n.is_power_of_two() => n,
        Ok(n) if n > MAX_BYTES => {
            warn!(
                value = n,
                max_bytes = MAX_BYTES,
                "FERRUM_BPF_SOCK_OPS_RINGBUF_BYTES exceeds maximum supported size; using default {}",
                SOCK_OPS_RINGBUF_DEFAULT_BYTES
            );
            SOCK_OPS_RINGBUF_DEFAULT_BYTES
        }
        Ok(n) => {
            warn!(
                value = n,
                "FERRUM_BPF_SOCK_OPS_RINGBUF_BYTES must be a power of two between 4096 and {}; using default {}",
                MAX_BYTES,
                SOCK_OPS_RINGBUF_DEFAULT_BYTES
            );
            SOCK_OPS_RINGBUF_DEFAULT_BYTES
        }
        Err(e) => {
            warn!(
                raw = %raw,
                error = %e,
                "FERRUM_BPF_SOCK_OPS_RINGBUF_BYTES is not a valid u32; using default {}",
                SOCK_OPS_RINGBUF_DEFAULT_BYTES
            );
            SOCK_OPS_RINGBUF_DEFAULT_BYTES
        }
    }
}

/// Pin the original-destination maps at their well-known paths so the
/// node-waypoint mesh-proxy can open them by path (GAP-1b). Creates the
/// `/sys/fs/bpf/ferrum` parent if needed; bpffs must already be mounted.
fn pin_orig_dst_maps(bpf: &mut Ebpf) -> Result<(), String> {
    if let Some(parent) = std::path::Path::new(BPF_ORIG_DST4_PIN_PATH).parent()
        && let Err(e) = fs::create_dir_all(parent)
    {
        return Err(format!(
            "Failed to create pin parent dir '{}': {e}",
            parent.display()
        ));
    }
    pin_map_at(bpf, BPF_MAP_ORIG_DST4, BPF_ORIG_DST4_PIN_PATH)?;
    pin_map_at(bpf, BPF_MAP_ORIG_DST6, BPF_ORIG_DST6_PIN_PATH)?;
    Ok(())
}

fn pin_sock_ops_maps(bpf: &mut Ebpf) -> Result<(), String> {
    // Ensure the parent dir exists. /sys/fs/bpf must already be mounted
    // (bpffs); we only need to create the /ferrum subdirectory.
    if let Some(parent) = std::path::Path::new(BPF_SOCK_OPS_EVENTS_PIN_PATH).parent()
        && let Err(e) = fs::create_dir_all(parent)
    {
        return Err(format!(
            "Failed to create pin parent dir '{}': {e}",
            parent.display()
        ));
    }
    // The events ringbuf pin is the generation commit marker. Unpublish the old
    // marker before touching either dependent pin, then publish the replacement
    // marker only after stats and SockHash are ready. Unlinking preserves old
    // consumers' already-open map fds while preventing a new consumer from
    // retaining a mixed generation; every failure below leaves no visible
    // marker for the partial generation.
    remove_pin_if_present(BPF_SOCK_OPS_EVENTS_PIN_PATH)?;
    pin_map_at(bpf, BPF_MAP_SOCK_OPS_STATS, BPF_SOCK_OPS_STATS_PIN_PATH)?;
    pin_map_at(
        bpf,
        BPF_MAP_ACCEPT_FIRST_BYTE_SOCKETS,
        BPF_ACCEPT_FIRST_BYTE_SOCKETS_PIN_PATH,
    )?;
    pin_map_at(bpf, BPF_MAP_SOCK_OPS_EVENTS, BPF_SOCK_OPS_EVENTS_PIN_PATH)?;
    Ok(())
}

fn pin_map_at(bpf: &mut Ebpf, map_name: &str, pin_path: &str) -> Result<(), String> {
    // If a stale pin exists (e.g. previous run did not clean up), remove
    // it so the new map gets pinned fresh. Missing paths (including a
    // concurrent disappearance) are benign; all other errors are fatal.
    remove_pin_if_present(pin_path)?;
    let map = bpf
        .map_mut(map_name)
        .ok_or_else(|| format!("BPF map '{map_name}' not found"))?;
    map.pin(pin_path)
        .map_err(|e| format!("Failed to pin '{map_name}' at '{pin_path}': {e}"))
}

fn remove_pin_if_present(pin_path: &str) -> Result<(), String> {
    match fs::remove_file(pin_path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("Failed to remove stale pin '{pin_path}': {e}")),
    }
}

/// Whether aya attaches cgroup programs as a kernel `bpf_link` (pinnable) on
/// this kernel. Mirrors `CgroupSockAddr::attach`, which uses `bpf_link_create`
/// from 5.7 and the unpinnable legacy `BPF_PROG_ATTACH` below it (or when the
/// version cannot be read).
fn cgroup_links_are_fd_links() -> bool {
    KernelVersion::current().is_ok_and(|current| current >= KernelVersion::new(5, 7, 0))
}

/// Why a per-pod link was not pinned.
enum PinPodLinkError<L> {
    /// The link is still attached and owned by the caller, just not pinned.
    Kept(L, String),
    /// The failed pin consumed the only handle, which detached the link.
    Lost(String),
}

/// Pin one freshly attached per-pod link under
/// `BPF_POD_LINK_PIN_DIR/<pod uid>/<name>-<kernel link id>` (GHSA-7q68-vc4h-r27x).
///
/// The kernel link id keeps the name unique against the pins an earlier
/// generation left in the same directory (a live link's id is never reused), so
/// the new pin never displaces the one still enforcing until it is released.
fn pin_pod_link<L>(
    pod_uid: &str,
    name: &str,
    link: L,
) -> Result<(L, Option<PathBuf>), PinPodLinkError<L>>
where
    L: TryInto<FdLink, Error = LinkError> + TryFrom<FdLink, Error = LinkError>,
{
    let Some(dir) = pod_link_pin_dir(pod_uid) else {
        return Err(PinPodLinkError::Kept(
            link,
            "pod UID is not a safe bpffs path component".to_string(),
        ));
    };
    if let Err(e) = fs::create_dir_all(&dir) {
        return Err(PinPodLinkError::Kept(
            link,
            format!("cannot create '{}': {e}", dir.display()),
        ));
    }
    // Callers convert only links they verified are `bpf_link`s, for which this
    // cannot fail; a failure here dropped (detached) the link.
    let fd_link: FdLink = link
        .try_into()
        .map_err(|e| PinPodLinkError::Lost(format!("not a pinnable bpf_link: {e}")))?;
    let link_id = match fd_link.info() {
        Ok(info) => info.id(),
        Err(e) => {
            let reason = format!("cannot read the link id: {e}");
            return match L::try_from(fd_link) {
                Ok(link) => Err(PinPodLinkError::Kept(link, reason)),
                Err(_) => Err(PinPodLinkError::Lost(reason)),
            };
        }
    };
    let path = dir.join(format!("{name}-{link_id}"));
    let pinned = fd_link
        .pin(&path)
        .map_err(|e| PinPodLinkError::Lost(format!("pin at '{}': {e}", path.display())))?;
    match L::try_from(FdLink::from(pinned)) {
        Ok(link) => Ok((link, Some(path))),
        Err(e) => {
            // Unreachable for the link types we pin. The handle is gone, so do
            // not leave an attachment nothing tracks: drop the pin too.
            let _ = fs::remove_file(&path);
            Err(PinPodLinkError::Lost(format!(
                "pinned link changed type: {e}"
            )))
        }
    }
}

/// `BPF_POD_LINK_PIN_DIR/<pod uid>`, or `None` when the UID is not a plain path
/// component (a Kubernetes UID never is anything else).
fn pod_link_pin_dir(pod_uid: &str) -> Option<PathBuf> {
    pod_link_pin_dir_under(Path::new(BPF_POD_LINK_PIN_DIR), pod_uid)
}

fn pod_link_pin_dir_under(root: &Path, pod_uid: &str) -> Option<PathBuf> {
    let safe = !pod_uid.is_empty()
        && pod_uid.len() <= 128
        && pod_uid != "."
        && pod_uid != ".."
        && pod_uid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    safe.then(|| root.join(pod_uid))
}

/// Remove one per-pod link pin. An absent pin is already released.
fn remove_pod_link_pin(pin: &Path) -> Result<(), String> {
    match fs::remove_file(pin) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("cannot remove pin '{}': {e}", pin.display())),
    }
}

/// Best-effort removal of a pod's now-empty pin directory.
fn remove_pod_link_dir_if_empty(pod_uid: &str) {
    if let Some(dir) = pod_link_pin_dir(pod_uid) {
        let _ = fs::remove_dir(dir);
    }
}

/// Every per-pod link pin under `root`, keyed by pod UID. Missing `root` (first
/// start, or no pod was ever enrolled) yields nothing; any other failure to
/// list `root` is an error.
fn scan_pinned_pod_links(root: &Path) -> Result<HashMap<String, Vec<PathBuf>>, String> {
    let mut adopted = HashMap::new();
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(adopted),
        Err(e) => {
            return Err(format!(
                "Cannot list the per-pod link pins of a previous node-agent generation in {}: {e}",
                root.display()
            ));
        }
    };
    for entry in entries {
        let entry = entry.map_err(|e| {
            format!(
                "Cannot list the per-pod link pins of a previous node-agent generation in {}: {e}",
                root.display()
            )
        })?;
        let Some(pod_uid) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Some(dir) = pod_link_pin_dir_under(root, &pod_uid) else {
            continue;
        };
        // Only a confirmed non-directory is skipped; an unknown type is
        // listed below, and a listing failure adopts the pod unscanned.
        if entry.file_type().is_ok_and(|kind| !kind.is_dir()) {
            continue;
        }
        let pins = match list_pod_link_pins(&dir) {
            Ok(pins) => pins,
            Err(e) => {
                // Still adopt the pod, with its pins unknown: skipping it would
                // let this generation stack its own links on the earlier ones
                // with nothing left to release them. The release lists the
                // directory again.
                warn!(
                    pin_dir = %dir.display(),
                    error = %e,
                    "Cannot list a pod's link pins from a previous node-agent generation; \
                     retrying when the pod's links are released"
                );
                adopted.insert(pod_uid, Vec::new());
                continue;
            }
        };
        if pins.is_empty() {
            let _ = fs::remove_dir(&dir);
            continue;
        }
        adopted.insert(pod_uid, pins);
    }
    Ok(adopted)
}

/// The link pins in one pod's pin directory, sorted. A missing directory has
/// none. Any entry that cannot be read fails the whole listing: a pin missed
/// here would never be released.
fn list_pod_link_pins(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut pins = Vec::new();
    for entry in entries {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            pins.push(entry.path());
        }
    }
    pins.sort();
    Ok(pins)
}

/// aya identifies interfaces by C string; reject names with an interior NUL.
fn interface_cstring(iface: &str) -> Result<CString, String> {
    CString::new(iface).map_err(|_| format!("Interface name '{iface}' contains a NUL byte"))
}

#[cfg(test)]
mod pin_scan_tests {
    use super::scan_pinned_pod_links;
    use std::fs;

    #[test]
    fn missing_pin_root_adopts_nothing() {
        let root = tempfile::tempdir().unwrap();
        let adopted = scan_pinned_pod_links(&root.path().join("absent")).unwrap();
        assert!(adopted.is_empty());
    }

    #[test]
    fn unlistable_pin_root_fails_the_load() {
        // GHSA-7q68-vc4h-r27x: a generation that cannot see the earlier pins
        // must not start and stack its own hooks on them.
        let root = tempfile::tempdir().unwrap();
        let not_a_dir = root.path().join("pods");
        fs::write(&not_a_dir, b"").unwrap();
        assert!(scan_pinned_pod_links(&not_a_dir).is_err());
    }

    #[test]
    fn scan_adopts_each_pods_pins_and_drops_empty_pod_dirs() {
        let root = tempfile::tempdir().unwrap();
        let pod = root.path().join("pod-a");
        fs::create_dir(&pod).unwrap();
        fs::write(pod.join("tc-egress-7"), b"").unwrap();
        fs::write(pod.join("cgroup-ferrum_connect4-5"), b"").unwrap();
        let empty = root.path().join("pod-empty");
        fs::create_dir(&empty).unwrap();

        let adopted = scan_pinned_pod_links(root.path()).unwrap();

        assert_eq!(adopted.len(), 1);
        assert_eq!(
            adopted["pod-a"],
            vec![
                pod.join("cgroup-ferrum_connect4-5"),
                pod.join("tc-egress-7")
            ]
        );
        assert!(!empty.exists());
    }
}

/// Live-kernel verification (GAP-2M / connect-side datapath).
///
/// These tests need a real Linux >= 5.7 kernel with cgroup v2 + bpffs and
/// `CAP_BPF`/root, so they are `#[ignore]`d and only run via the dedicated
/// `ebpf-live` CI job. CI sets `FERRUM_LIVE_TESTS_REQUIRED=1`, so prerequisite
/// gaps fail there instead of passing as skips; local ad-hoc runs still
/// self-skip when the kernel lacks the prerequisites.
#[cfg(test)]
mod live_kernel_tests {
    use super::{AyaEbpfBackend, FdLink};
    use crate::ebpf::kernel_probe::probe_kernel;
    use crate::ebpf::{BPF_ORIG_DST4_PIN_PATH, BPF_ORIG_DST6_PIN_PATH, EbpfBackend};
    use aya::maps::{HashMap as BpfHashMap, Map, MapData, MapError};
    use aya::programs::{SchedClassifier, TcAttachType};
    use ferrum_ebpf_common::{OrigDst4, OrigDstKey, WorkloadIdentity};
    use std::fs;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};

    const CGROUP_ROOT: &str = "/sys/fs/cgroup";
    const BPF_FS: &str = "/sys/fs/bpf";

    fn live_tests_required() -> bool {
        std::env::var("FERRUM_LIVE_TESTS_REQUIRED")
            .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
    }

    fn skip_or_fail(reason: impl AsRef<str>) {
        let reason = reason.as_ref();
        if live_tests_required() {
            panic!(
                "live eBPF test prerequisite missing under FERRUM_LIVE_TESTS_REQUIRED: {reason}"
            );
        }
        eprintln!("SKIP: {reason}");
    }

    /// A scratch cgroup v2 node, removed on drop. Attaching the
    /// `cgroup_sock_addr` / `sock_ops` programs here (rather than the cgroup
    /// root) keeps the test from perturbing the whole runner.
    struct ScratchCgroup {
        path: PathBuf,
    }

    impl ScratchCgroup {
        fn create() -> std::io::Result<Self> {
            let path =
                PathBuf::from(CGROUP_ROOT).join(format!("ferrum-ebpf-live-{}", std::process::id()));
            fs::create_dir_all(&path)?;
            Ok(Self { path })
        }

        fn path_str(&self) -> String {
            self.path.to_string_lossy().into_owned()
        }

        /// The kernel cgroup id equals the inode of the cgroup v2 directory.
        fn cgroup_id(&self) -> u64 {
            fs::metadata(&self.path).map(|m| m.ino()).unwrap_or(0)
        }
    }

    impl Drop for ScratchCgroup {
        fn drop(&mut self) {
            // cgroup v2 dirs are removed with rmdir once empty.
            let _ = fs::remove_dir(&self.path);
        }
    }

    fn read_orig_dst4_records() -> Result<Vec<(OrigDstKey, OrigDst4)>, String> {
        let data = MapData::from_pin(BPF_ORIG_DST4_PIN_PATH)
            .map_err(|e| format!("open pinned orig_dst4 map: {e}"))?;
        let map = BpfHashMap::<MapData, OrigDstKey, OrigDst4>::try_from(Map::LruHashMap(data))
            .map_err(|e| format!("orig_dst4 pin type mismatch: {e}"))?;
        map.iter()
            .map(|entry| entry.map_err(|e| format!("iterate orig_dst4 map: {e}")))
            .collect()
    }

    #[test]
    #[ignore = "requires root + real Linux >= 5.7 kernel (cgroup v2 + bpffs); run via the ebpf-live CI job"]
    fn programs_load_verify_attach_and_map_round_trip() {
        // Surface loader warnings — including the best-effort SOCK_OPS load,
        // whose error carries the BPF verifier log — in `--nocapture` output so
        // a load/verify failure is diagnosable straight from the CI job log.
        let _ = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_test_writer()
            .try_init();

        let probe = probe_kernel(CGROUP_ROOT, BPF_FS);
        if !probe.supports_ebpf() {
            skip_or_fail(format!(
                "live-kernel eBPF test prerequisites unmet (release={}, reason={:?})",
                probe.kernel_release,
                probe.degradation_reason()
            ));
            return;
        }

        let mut backend = AyaEbpfBackend::new();
        // Loading runs the in-kernel BPF verifier over every program in the
        // ELF — bind4/6, connect4/6, getpeername4/6, tc programs, the GAP-2M sock_ops
        // cookie bridge, and both SK_SKB first-byte hooks. Success here is the
        // core live validation
        // that the (blind-built) kernel code is accepted by a real verifier.
        backend
            .load_programs()
            .expect("load + verify BPF programs on the running kernel");
        assert!(
            backend.first_byte_hooks_attached,
            "SK_SKB parser and verdict must verify and attach to the accepted-socket sockhash"
        );

        let cgroup = ScratchCgroup::create().expect("create scratch cgroup v2 node");

        backend
            .attach_cgroup("live-test", &cgroup.path_str(), "ferrum_connect4")
            .expect("attach connect4 to scratch cgroup");
        backend
            .attach_sock_ops(&cgroup.path_str())
            .expect("attach sock_ops (incl. GAP-2M bridge) to scratch cgroup");

        // Exercise the workload-identity map RW path the connect hooks read to
        // stamp pod_uid — the connect-side half of the node-waypoint identity
        // flow.
        let cgroup_id = cgroup.cgroup_id();
        let identity = WorkloadIdentity::new([7u8; 16], 0xdead_beef_cafe_f00d);
        backend
            .update_workload_identity(cgroup_id, &identity)
            .expect("write workload identity to FERRUM_WORKLOAD_IDENTITY");
        backend
            .remove_workload_identity(cgroup_id)
            .expect("remove workload identity");

        // The per-pod connect4 link is pinned (GHSA-7q68-vc4h-r27x), so
        // `cleanup_all` alone would leave it attached: remove it the way a pod
        // removal does.
        backend
            .detach_pod("live-test")
            .expect("detach the scratch pod's links");
        backend.cleanup_all().expect("cleanup BPF state");

        // NodeWaypoint inbound tc ingress redirect (issue #3287), run as phases
        // of this test rather than as tests of their own: the required
        // `ebpf-live` CI job asserts an exact passing-test count inside a job
        // body that a pull request may not modify (the trusted Cross-build
        // policy freezes it by digest). Each phase reloads its own backend, so
        // they stay independent despite sharing a test function.
        {
            run_tc_ingress_redirect_lifecycle_phase();
            run_tc_ingress_redirect_datapath_phase();
            run_pod_links_survive_restart_phase();
            run_orig_dst_bridge_netns_phase();
            run_capture_port_bind_phase();
        }
    }

    /// Kernel link ids currently loaded.
    fn loaded_link_ids() -> Vec<u32> {
        aya::programs::loaded_links()
            .filter_map(Result::ok)
            .map(|info| info.id())
            .collect()
    }

    /// Kernel link id of a per-pod pin.
    fn pinned_link_id(pin: &std::path::Path) -> u32 {
        let link = aya::programs::links::PinnedLink::from_pin(pin).expect("open a per-pod pin");
        aya::programs::links::FdLink::from(link)
            .info()
            .expect("read the pinned link's info")
            .id()
    }

    /// Poll `done` for up to five seconds. Unpinning a link puts the last
    /// reference from the bpffs inode's RCU-deferred free, and the link itself
    /// may be torn down from a workqueue, so "gone" is not synchronous with
    /// the `unlink`/`close` that caused it.
    fn eventually(what: &str, mut done: impl FnMut() -> bool) {
        for _ in 0..100 {
            if done() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        panic!("timed out waiting until {what}");
    }

    /// Number of programs attached to `iface`'s TCX egress hook.
    fn tcx_egress_program_count(iface: &str) -> usize {
        let name = std::ffi::CString::new(iface).expect("interface name");
        SchedClassifier::query_tcx(&name, TcAttachType::Egress)
            .map(|(_revision, programs)| programs.len())
            .unwrap_or(0)
    }

    /// GHSA-7q68-vc4h-r27x: a pod's capture hook and direct-pod guard must
    /// survive the node-agent process, and be handed over cleanly to the next
    /// generation.
    ///
    /// Not a `#[test]` of its own for the reason given on
    /// [`run_tc_ingress_redirect_lifecycle_phase`]. Models one restart:
    ///
    /// 1. Generation 1 enrolls a scratch pod (connect4 on a scratch cgroup, the
    ///    guard on both directions of a scratch veth), then shuts down exactly
    ///    as the node-agent does (`retain_pod_for_restart`, `cleanup_all`) and
    ///    is dropped — the same handles a SIGKILL would close.
    /// 2. The links are still in the kernel and the guard is still on the
    ///    interface: the pod stays captured and guarded with no node-agent.
    /// 3. Generation 2 adopts the pins at load, attaches its own links next to
    ///    them, then releases the adopted ones — the guard is never absent.
    /// 4. Generation 3 repeats the handover with the pod's adopted pins
    ///    unknown (the load-time scan could not read its directory): the
    ///    release lists the directory itself and spares its own pins.
    /// 5. A removal (`detach_pod`) really detaches the pinned links.
    fn run_pod_links_survive_restart_phase() {
        use crate::ebpf::{BPF_POD_LINK_PIN_DIR, BPF_PROGRAM_TC_INBOUND, TcAttachDirection};

        let veth = match ScratchVeth::create() {
            Ok(veth) => veth,
            Err(e) => {
                skip_or_fail(format!("could not create a scratch veth pair: {e}"));
                return;
            }
        };
        let cgroup_path =
            PathBuf::from(CGROUP_ROOT).join(format!("ferrum-ebpf-restart-{}", std::process::id()));
        fs::create_dir_all(&cgroup_path).expect("create the scratch restart cgroup");
        let cgroup = ScratchCgroup { path: cgroup_path };
        let pod_uid = format!("live-restart-{}", std::process::id());
        let pod_dir = PathBuf::from(BPF_POD_LINK_PIN_DIR).join(&pod_uid);
        let _ = fs::remove_dir_all(&pod_dir);
        let pins = |dir: &std::path::Path| -> Vec<PathBuf> {
            let mut pins: Vec<PathBuf> = fs::read_dir(dir)
                .map(|entries| entries.flatten().map(|entry| entry.path()).collect())
                .unwrap_or_default();
            pins.sort();
            pins
        };
        let enroll = |backend: &mut AyaEbpfBackend| {
            backend
                .attach_cgroup(&pod_uid, &cgroup.path_str(), "ferrum_connect4")
                .expect("attach connect4 to the scratch pod cgroup");
            for direction in [TcAttachDirection::Ingress, TcAttachDirection::Egress] {
                backend
                    .attach_tc(&pod_uid, &veth.name, BPF_PROGRAM_TC_INBOUND, direction)
                    .expect("attach the direct-pod guard to the scratch veth");
            }
        };

        // Generation 1.
        let mut first = AyaEbpfBackend::new();
        first
            .load_programs()
            .expect("load the first generation's BPF programs");
        enroll(&mut first);
        let first_pins = pins(&pod_dir);
        let tcx = <&FdLink>::try_from(&first.pod_links[&pod_uid].tc_links[0].link).is_ok();
        if !tcx {
            // A legacy netlink/clsact guard cannot be pinned; it is detached on
            // shutdown exactly as before, and the restart guarantee is
            // documented as kernel >= 6.6 only.
            first
                .detach_pod(&pod_uid)
                .expect("detach the unpinned links");
            first.cleanup_all().expect("cleanup BPF state");
            eprintln!("note: kernel attaches tc via netlink, not TCX; pin handover not exercised");
            return;
        }
        assert_eq!(
            first_pins.len(),
            3,
            "connect4 and both guard directions must be pinned: {first_pins:?}"
        );
        let first_ids: Vec<u32> = first_pins.iter().map(|pin| pinned_link_id(pin)).collect();
        first
            .retain_pod_for_restart(&pod_uid)
            .expect("hand the pod over to the next generation");
        first.cleanup_all().expect("cleanup BPF state");
        drop(first);

        // No node-agent: the enforcement is still in the kernel.
        let live = loaded_link_ids();
        for id in &first_ids {
            assert!(
                live.contains(id),
                "link {id} must outlive the node-agent process (fail closed), live={live:?}"
            );
        }
        assert_eq!(
            tcx_egress_program_count(&veth.name),
            1,
            "the direct-pod guard must stay on the pod veth while no node-agent runs"
        );
        assert_eq!(pins(&pod_dir), first_pins, "shutdown must not unpin");

        // Generation 2 adopts, re-enrolls, then releases the adopted links.
        let mut second = AyaEbpfBackend::new();
        second
            .load_programs()
            .expect("load the second generation's BPF programs");
        assert!(
            second.adopted_pod_uids().contains(&pod_uid),
            "the restarted backend must adopt the pod's pins"
        );
        enroll(&mut second);
        assert_eq!(
            tcx_egress_program_count(&veth.name),
            2,
            "the new guard is attached next to the adopted one before it is released"
        );
        second
            .release_adopted_pod_links(&pod_uid)
            .expect("release the adopted links");
        assert!(!second.adopted_pod_uids().contains(&pod_uid));
        eventually("the released links are gone", || {
            let live = loaded_link_ids();
            first_ids.iter().all(|id| !live.contains(id))
        });
        let second_pins = pins(&pod_dir);
        assert_eq!(
            second_pins.len(),
            3,
            "the new generation's links are pinned"
        );
        assert!(second_pins.iter().all(|pin| !first_pins.contains(pin)));
        eventually("one guard is left on the veth", || {
            tcx_egress_program_count(&veth.name) == 1
        });

        // Generation 3, with the pod's adopted pins unknown.
        let second_ids: Vec<u32> = second_pins.iter().map(|pin| pinned_link_id(pin)).collect();
        second
            .retain_pod_for_restart(&pod_uid)
            .expect("hand the pod over to the next generation");
        second.cleanup_all().expect("cleanup BPF state");
        drop(second);
        let mut third = AyaEbpfBackend::new();
        third
            .load_programs()
            .expect("load the third generation's BPF programs");
        third.adopted_pod_links.insert(pod_uid.clone(), Vec::new());
        enroll(&mut third);
        assert_eq!(pins(&pod_dir).len(), 6);
        third
            .release_adopted_pod_links(&pod_uid)
            .expect("release the adopted links found by listing the directory");
        assert!(!third.adopted_pod_uids().contains(&pod_uid));
        eventually("the unscanned adopted links are gone", || {
            let live = loaded_link_ids();
            second_ids.iter().all(|id| !live.contains(id))
        });
        let third_pins = pins(&pod_dir);
        assert_eq!(third_pins.len(), 3, "this generation's own pins must stay");
        assert!(third_pins.iter().all(|pin| !second_pins.contains(pin)));
        eventually("one guard is left on the veth", || {
            tcx_egress_program_count(&veth.name) == 1
        });

        // A removal unpins and detaches for real.
        let third_ids: Vec<u32> = third_pins.iter().map(|pin| pinned_link_id(pin)).collect();
        third
            .detach_pod(&pod_uid)
            .expect("detach the pod on removal");
        assert!(!pod_dir.exists(), "a removed pod leaves no pin directory");
        eventually("the detached links are gone", || {
            let live = loaded_link_ids();
            third_ids.iter().all(|id| !live.contains(id))
        });
        eventually("no guard is left on the veth", || {
            tcx_egress_program_count(&veth.name) == 0
        });
        third.cleanup_all().expect("cleanup BPF state");
    }

    /// A scratch veth pair, removed on drop. The tc ingress redirect attaches
    /// to a node capture interface, so the live test needs a real interface it
    /// can create and destroy without perturbing the runner's networking.
    struct ScratchVeth {
        name: String,
    }

    impl ScratchVeth {
        fn create() -> Result<Self, String> {
            let name = format!("ferrumtc{}", std::process::id() % 100_000);
            let peer = format!("{name}p");
            // Remove a leftover from a previous aborted run first.
            let _ = std::process::Command::new("ip")
                .args(["link", "del", &name])
                .output();
            let output = std::process::Command::new("ip")
                .args(["link", "add", &name, "type", "veth", "peer", "name", &peer])
                .output()
                .map_err(|e| format!("could not run `ip link add`: {e}"))?;
            if !output.status.success() {
                return Err(format!(
                    "`ip link add {name}` failed: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                ));
            }
            Ok(Self { name })
        }
    }

    impl Drop for ScratchVeth {
        fn drop(&mut self) {
            // Deleting one end removes the pair.
            let _ = std::process::Command::new("ip")
                .args(["link", "del", &self.name])
                .output();
        }
    }

    /// Live-kernel verification for the NodeWaypoint inbound tc **ingress**
    /// redirect (issue #3287).
    ///
    /// Not a `#[test]` of its own: the required `ebpf-live` CI job asserts an
    /// exact live-test count against a job body that a pull request may not
    /// change (the trusted Cross-build policy freezes it by digest), so this
    /// runs as a phase of [`programs_load_verify_attach_and_map_round_trip`].
    ///
    /// Covers, on a real kernel:
    ///
    /// * **Verifier acceptance** of `ferrum_tc_ingress_redirect`, which is the
    ///   part that cannot be checked by any host-side test — the program uses
    ///   `bpf_skc_lookup_tcp` / `bpf_sk_assign` / `bpf_sk_release`, whose
    ///   reference-tracking rules the verifier enforces on every branch.
    /// * **Attach and detach lifecycle** on a real tc ingress hook, including
    ///   that detach actually removes the classifier (failure cleanup: a
    ///   classifier left steering traffic at a departing listener would
    ///   black-hole inbound for every enrolled pod on the node).
    /// * **Both address families** of the redirect scope maps, and the armed
    ///   capture-config round trip that gates the whole datapath.
    ///
    /// End-to-end packet steering is covered separately by
    /// [`run_tc_ingress_redirect_datapath_phase`].
    fn run_tc_ingress_redirect_lifecycle_phase() {
        use ferrum_ebpf_common::{
            BpfCaptureConfig, NODE_WAYPOINT_INGRESS_CAPTURE_PORT,
            NODE_WAYPOINT_INGRESS_REDIRECT_MARK,
        };
        use std::net::Ipv6Addr;

        let veth = match ScratchVeth::create() {
            Ok(veth) => veth,
            Err(e) => {
                skip_or_fail(format!("could not create a scratch veth pair: {e}"));
                return;
            }
        };

        let mut backend = AyaEbpfBackend::new();
        // The load runs the in-kernel verifier over `ferrum_tc_ingress_redirect`
        // along with every other program. This is the core live validation for
        // the blind-built socket-assign code.
        backend.load_programs().expect(
            "load + verify BPF programs (incl. the tc ingress redirect) on the running kernel",
        );

        // Arm the redirect exactly as the node-agent does in NodeWaypoint mode:
        // the steer target is the CAPTURE listener port, never the HBONE port.
        let armed = BpfCaptureConfig::new(15001, 15008)
            .with_node_waypoint_ingress_redirect_mark(NODE_WAYPOINT_INGRESS_REDIRECT_MARK)
            .with_node_waypoint_ingress_capture_port(NODE_WAYPOINT_INGRESS_CAPTURE_PORT);
        assert!(armed.ingress_redirect_armed());
        assert_ne!(
            armed.node_waypoint_ingress_capture_port, armed.hbone_redirect_port,
            "the kernel must steer at the capture listener, never at HBONE"
        );
        backend
            .update_capture_config(&armed)
            .expect("publish the armed inbound redirect capture config");

        // Both families of the redirect scope map must round-trip: replace,
        // narrow, and clear. Narrowing is the case that would silently leave a
        // removed port redirectable if replacement were additive.
        let pod_v4 = Ipv4Addr::new(10, 244, 1, 5);
        let pod_v6: Ipv6Addr = "fd00:10:244::5".parse().unwrap();
        backend
            .update_pod_inbound_ports(pod_v4, &[8080, 9090])
            .expect("write the IPv4 inbound redirect scope");
        backend
            .update_pod_inbound_ports(pod_v4, &[8080])
            .expect("narrow the IPv4 inbound redirect scope");
        backend
            .update_pod_inbound_ports6(pod_v6, &[8080, 9090])
            .expect("write the IPv6 inbound redirect scope");
        backend
            .update_pod_inbound_ports6(pod_v6, &[8080])
            .expect("narrow the IPv6 inbound redirect scope");

        // Attach to the scratch interface's tc ingress hook, then detach.
        backend
            .attach_ingress_redirect(&veth.name)
            .expect("attach ferrum_tc_ingress_redirect to the scratch veth ingress hook");
        let attached = ingress_redirect_classifier_visible(&veth.name);
        backend
            .detach_ingress_redirect()
            .expect("detach ferrum_tc_ingress_redirect");
        let detached_gone = !ingress_redirect_classifier_visible(&veth.name);

        // Clearing must succeed for a pod that was scoped and for one that was
        // never scoped (teardown runs on both).
        backend
            .clear_pod_inbound_ports(pod_v4)
            .expect("clear the IPv4 inbound redirect scope");
        backend
            .clear_pod_inbound_ports6(pod_v6)
            .expect("clear the IPv6 inbound redirect scope");
        backend
            .clear_pod_inbound_ports(Ipv4Addr::new(10, 244, 9, 9))
            .expect("clearing an unscoped pod address must be a no-op, not an error");

        // Removing an include-ports narrowing must succeed for an entry that
        // exists and for one that is already gone (ENOENT is tolerated; any
        // other map error is returned to the caller, issue #7266).
        {
            let maps = backend.maps.as_mut().expect("maps loaded");
            let cgroup_id = 0x7f00_0000_0000_0001;
            maps.insert_include_ports(cgroup_id, &ferrum_ebpf_common::IncludePortsPolicy::all())
                .expect("insert an include-ports narrowing");
            maps.remove_include_ports(cgroup_id)
                .expect("remove an existing include-ports narrowing");
            maps.remove_include_ports(cgroup_id)
                .expect("removing an absent include-ports narrowing must be a no-op");
        }

        // Detaching again must be a clean no-op: shutdown and startup rollback
        // can both run it.
        backend
            .detach_ingress_redirect()
            .expect("a second detach must be idempotent");

        backend.cleanup_all().expect("cleanup BPF state");

        assert!(
            attached,
            "the classifier must be visible on the interface's tc ingress hook after attach \
             (classic `tc filter show` and/or TCX query)"
        );
        assert!(
            detached_gone,
            "detach must remove the classifier; a leftover filter would steer inbound traffic \
             at a listener that is going away"
        );
    }

    /// `tc filter show dev <iface> ingress` output, or an empty string when the
    /// `tc` binary is unavailable (the assertions tolerate that by checking for
    /// absence after detach).
    fn tc_ingress_filters(iface: &str) -> String {
        std::process::Command::new("tc")
            .args(["filter", "show", "dev", iface, "ingress"])
            .output()
            .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
            .unwrap_or_default()
    }

    /// Whether the ingress-redirect classifier is attached on `iface`.
    ///
    /// On kernels >= 6.6, aya's `SchedClassifier::attach` uses TCX (BPF links)
    /// rather than classic clsact filters. TCX programs do **not** appear in
    /// `tc filter show`, so an empty classic listing after a successful attach
    /// is expected — query the TCX multi-prog list instead. Older kernels keep
    /// the netlink/clsact path and remain visible via `tc filter show`.
    ///
    /// The scratch interfaces created by these live phases have no other TCX
    /// programs, so a non-empty TCX query is sufficient evidence of our attach
    /// (BPF object names are also truncated to 16 bytes, so an exact
    /// `ferrum_tc_ingress_redirect` match against `ProgramInfo::name` is not
    /// reliable).
    fn ingress_redirect_classifier_visible(iface: &str) -> bool {
        let filters = tc_ingress_filters(iface);
        if filters.contains("ferrum_tc_ingress_redirect") || filters.contains("bpf") {
            return true;
        }
        let Ok(iface_name) = std::ffi::CString::new(iface) else {
            return false;
        };
        match SchedClassifier::query_tcx(&iface_name, TcAttachType::Ingress) {
            Ok((_revision, programs)) => !programs.is_empty(),
            Err(_) => false,
        }
    }

    /// A scratch network namespace plus the veth pair that reaches it, removed
    /// on drop. Models the off-node client side of an inbound flow: the client
    /// lives in the namespace and routes through the host, so its packets
    /// arrive on the host veth's tc **ingress** hook exactly as off-node
    /// traffic to a pod arrives on a node uplink.
    struct ScratchClientNetns {
        netns: String,
        host_iface: String,
    }

    impl ScratchClientNetns {
        const HOST_ADDR: &'static str = "10.244.253.1";
        const CLIENT_ADDR: &'static str = "10.244.253.2";

        fn create() -> Result<Self, String> {
            let suffix = std::process::id() % 10_000;
            let netns = format!("ferrumtcns{suffix}");
            let host_iface = format!("ferrumtch{suffix}");
            let peer_iface = format!("ferrumtcc{suffix}");

            // Clean up anything a previous aborted run left behind first.
            let _ = ip(&["netns", "del", &netns]);
            let _ = ip(&["link", "del", &host_iface]);

            let this = Self {
                netns: netns.clone(),
                host_iface: host_iface.clone(),
            };

            ip(&["netns", "add", &netns])?;
            ip(&[
                "link",
                "add",
                &host_iface,
                "type",
                "veth",
                "peer",
                "name",
                &peer_iface,
            ])?;
            ip(&["link", "set", &peer_iface, "netns", &netns])?;
            ip(&[
                "addr",
                "add",
                &format!("{}/24", Self::HOST_ADDR),
                "dev",
                &host_iface,
            ])?;
            ip(&["link", "set", &host_iface, "up"])?;
            ip(&["netns", "exec", &netns, "ip", "link", "set", "lo", "up"])?;
            ip(&[
                "netns",
                "exec",
                &netns,
                "ip",
                "addr",
                "add",
                &format!("{}/24", Self::CLIENT_ADDR),
                "dev",
                &peer_iface,
            ])?;
            ip(&[
                "netns",
                "exec",
                &netns,
                "ip",
                "link",
                "set",
                &peer_iface,
                "up",
            ])?;
            // Default route through the host, so a connection to the pod
            // address is sent to the host's MAC with the pod address intact —
            // which is what makes it visible on the host veth's ingress hook.
            ip(&[
                "netns",
                "exec",
                &netns,
                "ip",
                "route",
                "add",
                "default",
                "via",
                Self::HOST_ADDR,
            ])?;
            // The captured destination is not routed on this host, so reverse-
            // path filtering would otherwise discard the reply's source.
            let _ = std::process::Command::new("sysctl")
                .arg("-w")
                .arg(format!("net.ipv4.conf.{host_iface}.rp_filter=0"))
                .output();
            let _ = std::process::Command::new("sysctl")
                .arg("-w")
                .arg("net.ipv4.conf.all.rp_filter=0")
                .output();
            Ok(this)
        }

        /// Run a command inside the client namespace, returning its stdout.
        fn exec(&self, args: &[&str]) -> Result<String, String> {
            let mut full = vec!["netns", "exec", self.netns.as_str()];
            full.extend_from_slice(args);
            let output = std::process::Command::new("ip")
                .args(&full)
                .output()
                .map_err(|e| format!("could not run `ip {}`: {e}", full.join(" ")))?;
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        }
    }

    impl Drop for ScratchClientNetns {
        fn drop(&mut self) {
            let _ = ip(&["link", "del", &self.host_iface]);
            let _ = ip(&["netns", "del", &self.netns]);
        }
    }

    /// Run one `ip` invocation, surfacing stderr on failure.
    fn ip(args: &[&str]) -> Result<(), String> {
        let output = std::process::Command::new("ip")
            .args(args)
            .output()
            .map_err(|e| format!("could not run `ip {}`: {e}", args.join(" ")))?;
        if output.status.success() {
            return Ok(());
        }
        Err(format!(
            "`ip {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }

    /// **End-to-end packet steering** for the NodeWaypoint inbound tc ingress
    /// redirect (issue #3287) — the live datapath regression issue #3287's
    /// acceptance criteria require, and the residual risk the first revision of
    /// this feature had to disclose.
    ///
    /// It drives a real TCP flow from a client in a scratch network namespace
    /// to an address that is **not configured anywhere on this host**, and
    /// proves the whole chain:
    ///
    /// 1. the classifier matches the flow on a real tc ingress hook and
    ///    `bpf_sk_assign`s it to the transparent **capture** listener (not the
    ///    HBONE listener);
    /// 2. the production `ip rule` / `ip route` shapes deliver the assigned
    ///    packet locally instead of forwarding it to the pod;
    /// 3. the relay observes the **original destination** on its accepted
    ///    socket (`getsockname()` — there is no NAT to consult);
    /// 4. the reply is sourced from that captured address and reaches the
    ///    client, which is only possible on an `IP_TRANSPARENT` socket;
    /// 5. **failure/cleanup**: after detach + scope clear, the same connection
    ///    is no longer steered — a leftover classifier or stale scope entry
    ///    would keep capturing traffic for a listener that is going away.
    ///
    /// Deterministic and narrowly scoped: one flow, fixed payloads, private
    /// addresses, everything created and destroyed by the test. Every
    /// prerequisite failure routes through `skip_or_fail`, so under
    /// `FERRUM_LIVE_TESTS_REQUIRED=1` an environment that cannot run the
    /// mechanism fails the gate rather than silently reporting the feature
    /// ready.
    fn run_tc_ingress_redirect_datapath_phase() {
        use crate::ebpf::PodInfo;
        use ferrum_ebpf_common::{BpfCaptureConfig, NODE_WAYPOINT_INGRESS_REDIRECT_MARK};
        use std::time::Duration;

        // A pod address deliberately absent from this host's routing table, so
        // only the redirect can make the connection succeed.
        const POD_ADDR: &str = "10.244.254.7";
        const APP_PORT: u16 = 18080;
        const REQUEST: &[u8; 4] = b"PING";
        const REPLY: &[u8; 4] = b"PONG";
        // Distinct from the shipped 15006 so a co-resident process on the
        // runner cannot make the result ambiguous.
        let capture_port: u16 = 15106;

        let env = match ScratchClientNetns::create() {
            Ok(env) => env,
            Err(e) => {
                skip_or_fail(format!(
                    "could not build the scratch client namespace for the ingress redirect \
                     datapath test: {e}"
                ));
                return;
            }
        };

        // Production local-delivery routing, taken from the node-agent itself
        // so the test proves the shipped rule/route shape actually delivers.
        let routing = crate::modes::node_agent::ingress_redirect_routing_commands(false);
        for args in &routing {
            let argv: Vec<&str> = args.iter().map(String::as_str).collect();
            if argv.iter().any(|arg| *arg == "del") {
                let _ = ip(&argv);
                continue;
            }
            if let Err(e) = ip(&argv) {
                skip_or_fail(format!(
                    "could not install the redirect local-delivery routing: {e}"
                ));
                return;
            }
        }

        let mut backend = AyaEbpfBackend::new();
        backend
            .load_programs()
            .expect("load + verify BPF programs on the running kernel");

        let armed = BpfCaptureConfig::new(15001, 15008)
            .with_node_waypoint_ingress_redirect_mark(NODE_WAYPOINT_INGRESS_REDIRECT_MARK)
            .with_node_waypoint_ingress_capture_port(capture_port);
        backend
            .update_capture_config(&armed)
            .expect("publish the armed inbound redirect capture config");

        let pod_ip: Ipv4Addr = POD_ADDR.parse().unwrap();
        // Scope first, then the flag — the same ordering the node-agent uses so
        // an in-scope packet is never flagged before it is reachable.
        backend
            .update_pod_inbound_ports(pod_ip, &[APP_PORT])
            .expect("scope the pod's declared inbound port");
        backend
            .update_pod_ip(
                pod_ip,
                &PodInfo::for_capture(15001, false, false).with_inbound_redirect(true),
            )
            .expect("enroll the pod for inbound redirect");

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build a current-thread runtime for the capture listener");

        let outcome = runtime.block_on(async {
            // The production transparent bind, on the wildcard address the
            // classifier's socket lookup resolves.
            let listener = crate::proxy::create_proxy_socket(
                format!("0.0.0.0:{capture_port}").parse().unwrap(),
                128,
                None,
                crate::proxy::ProxyListenerBind {
                    transparent: true,
                    dual_stack: false,
                },
            )
            .map_err(|e| format!("bind the transparent capture listener: {e}"))?;

            backend
                .attach_ingress_redirect(&env.host_iface)
                .map_err(|e| format!("attach the classifier to the host veth: {e}"))?;

            // `bash`'s /dev/tcp gives a dependency-free TCP client inside the
            // namespace: send REQUEST, read exactly REPLY's length back.
            let script = format!(
                "exec 3<>/dev/tcp/{POD_ADDR}/{APP_PORT}; printf '{}' >&3; head -c {} <&3",
                String::from_utf8_lossy(REQUEST.as_slice()),
                REPLY.len()
            );
            let client = std::thread::spawn({
                let netns = env.netns.clone();
                move || {
                    std::process::Command::new("ip")
                        .args([
                            "netns",
                            "exec",
                            netns.as_str(),
                            "timeout",
                            "10",
                            "bash",
                            "-c",
                            script.as_str(),
                        ])
                        .output()
                        .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
                        .unwrap_or_default()
                }
            });

            let accepted = tokio::time::timeout(Duration::from_secs(10), listener.accept()).await;
            let (mut stream, _peer) = match accepted {
                Ok(Ok(accepted)) => accepted,
                Ok(Err(e)) => return Err(format!("accept on the capture listener failed: {e}")),
                Err(_) => {
                    return Err(
                        "the redirected connection never reached the transparent capture \
                         listener within 10s"
                            .to_string(),
                    );
                }
            };

            // (3) The original destination, recovered with no NAT in the path.
            let observed_dst = stream
                .local_addr()
                .map_err(|e| format!("read the accepted socket's local address: {e}"))?;

            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut request = [0u8; 4];
            tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut request))
                .await
                .map_err(|_| "timed out reading the captured request".to_string())?
                .map_err(|e| format!("read the captured request: {e}"))?;
            // (4) Reply, which the kernel can only send because the socket is
            // transparent and may source the captured pod address.
            stream
                .write_all(REPLY)
                .await
                .map_err(|e| format!("reply on the captured connection: {e}"))?;
            stream
                .flush()
                .await
                .map_err(|e| format!("flush the reply: {e}"))?;
            drop(stream);

            let client_stdout = client.join().unwrap_or_default();
            Ok::<_, String>((observed_dst, request.to_vec(), client_stdout))
        });

        // (5) Cleanup / failure behavior, asserted before the result so a
        // mid-test failure still leaves the runner clean.
        let detached = backend.detach_ingress_redirect();
        let scope_cleared = backend.clear_pod_inbound_ports(pod_ip);
        let _ = backend.remove_pod_ip(pod_ip);
        let post_detach_gone = !ingress_redirect_classifier_visible(&env.host_iface);
        for args in crate::modes::node_agent::ingress_redirect_routing_teardown_commands(false) {
            let argv: Vec<&str> = args.iter().map(String::as_str).collect();
            let _ = ip(&argv);
        }
        // With the classifier gone the same dial has nowhere to go: nothing is
        // listening on the pod address and this host has no route to it, so the
        // client gets no reply. A leftover classifier would still capture it.
        let post_detach_script = format!("exec 3<>/dev/tcp/{POD_ADDR}/{APP_PORT}; head -c 4 <&3");
        let post_detach_stdout = env
            .exec(&["timeout", "3", "bash", "-c", post_detach_script.as_str()])
            .unwrap_or_default();
        let _ = backend.cleanup_all();

        let (observed_dst, request, client_stdout) =
            outcome.unwrap_or_else(|e| panic!("inbound tc ingress redirect datapath: {e}"));

        assert_eq!(
            observed_dst.to_string(),
            format!("{POD_ADDR}:{APP_PORT}"),
            "the relay must observe the workload's ORIGINAL destination on the accepted socket; \
             `bpf_sk_assign` performs no NAT, so a different value means the flow did not arrive \
             through the redirect"
        );
        assert_eq!(
            request.as_slice(),
            REQUEST.as_slice(),
            "the captured application bytes must arrive byte-for-byte"
        );
        assert_eq!(
            client_stdout.as_bytes(),
            REPLY.as_slice(),
            "the reply must reach the client sourced from the captured pod address, which only \
             an IP_TRANSPARENT socket can do"
        );

        detached.expect("detaching the classifier must succeed");
        scope_cleared.expect("clearing the redirect scope must succeed");
        assert!(
            post_detach_gone,
            "detach must remove the classifier (classic tc filter and/or TCX query)"
        );
        assert!(
            post_detach_stdout.is_empty(),
            "after detach + scope clear the flow must no longer be steered into the capture \
             listener, got {post_detach_stdout:?}"
        );
    }

    /// One TCP connection whose sockets stay open until it is dropped.
    struct HeldConnection {
        accepted: std::net::TcpStream,
        _client: socket2::Socket,
        _listener: std::net::TcpListener,
    }

    impl HeldConnection {
        /// Listen on `listen`, then dial `dst` from `source_port` on the same
        /// loopback address, in the calling thread's network namespace.
        fn open(listen: SocketAddr, source_port: u16, dst: SocketAddr) -> Result<Self, String> {
            use socket2::{Domain, Protocol, Socket, Type};
            use std::time::{Duration, Instant};

            let listener = std::net::TcpListener::bind(listen)
                .map_err(|e| format!("listen on {listen}: {e}"))?;
            listener
                .set_nonblocking(true)
                .map_err(|e| format!("make the {listen} listener nonblocking: {e}"))?;
            let client = Socket::new(Domain::for_address(dst), Type::STREAM, Some(Protocol::TCP))
                .map_err(|e| format!("create the client socket for {dst}: {e}"))?;
            client
                .bind(&SocketAddr::new(listen.ip(), source_port).into())
                .map_err(|e| format!("bind source port {source_port}: {e}"))?;
            client
                .connect_timeout(&dst.into(), Duration::from_secs(5))
                .map_err(|e| format!("connect to {dst}: {e}"))?;
            let deadline = Instant::now() + Duration::from_secs(5);
            let accepted = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(e) => return Err(format!("accept the {dst} connection on {listen}: {e}")),
                }
            };
            Ok(Self {
                accepted,
                _client: client,
                _listener: listener,
            })
        }

        /// The cookie the proxy resolves an accepted connection by.
        fn accept_cookie(&self) -> u64 {
            use std::os::fd::AsRawFd;
            crate::socket_opts::socket_cookie_from_raw_fd(self.accepted.as_raw_fd())
                .expect("read the accepted socket's cookie")
        }
    }

    /// Run `f` in a new network namespace with its loopback up. The namespace
    /// lives as long as the sockets `f` returns.
    fn in_new_netns<T: Send + 'static>(
        f: impl FnOnce() -> Result<T, String> + Send + 'static,
    ) -> Result<T, String> {
        std::thread::spawn(move || -> Result<T, String> {
            // Safety: `unshare` takes no pointers. CLONE_NEWNET moves only the
            // calling thread, which ends with this closure.
            if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
                return Err(format!(
                    "create a network namespace: {}",
                    std::io::Error::last_os_error()
                ));
            }
            ip(&["link", "set", "lo", "up"])?;
            f()
        })
        .join()
        .map_err(|_| "the network namespace thread panicked".to_string())?
    }

    /// Open connections, given as `(listen address, source port, dialed
    /// address)`, inside a new network namespace.
    fn open_in_new_netns(
        connections: Vec<(SocketAddr, u16, SocketAddr)>,
    ) -> Result<Vec<HeldConnection>, String> {
        in_new_netns(move || {
            connections
                .into_iter()
                .map(|(listen, source_port, dst)| HeldConnection::open(listen, source_port, dst))
                .collect()
        })
    }

    /// Move the test process into `cgroup`, and check that it really moved.
    fn enter_cgroup(cgroup: &Path) -> Result<(), String> {
        let pid = std::process::id().to_string();
        let procs = cgroup.join("cgroup.procs");
        fs::write(&procs, &pid).map_err(|e| format!("write {}: {e}", procs.display()))?;
        let members =
            fs::read_to_string(&procs).map_err(|e| format!("read {}: {e}", procs.display()))?;
        if members.split_whitespace().any(|member| member == pid) {
            Ok(())
        } else {
            Err(format!("the process did not move into {}", procs.display()))
        }
    }

    /// Returns the test process to the cgroup root on drop, so the scratch
    /// cgroups it was in can be removed.
    struct ReturnToRootCgroup;

    impl Drop for ReturnToRootCgroup {
        fn drop(&mut self) {
            let _ = fs::write(
                format!("{CGROUP_ROOT}/cgroup.procs"),
                std::process::id().to_string(),
            );
        }
    }

    /// The original-destination record the proxy would find for an accepted
    /// socket, or `None`.
    fn orig_dst_record<V: aya::Pod>(pin: &str, cookie: u64) -> Option<V> {
        let data = MapData::from_pin(pin).unwrap_or_else(|e| panic!("open {pin}: {e}"));
        let map = BpfHashMap::<MapData, OrigDstKey, V>::try_from(Map::LruHashMap(data))
            .unwrap_or_else(|e| panic!("{pin} type mismatch: {e}"));
        match map.get(&OrigDstKey { cookie }, 0) {
            Ok(record) => Some(record),
            Err(MapError::KeyNotFound) => None,
            Err(e) => panic!("read {pin}: {e}"),
        }
    }

    /// Accepted sockets still waiting for a connect-side record in `map_name`.
    fn pending_accepts<K: aya::Pod>(backend: &AyaEbpfBackend, map_name: &str) -> Vec<(K, u64)> {
        let map = backend
            .bpf()
            .expect("BPF programs are loaded")
            .map(map_name)
            .unwrap_or_else(|| panic!("map {map_name} is missing"));
        let map = BpfHashMap::<&MapData, K, u64>::try_from(map)
            .unwrap_or_else(|e| panic!("{map_name} type mismatch: {e}"));
        map.iter()
            .map(|entry| entry.unwrap_or_else(|e| panic!("iterate {map_name}: {e}")))
            .collect()
    }

    /// The accept-side bridge keeps network namespaces apart, for IPv4 and IPv6.
    ///
    /// Not a `#[test]` of its own for the reason given on
    /// [`run_tc_ingress_redirect_lifecycle_phase`].
    ///
    /// Every captured connection is a loopback connection to the capture port, so
    /// two pods that use the same source port differ only by network namespace.
    /// Three namespaces hold that same connection open at once: first one whose
    /// cgroup has no connect hook, then two enrolled pods. Each enrolled pod's
    /// accepted socket must resolve to that pod's own original destination and
    /// identity, and the first namespace's socket must resolve to nothing.
    fn run_orig_dst_bridge_netns_phase() {
        use ferrum_ebpf_common::{
            BpfCaptureConfig, ConnTuple4, ConnTuple6, IPV4_LOOPBACK_NBO, IPV6_LOOPBACK_NBO,
            IncludePortsPolicy, OrigDst6,
        };
        use std::net::Ipv6Addr;

        const CAPTURE_PORT: u16 = 15001;
        const SOURCE_PORT: u16 = 40001;
        // A listener that is not the capture listener.
        const OTHER_PORT: u16 = 18080;
        const OTHER_SOURCE_PORT: u16 = 40002;
        const DST_PORT: u16 = 8443;

        struct Pod {
            uid: String,
            identity: WorkloadIdentity,
            dst4: Ipv4Addr,
            dst6: Ipv6Addr,
            cgroup: ScratchCgroup,
        }

        let listen4 = |port: u16| SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let listen6 = |port: u16| SocketAddr::from((Ipv6Addr::LOCALHOST, port));
        let pid = std::process::id();
        let scratch_cgroup = |path: PathBuf| {
            fs::create_dir_all(&path).expect("create a scratch bridge cgroup");
            ScratchCgroup { path }
        };
        // `sock_ops` is attached here, over every socket the test opens. Declared
        // before the pods so that their nested cgroups are removed first.
        let node = scratch_cgroup(PathBuf::from(CGROUP_ROOT).join(format!("ferrum-bridge-{pid}")));
        let pods = [1u8, 2].map(|n| Pod {
            uid: format!("live-bridge-{n}-{pid}"),
            identity: WorkloadIdentity::new([n; 16], u64::from(n)),
            dst4: Ipv4Addr::new(192, 0, 2, n),
            dst6: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, u16::from(n)),
            cgroup: scratch_cgroup(node.path.join(format!("pod-{n}"))),
        });

        let mut backend = AyaEbpfBackend::new();
        backend
            .load_programs()
            .expect("load + verify BPF programs on the running kernel");
        backend
            .update_capture_config(&BpfCaptureConfig::new(CAPTURE_PORT, 15008))
            .expect("publish the capture config");
        backend
            .attach_sock_ops(&node.path_str())
            .expect("attach sock_ops above the pod cgroups");
        for pod in &pods {
            for program in ["ferrum_connect4", "ferrum_connect6"] {
                backend
                    .attach_cgroup(&pod.uid, &pod.cgroup.path_str(), program)
                    .expect("attach a connect hook to the pod cgroup");
            }
            let cgroup_id = pod.cgroup.cgroup_id();
            backend
                .maps
                .as_mut()
                .expect("maps loaded")
                .insert_include_ports(cgroup_id, &IncludePortsPolicy::all())
                .expect("capture every outbound port of the pod");
            backend
                .update_workload_identity(cgroup_id, &pod.identity)
                .expect("stamp the pod's workload identity");
        }

        let opened = (|| -> Result<_, String> {
            let _return_to_root = ReturnToRootCgroup;
            enter_cgroup(&node.path)?;
            let unenrolled = open_in_new_netns(vec![
                (listen4(CAPTURE_PORT), SOURCE_PORT, listen4(CAPTURE_PORT)),
                (listen6(CAPTURE_PORT), SOURCE_PORT, listen6(CAPTURE_PORT)),
                (listen4(OTHER_PORT), OTHER_SOURCE_PORT, listen4(OTHER_PORT)),
                (listen6(OTHER_PORT), OTHER_SOURCE_PORT, listen6(OTHER_PORT)),
            ])?;
            let mut enrolled = Vec::new();
            for pod in &pods {
                enter_cgroup(&pod.cgroup.path)?;
                enrolled.push(open_in_new_netns(vec![
                    (
                        listen4(CAPTURE_PORT),
                        SOURCE_PORT,
                        SocketAddr::from((pod.dst4, DST_PORT)),
                    ),
                    (
                        listen6(CAPTURE_PORT),
                        SOURCE_PORT,
                        SocketAddr::from((pod.dst6, DST_PORT)),
                    ),
                ])?);
            }
            Ok((unenrolled, enrolled))
        })();

        // Read everything while the connections are open, then clean up before
        // asserting.
        let observed = opened.map(|(unenrolled, enrolled)| {
            let records = |connections: &[HeldConnection]| {
                (
                    orig_dst_record::<OrigDst4>(
                        BPF_ORIG_DST4_PIN_PATH,
                        connections[0].accept_cookie(),
                    ),
                    orig_dst_record::<OrigDst6>(
                        BPF_ORIG_DST6_PIN_PATH,
                        connections[1].accept_cookie(),
                    ),
                )
            };
            (
                records(&unenrolled),
                [unenrolled[0].accept_cookie(), unenrolled[1].accept_cookie()],
                enrolled
                    .iter()
                    .map(|connections| records(connections))
                    .collect::<Vec<_>>(),
                pending_accepts::<ConnTuple4>(&backend, "FERRUM_ACCEPT_COOKIE_BY_TUPLE4"),
                pending_accepts::<ConnTuple6>(&backend, "FERRUM_ACCEPT_COOKIE_BY_TUPLE6"),
            )
        });
        for pod in &pods {
            backend
                .detach_pod(&pod.uid)
                .expect("detach the scratch pod's links");
        }
        backend.cleanup_all().expect("cleanup BPF state");

        let (unenrolled, unenrolled_cookies, enrolled, pending4, pending6) =
            observed.unwrap_or_else(|e| panic!("open the bridge test connections: {e}"));
        assert_eq!(
            unenrolled,
            (None, None),
            "a connection in a namespace that is not enrolled must not receive a pod's record"
        );
        for (pod, records) in pods.iter().zip(&enrolled) {
            let dst6 = pod.dst6.octets();
            let expected4 = OrigDst4 {
                addr: u32::from_ne_bytes(pod.dst4.octets()),
                port: u32::from(DST_PORT),
                pod_uid: pod.identity.pod_uid,
                workload_spiffe_hash: pod.identity.workload_spiffe_hash,
            };
            let expected6 = OrigDst6 {
                addr: std::array::from_fn(|word| {
                    u32::from_ne_bytes(std::array::from_fn(|byte| dst6[word * 4 + byte]))
                }),
                port: u32::from(DST_PORT),
                _pad: 0,
                pod_uid: pod.identity.pod_uid,
                workload_spiffe_hash: pod.identity.workload_spiffe_hash,
            };
            assert_eq!(
                *records,
                (Some(expected4), Some(expected6)),
                "{}: the accepted sockets must resolve to this pod's own destinations",
                pod.uid
            );
        }

        // What is left waiting is the un-enrolled namespace's own connection to
        // the capture port, once per family and under its namespace. The
        // connections to the other listener left nothing.
        let [(key4, cookie4)] = pending4.as_slice() else {
            panic!("expected one waiting IPv4 accept, got {pending4:?}");
        };
        assert_ne!(key4.netns_cookie, 0);
        assert_eq!(
            *key4,
            ConnTuple4::new(
                key4.netns_cookie,
                IPV4_LOOPBACK_NBO,
                SOURCE_PORT,
                IPV4_LOOPBACK_NBO,
                CAPTURE_PORT
            )
        );
        let [(key6, cookie6)] = pending6.as_slice() else {
            panic!("expected one waiting IPv6 accept, got {pending6:?}");
        };
        assert_eq!(
            *key6,
            ConnTuple6::new(
                key4.netns_cookie,
                IPV6_LOOPBACK_NBO,
                SOURCE_PORT,
                IPV6_LOOPBACK_NBO,
                CAPTURE_PORT
            )
        );
        assert_eq!([*cookie4, *cookie6], unenrolled_cookies);
    }

    /// Bind a socket for each address, in the calling thread's cgroup and network
    /// namespace. The sockets stay open, so a refused one would still show up if
    /// it held a port.
    fn bind_each(
        binds: &[(socket2::Type, SocketAddr)],
    ) -> Result<Vec<(socket2::Socket, std::io::Result<()>)>, String> {
        binds
            .iter()
            .map(|(kind, addr)| {
                let socket = socket2::Socket::new(socket2::Domain::for_address(*addr), *kind, None)
                    .map_err(|e| format!("create a socket for {addr}: {e}"))?;
                let bound = socket.bind(&(*addr).into());
                Ok((socket, bound))
            })
            .collect()
    }

    /// The bind hooks keep the outbound capture port for the proxy, for IPv4 and
    /// IPv6.
    ///
    /// Not a `#[test]` of its own for the reason given on
    /// [`run_tc_ingress_redirect_lifecycle_phase`]. Binds first as a process of
    /// the enrolled pod, then as a node proxy does: in the pod's network
    /// namespace, but from its own cgroup. The capture port is not the default
    /// one, so the hooks must read the published capture config.
    fn run_capture_port_bind_phase() {
        use crate::ebpf::BPF_POD_LINK_PIN_DIR;
        use socket2::Type;
        use std::net::{IpAddr, Ipv6Addr, TcpListener};

        const CAPTURE_PORT: u16 = 16001;
        const OTHER_PORT: u16 = 16002;

        let v4 = |port: u16| SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let v6 = |port: u16| SocketAddr::from((Ipv6Addr::LOCALHOST, port));
        // The port is refused on any address: a listener on a wildcard address
        // receives loopback connections too, and an IPv6 socket can take IPv4 ones.
        let capture_port_binds = [
            IpAddr::from(Ipv4Addr::LOCALHOST),
            IpAddr::from(Ipv4Addr::UNSPECIFIED),
            IpAddr::from(Ipv6Addr::LOCALHOST),
            IpAddr::from(Ipv6Addr::UNSPECIFIED),
            IpAddr::from(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
        ]
        .map(|ip| (Type::STREAM, SocketAddr::new(ip, CAPTURE_PORT)));
        let other_binds = [
            (Type::STREAM, v4(OTHER_PORT)),
            (Type::STREAM, v6(OTHER_PORT)),
            (Type::STREAM, v4(0)),
            (Type::STREAM, v6(0)),
            (Type::DGRAM, v4(CAPTURE_PORT)),
            (Type::DGRAM, v6(CAPTURE_PORT)),
        ];

        let pid = std::process::id();
        let cgroup_path = PathBuf::from(CGROUP_ROOT).join(format!("ferrum-bind-{pid}"));
        fs::create_dir_all(&cgroup_path).expect("create the scratch bind cgroup");
        let cgroup = ScratchCgroup { path: cgroup_path };
        let pod_uid = format!("live-bind-{pid}");
        let pod_dir = PathBuf::from(BPF_POD_LINK_PIN_DIR).join(&pod_uid);

        let mut backend = AyaEbpfBackend::new();
        backend
            .load_programs()
            .expect("load + verify BPF programs on the running kernel");
        backend
            .update_capture_config(&ferrum_ebpf_common::BpfCaptureConfig::new(
                CAPTURE_PORT,
                15008,
            ))
            .expect("publish the capture config");
        let enroll = |backend: &mut AyaEbpfBackend| {
            for program in ["ferrum_bind4", "ferrum_bind6"] {
                backend
                    .attach_cgroup(&pod_uid, &cgroup.path_str(), program)
                    .expect("attach a bind hook to the pod cgroup");
            }
        };
        let bind_as_pod = || {
            let pod_cgroup = cgroup.path.clone();
            in_new_netns(move || {
                enter_cgroup(&pod_cgroup)?;
                bind_each(&capture_port_binds[..1])
            })
        };
        // Declared after `cgroup`, so the process has left it when it is removed.
        let _return_to_root = ReturnToRootCgroup;

        enroll(&mut backend);
        let pins = fs::read_dir(&pod_dir).map(|entries| entries.count());
        let pod_cgroup = cgroup.path.clone();
        let enrolled = in_new_netns(move || {
            enter_cgroup(&pod_cgroup)?;
            let refused = bind_each(&capture_port_binds)?;
            let allowed = bind_each(&other_binds)?;
            enter_cgroup(Path::new(CGROUP_ROOT))?;
            let proxy = [v4(CAPTURE_PORT), v6(CAPTURE_PORT)].map(TcpListener::bind);
            Ok((refused, allowed, proxy))
        });
        // A removed pod gets the port back.
        backend
            .detach_pod(&pod_uid)
            .expect("detach the scratch pod's links");
        let pod_dir_left = pod_dir.exists();

        let (refused, allowed, proxy) = enrolled.unwrap_or_else(|e| panic!("bind as the pod: {e}"));
        for ((_, addr), (_, bound)) in capture_port_binds.iter().zip(&refused) {
            assert_eq!(
                bound.as_ref().err().and_then(std::io::Error::raw_os_error),
                Some(libc::EPERM),
                "a process of the pod must not take {addr}: {bound:?}"
            );
        }
        for ((kind, addr), (_, bound)) in other_binds.iter().zip(&allowed) {
            assert!(
                bound.is_ok(),
                "{kind:?} bind to {addr} must not be refused: {bound:?}"
            );
        }
        for listener in &proxy {
            assert!(
                listener.is_ok(),
                "the proxy must get the capture port in the pod: {listener:?}"
            );
        }
        assert_eq!(
            pins.expect("list the pod's link pins"),
            2,
            "both bind hooks must be pinned like the pod's other links"
        );
        assert!(!pod_dir_left, "a removed pod leaves no pin directory");
        eventually("a removed pod can bind the port again", || {
            bind_as_pod().is_ok_and(|bound| bound[0].1.is_ok())
        });

        // A proxy inside the pod binds from the pod's cgroup and is let through by
        // its uid. The test runs as root, so root stands in for that uid.
        enroll(&mut backend);
        let refused = bind_as_pod().unwrap_or_else(|e| panic!("bind as the pod: {e}"));
        backend
            .update_bypass_uid(0)
            .expect("exempt the test's uid from capture");
        let exempt = bind_as_pod().unwrap_or_else(|e| panic!("bind as the proxy uid: {e}"));
        backend
            .detach_pod(&pod_uid)
            .expect("detach the scratch pod's links");
        backend.cleanup_all().expect("cleanup BPF state");
        assert!(refused[0].1.is_err(), "the pod is enrolled again");
        assert!(
            exempt[0].1.is_ok(),
            "a proxy inside the pod must get the capture port: {:?}",
            exempt[0].1
        );
    }

    /// Layer-2 datapath verification: a real captured `connect()` is rewritten
    /// by `connect4` to the configured capture port and lands on a local server
    /// — proving the connect-side capture works end to end on a live kernel, not
    /// just that the program loads/attaches. Gated on `--features ebpf` because
    /// it reaches the real backend's map handles (the no-ebpf build has a stub);
    /// runs via the `ebpf-live` CI job, failing on unmet prerequisites when
    /// `FERRUM_LIVE_TESTS_REQUIRED=1` and self-skipping for local ad-hoc runs.
    #[test]
    #[ignore = "requires root + real Linux >= 5.7 kernel (cgroup v2 + bpffs); run via the ebpf-live CI job"]
    fn connect4_redirects_a_real_captured_connection_to_the_capture_port() {
        use std::time::{Duration, Instant};

        let _ = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_test_writer()
            .try_init();

        let probe = probe_kernel(CGROUP_ROOT, BPF_FS);
        if !probe.supports_ebpf() {
            skip_or_fail(format!(
                "connect4-redirect live test prerequisites unmet (release={}, reason={:?})",
                probe.kernel_release,
                probe.degradation_reason()
            ));
            return;
        }

        let mut backend = AyaEbpfBackend::new();
        backend
            .load_programs()
            .expect("load + verify BPF programs on the running kernel");

        let cgroup = ScratchCgroup::create().expect("create scratch cgroup v2 node");
        backend
            .attach_cgroup("live-redirect", &cgroup.path_str(), "ferrum_connect4")
            .expect("attach connect4 to scratch cgroup");
        backend
            .attach_sock_ops(&cgroup.path_str())
            .expect("attach sock_ops to scratch cgroup");

        // Server on an ephemeral loopback port. connect4 rewrites captured egress
        // to exactly this port, so there is no fixed-port collision risk.
        let server = std::net::TcpListener::bind("127.0.0.1:0").expect("bind capture-port server");
        let capture_port = server.local_addr().unwrap().port();
        server.set_nonblocking(true).unwrap();

        // Make connect4 capture this cgroup's egress and rewrite it to
        // `capture_port`. A wildcard `includeOutboundPorts` policy is the most
        // robust trigger: `capture_allowed()` returns true for it immediately,
        // BEFORE the include-CIDR LPM check, so capture does not depend on the
        // CIDR trie. The 0.0.0.0/0 include CIDR is also installed as a second
        // path.
        let cgroup_id = cgroup.cgroup_id();
        backend
            .update_capture_config(&ferrum_ebpf_common::BpfCaptureConfig::new(
                capture_port,
                15008,
            ))
            .expect("set capture config");
        {
            let maps = backend.maps.as_mut().expect("maps loaded");
            maps.insert_cidr_include("0.0.0.0/0")
                .expect("insert 0.0.0.0/0 include CIDR");
            maps.insert_include_ports(cgroup_id, &ferrum_ebpf_common::IncludePortsPolicy::all())
                .expect("insert wildcard include-ports policy");
        }

        // Stamp an identity for this cgroup (connect4 records it into the
        // orig-dst entry; mirrors the production connect-side stamp).
        backend
            .update_workload_identity(
                cgroup_id,
                &WorkloadIdentity::new([9u8; 16], 0x0123_4567_89ab_cdef),
            )
            .expect("stamp workload identity");

        // Move this process into the scratch cgroup so its connect() goes through
        // the connect4 program attached there.
        // On some local runners the process can't actually be moved (cgroup
        // namespaces / delegation): the write may succeed yet the PID not
        // appear in the target. Read `cgroup.procs` back and self-skip outside
        // required CI mode, but fail when `FERRUM_LIVE_TESTS_REQUIRED=1`.
        let pid = std::process::id().to_string();
        let procs_path = format!("{}/cgroup.procs", cgroup.path_str());
        if std::fs::write(&procs_path, &pid).is_err() {
            skip_or_fail("connect4-redirect cannot write scratch cgroup.procs");
            backend.detach_pod("live-redirect").ok();
            backend.cleanup_all().ok();
            return;
        }
        let in_cgroup = std::fs::read_to_string(&procs_path)
            .map(|procs| procs.split_whitespace().any(|p| p == pid))
            .unwrap_or(false);
        if !in_cgroup {
            skip_or_fail(
                "connect4-redirect process did not move into the scratch cgroup \
                 (cgroup namespace / delegation on this runner)",
            );
            let _ = std::fs::write(format!("{CGROUP_ROOT}/cgroup.procs"), &pid);
            backend.detach_pod("live-redirect").ok();
            backend.cleanup_all().ok();
            return;
        }

        // Connect to an unroutable TEST-NET-1 address (RFC 5737). Uncaptured
        // this would time out; captured, connect4 rewrites it to
        // 127.0.0.1:capture_port and it lands on `server`.
        let (connected_tx, connected_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let connect_handle =
            std::thread::spawn(move || {
                match std::net::TcpStream::connect_timeout(
                    &"192.0.2.1:1234".parse().unwrap(),
                    Duration::from_secs(3),
                ) {
                    Ok(stream) => {
                        let _ = connected_tx.send(true);
                        let _ = release_rx.recv_timeout(Duration::from_secs(5));
                        drop(stream);
                        true
                    }
                    Err(_) => {
                        let _ = connected_tx.send(false);
                        false
                    }
                }
            });

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut accepted = false;
        let mut accepted_stream = None;
        while Instant::now() < deadline {
            match server.accept() {
                Ok((stream, _)) => {
                    accepted_stream = Some(stream);
                    accepted = true;
                    break;
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(e) => panic!("capture-port server accept failed: {e}"),
            }
        }
        let connected = connected_rx
            .recv_timeout(Duration::from_secs(1))
            .unwrap_or(false);
        let orig_dst4_records = if connected && accepted {
            read_orig_dst4_records().expect("read orig-dst4 records while captured socket is open")
        } else {
            Vec::new()
        };
        let expected_orig_ip = Ipv4Addr::new(192, 0, 2, 1);
        let matching_orig_dst4 = orig_dst4_records.iter().find(|(_, record)| {
            Ipv4Addr::from(record.addr.to_ne_bytes()) == expected_orig_ip
                && record.port == 1234
                && record.pod_uid == [9u8; 16]
                && record.workload_spiffe_hash == 0x0123_4567_89ab_cdef
        });

        // Capture diagnostics while still in the scratch cgroup (before moving
        // back) so a genuine failure shows the capture port + cgroup membership.
        let self_cgroup = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();

        let _ = release_tx.send(());
        drop(accepted_stream);
        let thread_connected = connect_handle.join().unwrap_or(false);

        // Move back to the cgroup root so the scratch cgroup can be removed, and
        // clean up BPF state — before asserting, so a failed assert still tidies.
        let _ = std::fs::write(format!("{CGROUP_ROOT}/cgroup.procs"), &pid);
        // The per-pod connect4 link is pinned (GHSA-7q68-vc4h-r27x); detach it
        // the way a pod removal does, since `cleanup_all` leaves it attached.
        backend
            .detach_pod("live-redirect")
            .expect("detach the scratch pod's links");
        backend.cleanup_all().expect("cleanup BPF state");

        assert!(
            connected && thread_connected && accepted,
            "a captured connect() to an unroutable dst must be redirected by connect4 to the local \
             capture port and accepted (connected={connected}, accepted={accepted}, \
             capture_port={capture_port}, self_cgroup={self_cgroup:?})"
        );
        assert!(
            matching_orig_dst4.is_some(),
            "connect4 must stamp the original IPv4 destination and source identity into \
             FERRUM_ORIG_DST4 while the captured socket is alive \
             (expected_ip={expected_orig_ip}, expected_port=1234, expected_pod_uid=09090909..., \
             expected_hash=0x0123456789abcdef, records={orig_dst4_records:?}, \
             capture_port={capture_port}, self_cgroup={self_cgroup:?})"
        );
    }
}
