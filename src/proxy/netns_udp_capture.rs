//! Ambient per-pod-netns UDP capture producer (F3 §3.3, #2013).
//!
//! Ambient's proxy runs OUTSIDE the workload pods' network namespaces (unlike a
//! Sidecar, which shares the pod netns), and the node-agent installs
//! NO UDP TPROXY rules in the host netns (there is no host-netns-safe direction
//! discriminator — see `capture::udp_tproxy_commands_for_family`). So an Ambient
//! deployment had NO UDP capture producer: captured-and-relayed UDP existed only
//! on the destination (relay) half. This module is the missing source-capture
//! producer.
//!
//! It rides the same per-enrolled-pod registry the NodeWaypoint TCP in-netns
//! capture path uses ([`super::netns_capture::DirectoryCaptureSource`] over the
//! node-agent-published registry dir): a [`NetnsUdpCaptureManager`] polls the
//! enrolled-pod set and, for each pod netns, opens a UDP capture "producer" that
//!   1. installs a scope-exact fail-closed OUTPUT guard INSIDE the pod netns,
//!   2. binds a transparent UDP capture socket and installs the UDP TPROXY rules
//!      while that guard remains active,
//!   3. removes the guard only after the socket/rules are ready, then runs the
//!      shared capture/session/egress loop
//!      ([`super::mesh_udp_capture::run_mesh_udp_capture_on_socket`]) with a
//!      pod-netns reply-socket factory (so return-path replies are spoofed from
//!      the captured VIP:port INSIDE the pod netns), and
//!   4. on pod removal / config change / shutdown / error, stops the loop and
//!      tears down ONLY its own UDP rules from that netns.
//!
//! The destination relay, framing, session DoS bounds, and fail-closed contract
//! are entirely reused from [`super::mesh_udp_capture`]; this module only adds
//! the per-pod-netns producer plumbing. TCP capture for Ambient rides
//! eBPF/HBONE, so this producer installs UDP-only rules (never the TCP nat
//! chains).
//!
//! Linux-only (`setns`, `IP_TRANSPARENT`, in-netns iptables). Non-Linux is an
//! unsupported stub. The reconcile logic is platform-independent and unit-tested
//! with a mock backend; the `setns`/socket/iptables datapath is exercised by
//! `functional_mesh_live_source_capture_udp_manager_hbone_round_trip` in the
//! privileged `netns-capture-live` CI job.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::watch;
use tracing::{debug, info, warn};

use super::netns_capture::{PodCaptureSource, PodCaptureTarget};
use super::owned_shell::{self, OwnedShellError};

const RETAINED_GUARD_NETNS_MISSING_GRACE: Duration = Duration::from_secs(10 * 60);

/// Handle to one pod netns's active UDP capture (its rules + socket + loop).
/// Closing it signals the capture loop to stop; the production backend's loop
/// task then tears down that netns's UDP TPROXY rules once the loop exits.
pub struct OpenedUdpCapture {
    stop: watch::Sender<bool>,
    /// Production teardown mode: `true` retains the in-netns fail-closed guard
    /// when the node-agent could not acknowledge that its BPF gate closed.
    retain_guard: Option<watch::Sender<bool>>,
    /// Test-only close hook so a mock backend can record teardown. Production
    /// leaves this `None` — real teardown runs in the supervising task after `stop`.
    on_close: Option<Box<dyn FnOnce(bool) + Send>>,
    /// The production backend's supervising task (capture loop → in-netns rule
    /// teardown). On graceful shutdown the manager awaits it (bounded) so the
    /// TPROXY/routing rules are actually removed from the pod netns before the
    /// process exits, instead of leaking them (codex). `None` for the test mock.
    task: Option<tokio::task::JoinHandle<()>>,
    /// Stable cleanup ownership for the fail-closed guard installed when a
    /// close cannot be acknowledged. The manager retains this only for a gone
    /// registry entry whose durable close request was successfully published.
    retained_guard_cleanup: Option<RetainedUdpGuard>,
}

struct ClosedUdpCapture {
    task: Option<tokio::task::JoinHandle<()>>,
    retained_guard_cleanup: Option<RetainedUdpGuard>,
}

impl OpenedUdpCapture {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn new(
        stop: watch::Sender<bool>,
        retain_guard: watch::Sender<bool>,
        task: tokio::task::JoinHandle<()>,
        retained_guard_cleanup: RetainedUdpGuard,
    ) -> Self {
        Self {
            stop,
            retain_guard: Some(retain_guard),
            on_close: None,
            task: Some(task),
            retained_guard_cleanup: Some(retained_guard_cleanup),
        }
    }

    #[cfg(test)]
    fn with_on_close(
        stop: watch::Sender<bool>,
        on_close: Box<dyn FnOnce(bool) + Send>,
        retained_guard_cleanup: Option<RetainedUdpGuard>,
    ) -> Self {
        Self {
            stop,
            retain_guard: None,
            on_close: Some(on_close),
            task: None,
            retained_guard_cleanup,
        }
    }

    /// Signal the capture loop to stop and return the supervising task handle (if
    /// any) so the caller can await its in-netns teardown. `on_close` is a test
    /// hook only. Dropping the returned handle does NOT abort the task — teardown
    /// still runs in the background (used on pod removal); the shutdown path awaits
    /// it instead.
    fn close(mut self, retain_guard: bool) -> ClosedUdpCapture {
        if let Some(tx) = &self.retain_guard {
            let _ = tx.send(retain_guard);
        }
        let _ = self.stop.send(true);
        if let Some(cb) = self.on_close.take() {
            cb(retain_guard);
        }
        if !retain_guard && let Some(cleanup) = self.retained_guard_cleanup.take() {
            cleanup.disarm();
        }
        ClosedUdpCapture {
            task: self.task.take(),
            retained_guard_cleanup: self.retained_guard_cleanup.take(),
        }
    }
}

/// Cleanup ownership for a fail-closed guard retained after producer setup
/// failed. The stable netns handle lives inside the callback, so registry removal
/// can still remove the guard even after the pod's cgroup/proc lookup disappears.
pub struct RetainedUdpGuard {
    cleanup: Option<Box<dyn FnMut() -> bool + Send>>,
    /// Guard-only recovery used when an unverified identity replacement is
    /// abandoned and the still-active producer's identity becomes current
    /// again. Unlike `cleanup`, this must preserve normal capture rules.
    recover_active: Option<Box<dyn FnMut() -> bool + Send>>,
}

impl RetainedUdpGuard {
    #[cfg(any(target_os = "linux", test))]
    fn new(cleanup: Box<dyn FnMut() -> bool + Send>) -> Self {
        Self {
            cleanup: Some(cleanup),
            recover_active: None,
        }
    }

    #[cfg(any(target_os = "linux", test))]
    fn with_active_recovery(
        cleanup: Box<dyn FnMut() -> bool + Send>,
        recover_active: Box<dyn FnMut() -> bool + Send>,
    ) -> Self {
        Self {
            cleanup: Some(cleanup),
            recover_active: Some(recover_active),
        }
    }

    /// Attempt strict guard removal. Keep the callback (and its stable netns
    /// handle) on failure so the next reconcile can retry rather than orphaning
    /// a black-holing OUTPUT jump after a transient xtables resource error.
    fn cleanup(&mut self) -> bool {
        let cleaned = self.cleanup.as_mut().is_none_or(|cleanup| cleanup());
        if cleaned {
            self.cleanup.take();
            self.recover_active.take();
        }
        cleaned
    }

    /// Remove only the replacement guard while preserving the producer whose
    /// fixed identity is active again. Returns false when this guard did not
    /// originate from an active-producer replacement or cleanup must retry.
    fn recover_active(&mut self) -> bool {
        let recovered = self
            .recover_active
            .as_mut()
            .is_some_and(|recover| recover());
        if recovered {
            self.recover_active.take();
            self.cleanup.take();
        }
        recovered
    }

    /// The backend successfully switched to live capture and already removed
    /// every guard jump. Drop cleanup ownership without touching the live rules.
    fn disarm(mut self) {
        self.cleanup.take();
        self.recover_active.take();
    }
}

/// Result of one producer-open attempt. A guarded failure is distinct from a
/// pre-guard failure so the manager can retain teardown ownership while retrying.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub enum NetnsUdpOpenResult {
    Opened(OpenedUdpCapture),
    Guarded(RetainedUdpGuard),
    Failed,
}

/// Result of installing the fail-closed guard used before replacing an active
/// producer whose fixed source identity changed.
pub enum NetnsUdpGuardResult {
    /// Every selected UDP egress path is guarded; replacing the producer is safe.
    Installed(RetainedUdpGuard),
    /// Guard installation failed after it may have changed netns state. Retain
    /// cleanup ownership, but keep the old producer until a later verified try.
    Unverified(RetainedUdpGuard),
    /// The target could not be opened or validated, so no guard was attempted.
    Failed,
}

/// Opens/closes per-pod-netns UDP capture. A trait so the manager's reconcile
/// logic is unit-testable with a mock (no real netns, `setns`, or iptables).
pub trait NetnsUdpBackend: Send + Sync + 'static {
    /// Stable netns identity for dedup (the pod's `net` namespace inode), so many
    /// pods sharing a netns open ONE producer. `Err` when the pod netns can't be
    /// resolved this round (terminating / PID race) — the transient-grace case.
    fn netns_key(&self, target: &PodCaptureTarget) -> Result<u64, String>;

    /// Install and retain a scope-exact fail-closed guard without disturbing an
    /// existing capture socket or its normal TPROXY rules. The manager calls
    /// this before an identity-driven producer replacement so transient netns
    /// races cannot turn a safe restart into plaintext bypass.
    fn prepare_udp_capture_guard(
        &self,
        target: &PodCaptureTarget,
        expected_netns: u64,
    ) -> NetnsUdpGuardResult;

    /// Install UDP TPROXY rules + bind the capture socket + start the capture
    /// loop INSIDE the target pod's netns. `expected_netns` is the inode resolved
    /// during this reconcile pass; the backend must fail closed if the reopened
    /// netns handle no longer matches it. Failures are retried next reconcile;
    /// [`NetnsUdpOpenResult::Guarded`] transfers cleanup ownership for a deliberate
    /// fail-closed guard retained after partial capture state is removed.
    fn open_udp_capture(
        &self,
        target: &PodCaptureTarget,
        expected_netns: u64,
    ) -> NetnsUdpOpenResult;
}

/// Best-effort cleanup backend used when Ambient UDP capture is disabled. It
/// removes stale Ferrum UDP TPROXY state from pod netns without opening sockets or
/// installing rules.
pub trait NetnsUdpCleanupBackend: Send + Sync + 'static {
    fn netns_key(&self, target: &PodCaptureTarget) -> Result<u64, String>;

    /// Bounded variant used by the one-shot node preflight. Test mocks have no
    /// procfs walk and ignore the deadline. Production backends honor it so a
    /// host-proc PID scan cannot outlive `--timeout-seconds`.
    fn netns_key_until(
        &self,
        target: &PodCaptureTarget,
        deadline: Option<std::time::Instant>,
    ) -> NetnsUdpKeyOutcome {
        let _ = deadline;
        match self.netns_key(target) {
            Ok(key) => NetnsUdpKeyOutcome::Resolved(key),
            Err(error) => NetnsUdpKeyOutcome::Unresolved(error),
        }
    }

    fn cleanup_udp_capture(&self, target: &PodCaptureTarget, expected_netns: u64) -> bool;

    /// Bounded variant used by the one-shot node preflight. Test mocks have no
    /// subprocess and ignore the deadline. Production backends honor it so a
    /// stalled in-netns `sh`/iptables/ip child cannot outlive the init budget.
    fn cleanup_udp_capture_until(
        &self,
        target: &PodCaptureTarget,
        expected_netns: u64,
        deadline: Option<std::time::Instant>,
    ) -> NetnsUdpCleanupCommandOutcome {
        let _ = deadline;
        if self.cleanup_udp_capture(target, expected_netns) {
            NetnsUdpCleanupCommandOutcome::Succeeded
        } else {
            NetnsUdpCleanupCommandOutcome::Failed
        }
    }
}

/// Result of one pod-netns identity lookup under an optional preflight deadline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetnsUdpKeyOutcome {
    Resolved(u64),
    Unresolved(String),
    DeadlineElapsed,
}

/// Result of one pod-netns teardown command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetnsUdpCleanupCommandOutcome {
    Succeeded,
    Failed,
    DeadlineElapsed,
}

/// One active pod-netns UDP producer, keyed in the manager by netns inode.
struct ActiveUdpCapture {
    handle: OpenedUdpCapture,
    /// A representative target whose cgroup can be re-checked after registry
    /// removal to determine whether a retained netns still exists.
    target: PodCaptureTarget,
    /// Evidence fixed for this producer. A registry identity change (or a
    /// shared-netns ambiguity) forces a close/reopen so sessions can never keep
    /// stamping stale or arbitrarily-selected pod evidence.
    source_identity: Option<crate::modes::mesh::hbone::UdpSourceIdentity>,
    /// Pod UIDs currently justifying this netns's producer. A netns is closed
    /// only when NONE of its pods still justify it.
    pod_uids: HashSet<String>,
}

fn consistent_source_identity_for_netns(
    targets: &[PodCaptureTarget],
    pod_uids: &HashSet<String>,
) -> Option<crate::modes::mesh::hbone::UdpSourceIdentity> {
    let mut identities = targets
        .iter()
        .filter(|target| pod_uids.contains(&target.pod_uid))
        .map(|target| target.source_identity.as_ref());
    let first = identities.next().flatten()?.clone();
    identities
        .all(|identity| identity == Some(&first))
        .then_some(first)
}

/// One netns whose producer is not active but whose selected UDP egress is
/// deliberately guarded while retries continue.
struct GuardedUdpCapture {
    handle: RetainedUdpGuard,
    pod_uids: HashSet<String>,
}

/// A producer closed after a durable request timed out, leaving only its
/// in-netns fail-closed guard. Late acknowledgements may safely release this
/// guard while every owning UID remains absent from the registry.
struct PendingAckUdpGuard {
    handle: RetainedUdpGuard,
    target: PodCaptureTarget,
    pod_uids: HashSet<String>,
    /// First cgroup/proc lookup miss after close. Lookup failures are commonly
    /// transient during removal, so retain late-ack ownership for the durable
    /// handshake window before allowing dead-netns bookkeeping to retire.
    unresolved_since: Option<Instant>,
}

fn capture_is_still_justified(
    netns: u64,
    pod_uids: &HashSet<String>,
    registry_uids: &HashSet<String>,
    resolved_uid_netns: &HashMap<String, u64>,
    unresolved_uids: &HashSet<String>,
) -> bool {
    pod_uids.iter().any(|uid| {
        registry_uids.contains(uid)
            && match resolved_uid_netns.get(uid) {
                Some(resolved) => *resolved == netns,
                None => unresolved_uids.contains(uid),
            }
    })
}

pub(crate) fn udp_ready_marker_path(dir: &Path, pod_uid: &str) -> Option<PathBuf> {
    if pod_uid.is_empty()
        || pod_uid == "."
        || pod_uid == ".."
        || pod_uid.contains('/')
        || pod_uid.contains('\\')
    {
        return None;
    }
    Some(dir.join(pod_uid))
}

pub(crate) fn write_udp_ready_marker(dir: &Path, pod_uid: &str) -> bool {
    let Some(path) = udp_ready_marker_path(dir, pod_uid) else {
        return false;
    };
    if path.is_file() {
        return true;
    }
    if let Err(error) = std::fs::create_dir_all(dir) {
        warn!(pod_uid, dir = %dir.display(), %error, "Failed to create Ambient UDP readiness marker dir");
        return false;
    }
    if let Err(error) = std::fs::write(&path, b"") {
        warn!(pod_uid, path = %path.display(), %error, "Failed to publish Ambient UDP readiness marker");
        return false;
    }
    true
}

pub(crate) fn remove_udp_ready_marker(dir: &Path, pod_uid: &str) -> bool {
    let Some(path) = udp_ready_marker_path(dir, pod_uid) else {
        return false;
    };
    match std::fs::remove_file(&path) {
        Ok(()) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
        Err(error) => {
            warn!(pod_uid, path = %path.display(), %error, "Failed to remove Ambient UDP readiness marker");
            false
        }
    }
}

pub(crate) fn udp_ack_required_dir(ready_dir: &Path) -> Option<PathBuf> {
    ready_dir.parent().map(|dir| dir.join(".udp-ack-required"))
}

/// The node-agent's durable proof that a pod's BPF UDP gate is shut.
///
/// Shared with the host-network producer so both placements read the same
/// evidence from the same path; an absent handshake directory means nothing
/// gated the pod on a readiness marker in the first place.
pub(crate) fn udp_gate_close_acknowledged(ready_dir: &Path, pod_uid: &str) -> bool {
    let Some(registry_dir) = ready_dir.parent() else {
        return false;
    };
    let ack_dir = registry_dir.join(".udp-not-ready");
    udp_ready_marker_path(&ack_dir, pod_uid).is_some_and(|marker| marker.is_file())
}

fn persist_udp_ack_requirement(ready_dir: &Path, pod_uid: &str) -> bool {
    let Some(dir) = udp_ack_required_dir(ready_dir) else {
        return false;
    };
    let Some(path) = udp_ready_marker_path(&dir, pod_uid) else {
        return false;
    };
    if let Err(error) = std::fs::create_dir_all(&dir) {
        warn!(pod_uid, dir = %dir.display(), %error, "Failed to create durable Ambient UDP ack-requirement dir");
        return false;
    }
    if let Err(error) = std::fs::write(&path, b"") {
        warn!(pod_uid, path = %path.display(), %error, "Failed to persist Ambient UDP ack requirement");
        return false;
    }
    true
}

fn remove_udp_handshake_marker(dir: &Path, pod_uid: &str, marker: &str) -> bool {
    let Some(path) = udp_ready_marker_path(&dir.join(marker), pod_uid) else {
        return false;
    };
    match std::fs::remove_file(&path) {
        Ok(()) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
        Err(error) => {
            warn!(pod_uid, path = %path.display(), %error, "Failed to remove Ambient UDP handshake marker");
            false
        }
    }
}

/// Durably record that a fresh node-agent close acknowledgement is required
/// before retracting producer readiness. The durable marker lets a replacement
/// cleanup process recover the handshake after this process exits. A stale ack
/// is removed before readiness so it can never authorize this new handoff.
pub(crate) fn request_udp_gate_close(ready_dir: &Path, pod_uids: &HashSet<String>) -> bool {
    if !pod_uids
        .iter()
        .all(|uid| persist_udp_ack_requirement(ready_dir, uid))
    {
        return false;
    }
    let Some(registry_dir) = ready_dir.parent() else {
        return false;
    };
    if !pod_uids
        .iter()
        .all(|uid| remove_udp_handshake_marker(registry_dir, uid, ".udp-not-ready"))
    {
        return false;
    }
    pod_uids
        .iter()
        .all(|uid| remove_udp_ready_marker(ready_dir, uid))
}

pub(crate) fn clear_udp_ack_requirement(ready_dir: &Path, pod_uids: &HashSet<String>) {
    let Some(registry_dir) = ready_dir.parent() else {
        return;
    };
    for uid in pod_uids {
        remove_udp_handshake_marker(registry_dir, uid, ".udp-ack-required");
    }
}

pub(crate) fn udp_ack_requirement_exists(ready_dir: &Path, pod_uid: &str) -> bool {
    udp_ack_required_dir(ready_dir)
        .and_then(|dir| udp_ready_marker_path(&dir, pod_uid))
        .is_some_and(|path| path.is_file())
}

/// Run one blocking backend call — `setns` thread spawn+joins and `sh -c`
/// iptables scripts that can wait seconds on the xtables lock — on tokio's
/// blocking pool rather than a runtime worker that serves proxy traffic
/// (issue #7170). The caller awaits it before its next step, so the
/// fail-closed ordering of reconcile and cleanup is unchanged. A panicked call
/// resolves to `failed`, the same outcome as a backend failure.
async fn run_backend_blocking<B, T, F>(backend: &Arc<B>, failed: T, call: F) -> T
where
    B: Send + Sync + 'static,
    T: Send + 'static,
    F: FnOnce(&B) -> T + Send + 'static,
{
    let backend = Arc::clone(backend);
    match tokio::task::spawn_blocking(move || call(&backend)).await {
        Ok(result) => result,
        Err(error) => {
            warn!(%error, "Ambient UDP capture backend call did not complete");
            failed
        }
    }
}

/// Run a retained guard's blocking cleanup or recovery on the blocking pool,
/// handing the guard back with the outcome so the caller keeps cleanup
/// ownership on failure. A panicked call drops the guard WITHOUT running its
/// cleanup, which leaves the fail-closed rules in place.
async fn run_guard_blocking(
    mut guard: RetainedUdpGuard,
    op: fn(&mut RetainedUdpGuard) -> bool,
) -> Option<(RetainedUdpGuard, bool)> {
    match tokio::task::spawn_blocking(move || {
        let done = op(&mut guard);
        (guard, done)
    })
    .await
    {
        Ok(outcome) => Some(outcome),
        Err(error) => {
            warn!(%error, "Ambient UDP fail-closed guard operation did not complete");
            None
        }
    }
}

/// Reconciles per-pod-netns UDP capture producers against the enrolled-pod set.
pub struct NetnsUdpCaptureManager<B: NetnsUdpBackend> {
    /// The UDP capture port bound (dual-stack `[::]`) inside each pod netns.
    /// Stored for the startup/diagnostic log only; the backend owns the bind.
    capture_port: u16,
    source: Arc<dyn PodCaptureSource>,
    /// Shared so blocking calls can run on the blocking pool
    /// ([`run_backend_blocking`]).
    backend: Arc<B>,
    poll_interval: Duration,
    /// netns inode → its active producer.
    active: HashMap<u64, ActiveUdpCapture>,
    /// netns inode → fail-closed guard retained after an open failure. Keeping
    /// this separate from `active` preserves retries while ensuring pod removal
    /// and shutdown still own teardown.
    guarded: HashMap<u64, GuardedUdpCapture>,
    /// netns inode → the still-running teardown of a producer we just closed
    /// (pod removal / netns move / registry flap). The reopen path AWAITS the
    /// entry for a netns before opening a new producer for that same netns, so a
    /// lagging old teardown can never delete the fresh producer's
    /// `FERRUM_MESH_UDP_*` chains/routing after they were installed (codex
    /// fail-open race). Empty for the test mock, whose `close()` carries no task.
    pending_teardowns: HashMap<u64, tokio::task::JoinHandle<()>>,
    /// netns inode → retained close guard awaiting a late node-agent ack. These
    /// entries never clean a UID that has re-entered the registry; the normal
    /// reopen path owns teardown in that case.
    pending_ack_guards: HashMap<u64, PendingAckUdpGuard>,
    /// Last registry UID set logged, so churn diagnostics don't repeat per poll.
    last_registry_uids: HashSet<String>,
    /// Last unresolved-netns reason per pod UID, so persistent cgroup/proc
    /// visibility failures stay clear without warning every poll.
    unresolved_reasons: HashMap<String, String>,
    /// Producer-to-node-agent readiness handshake. The node-agent keeps its
    /// host-veth UDP guard closed until this marker exists.
    ready_dir: Option<PathBuf>,
}

impl<B: NetnsUdpBackend> NetnsUdpCaptureManager<B> {
    pub fn new(
        capture_port: u16,
        source: Arc<dyn PodCaptureSource>,
        backend: B,
        poll_interval: Duration,
    ) -> Self {
        Self {
            capture_port,
            source,
            backend: Arc::new(backend),
            poll_interval,
            active: HashMap::new(),
            guarded: HashMap::new(),
            pending_teardowns: HashMap::new(),
            pending_ack_guards: HashMap::new(),
            last_registry_uids: HashSet::new(),
            unresolved_reasons: HashMap::new(),
            ready_dir: None,
        }
    }

    pub fn with_ready_dir(mut self, dir: Option<PathBuf>) -> Self {
        self.ready_dir = dir;
        self
    }

    fn udp_not_ready_acknowledged(&self, pod_uids: &HashSet<String>) -> bool {
        let Some(ready_dir) = &self.ready_dir else {
            return true;
        };
        let Some(registry_dir) = ready_dir.parent() else {
            return false;
        };
        let ack_dir = registry_dir.join(".udp-not-ready");
        pod_uids
            .iter()
            .all(|uid| udp_ready_marker_path(&ack_dir, uid).is_some_and(|marker| marker.is_file()))
    }

    async fn reconcile_pending_ack_guards(
        &mut self,
        registry_uids: &HashSet<String>,
        desired_netns: &HashSet<u64>,
    ) {
        // A same-UID re-entry or any desired reuse of this inode transfers
        // eventual ownership to the normal open path. Keep the stable cleanup
        // handle until that path either opens successfully or returns a new
        // guarded owner; an open failure must leave this owner available.
        let blocked: HashSet<u64> = self
            .pending_ack_guards
            .iter()
            .filter(|(netns, pending)| {
                desired_netns.contains(netns)
                    || pending
                        .pod_uids
                        .iter()
                        .any(|uid| registry_uids.contains(uid))
            })
            .map(|(netns, _)| *netns)
            .collect();

        // Give a verified late acknowledgement its cleanup opportunity before
        // considering cgroup/proc disappearance. Removal commonly erases that
        // lookup path before the node-agent publishes the acknowledgement.
        let acknowledged: Vec<u64> = self
            .pending_ack_guards
            .iter()
            .filter(|(netns, pending)| {
                !blocked.contains(netns)
                    && self.udp_not_ready_acknowledged(&pending.pod_uids)
                    && self
                        .pending_teardowns
                        .get(netns)
                        .is_none_or(|task| task.is_finished())
            })
            .map(|(netns, _)| *netns)
            .collect();
        for netns in acknowledged {
            // The close task installs the retained guard before it finishes.
            // Observe its completion before attempting strict guard cleanup so
            // a lagging close cannot reinstall the guard after we remove it.
            if let Some(task) = self.pending_teardowns.remove(&netns)
                && let Err(error) = task.await
            {
                warn!(
                    netns_inode = netns,
                    %error,
                    "Ambient UDP producer: retained-guard close task did not complete cleanly; retrying late-ack cleanup"
                );
                continue;
            }
            let Some(mut pending) = self.pending_ack_guards.remove(&netns) else {
                continue;
            };
            let Some((handle, cleaned)) =
                run_guard_blocking(pending.handle, RetainedUdpGuard::cleanup).await
            else {
                continue;
            };
            pending.handle = handle;
            if !cleaned {
                warn!(
                    netns_inode = netns,
                    "Ambient UDP producer could not remove a late-acknowledged fail-closed guard; retrying"
                );
                self.pending_ack_guards.insert(netns, pending);
                continue;
            }
            if let Some(dir) = &self.ready_dir {
                clear_udp_ack_requirement(dir, &pending.pod_uids);
            }
            info!(
                netns_inode = netns,
                "Consumed late Ambient UDP close acknowledgement and removed retained guard"
            );
        }

        // Bound entries whose original namespace is gone. A proven inode change
        // retires immediately. A missing cgroup/proc lookup receives the same
        // ten-minute window as the durable verified handshake, preserving late
        // acks across ordinary removal races without pinning dead netns forever.
        let now = Instant::now();
        let mut retired = Vec::new();
        for (netns, pending) in &mut self.pending_ack_guards {
            if blocked.contains(netns) {
                pending.unresolved_since = None;
                continue;
            }
            match self.backend.netns_key(&pending.target) {
                Ok(resolved) if resolved == *netns => pending.unresolved_since = None,
                Ok(_) => retired.push(*netns),
                Err(_) => match pending.unresolved_since {
                    Some(since)
                        if now.saturating_duration_since(since)
                            >= RETAINED_GUARD_NETNS_MISSING_GRACE =>
                    {
                        retired.push(*netns);
                    }
                    Some(_) => {}
                    None => pending.unresolved_since = Some(now),
                },
            }
        }
        for netns in retired {
            if let Some(pending) = self.pending_ack_guards.remove(&netns) {
                pending.handle.disarm();
                debug!(
                    netns_inode = netns,
                    "Retired late-ack tracking after the closed Ambient UDP netns disappeared"
                );
            }
        }
    }

    fn disarm_pending_ack_guards_after_reopen(&mut self, netns: u64, pod_uids: &HashSet<String>) {
        let transferred: Vec<u64> = self
            .pending_ack_guards
            .iter()
            .filter(|(pending_netns, pending)| {
                **pending_netns == netns
                    || pending.pod_uids.iter().any(|uid| pod_uids.contains(uid))
            })
            .map(|(pending_netns, _)| *pending_netns)
            .collect();
        for pending_netns in transferred {
            if let Some(pending) = self.pending_ack_guards.remove(&pending_netns) {
                pending.handle.disarm();
            }
        }
    }

    /// Poll-and-reconcile until `shutdown` flips to `true`, then close every
    /// producer (which tears down its in-netns UDP rules).
    pub async fn run(mut self, mut shutdown: watch::Receiver<bool>) {
        info!(
            capture_port = self.capture_port,
            poll_secs = self.poll_interval.as_secs_f64(),
            "Ambient per-pod-netns UDP capture manager started"
        );
        loop {
            self.reconcile_once().await;
            tokio::select! {
                _ = tokio::time::sleep(self.poll_interval) => {}
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
        self.shutdown_all().await;
    }

    /// One reconcile pass: open producers for newly enrolled pod netns, close
    /// producers whose pods are all gone. Returns the count of active producers
    /// (used by tests).
    ///
    /// Async because reopening a netns that we just closed must AWAIT the old
    /// producer's in-netns teardown to completion before the new producer
    /// installs its rules — otherwise a lagging teardown could delete the fresh
    /// `FERRUM_MESH_UDP_*` chains after install and silently drop the pod out of
    /// mesh capture (codex fail-open race).
    async fn reconcile_once(&mut self) -> usize {
        let targets = self.source.list_targets();

        // Resolve every enrolled pod's current netns once, into three buckets:
        //   * `desired`            netns inode → pods resolving to it now
        //   * `resolved_uid_netns` pod UID → the netns it resolves to now
        //   * `unresolved_uids`    pods present in the registry but whose netns
        //                          can't resolve this round (terminating / PID
        //                          race) — the transient-grace set.
        let mut desired: HashMap<u64, HashSet<String>> = HashMap::new();
        let mut resolved_uid_netns: HashMap<String, u64> = HashMap::new();
        let mut unresolved_uids: HashSet<String> = HashSet::new();
        let registry_uids: HashSet<String> = targets.iter().map(|t| t.pod_uid.clone()).collect();
        if registry_uids != self.last_registry_uids {
            info!(
                target_count = registry_uids.len(),
                pod_uids = ?registry_uids,
                "Ambient UDP capture registry changed"
            );
            self.last_registry_uids = registry_uids.clone();
        }
        for target in &targets {
            match self.backend.netns_key(target) {
                Ok(netns) => {
                    if self.unresolved_reasons.remove(&target.pod_uid).is_some() {
                        info!(
                            pod_uid = %target.pod_uid,
                            cgroup = %target.cgroup_path,
                            netns_inode = netns,
                            "Ambient UDP capture: pod netns resolved after retry"
                        );
                    }
                    desired
                        .entry(netns)
                        .or_default()
                        .insert(target.pod_uid.clone());
                    resolved_uid_netns.insert(target.pod_uid.clone(), netns);
                }
                Err(error) => {
                    unresolved_uids.insert(target.pod_uid.clone());
                    let previous = self
                        .unresolved_reasons
                        .insert(target.pod_uid.clone(), error.clone());
                    if previous.as_deref() == Some(error.as_str()) {
                        debug!(
                            pod_uid = %target.pod_uid,
                            cgroup = %target.cgroup_path,
                            %error,
                            "Ambient UDP capture: pod netns still not resolvable; will retry"
                        );
                    } else {
                        warn!(
                            pod_uid = %target.pod_uid,
                            cgroup = %target.cgroup_path,
                            %error,
                            "Ambient UDP capture: pod netns not resolvable; will retry"
                        );
                    }
                }
            }
        }
        self.unresolved_reasons
            .retain(|uid, _| unresolved_uids.contains(uid));

        let desired_netns: HashSet<u64> = desired.keys().copied().collect();
        self.reconcile_pending_ack_guards(&registry_uids, &desired_netns)
            .await;

        // Close a producer when none of its pods still justify it. A pod on the
        // producer for netns N justifies keeping N open when it is still in the
        // registry AND either (a) still resolves to N, or (b) is unresolvable
        // this round (the transient PID/netns-miss grace — a container restarting
        // while its registry file persists must not flap the producer). A pod
        // that left the registry, OR now resolves to a DIFFERENT netns
        // (sandbox/netns restart), no longer justifies N: leaving N open would
        // leak the socket + rules and pin the dead netns. The pod's new netns
        // gets its own producer in the open pass below.
        let gone: Vec<u64> = self
            .active
            .iter()
            .filter(|(netns, active)| {
                !capture_is_still_justified(
                    **netns,
                    &active.pod_uids,
                    &registry_uids,
                    &resolved_uid_netns,
                    &unresolved_uids,
                )
            })
            .map(|(netns, _)| *netns)
            .collect();
        // Detach every gone producer and clear its ready markers FIRST, so the
        // node-agent's next reconcile observes all of them as not-ready and can
        // publish their acks together. Only then poll for acks against a single
        // shared deadline: a sequential per-netns `await_udp_not_ready_ack` would
        // cost up to 1s × N under a node drain / mass scale-down, stalling the
        // reconcile loop (no new producers open until this pass returns) — mirror
        // `shutdown_all`'s one-deadline poll so a delayed node-agent degrades to
        // ~1s total instead. The ordering the handshake needs is preserved: marker
        // removal precedes the ack wait, and `handle.close(retain_guard)` still
        // runs only after the ack decision for that netns.
        let mut closing: Vec<(u64, ActiveUdpCapture, bool)> = Vec::with_capacity(gone.len());
        for netns in gone {
            if let Some(active) = self.active.remove(&netns) {
                let close_requested = self
                    .ready_dir
                    .as_ref()
                    .is_none_or(|dir| request_udp_gate_close(dir, &active.pod_uids));
                if !close_requested {
                    warn!(
                        netns_inode = netns,
                        "Ambient UDP producer could not persist its close handshake; retaining the fail-closed guard"
                    );
                }
                closing.push((netns, active, close_requested));
            }
        }
        if !closing.is_empty() {
            let ack_deadline = tokio::time::Instant::now() + Duration::from_secs(1);
            while closing.iter().any(|(_, active, requested)| {
                *requested && !self.udp_not_ready_acknowledged(&active.pod_uids)
            }) && tokio::time::Instant::now() < ack_deadline
            {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            for (netns, active, close_requested) in closing {
                let retain_guard =
                    !close_requested || !self.udp_not_ready_acknowledged(&active.pod_uids);
                if !retain_guard && let Some(dir) = &self.ready_dir {
                    clear_udp_ack_requirement(dir, &active.pod_uids);
                }
                if retain_guard {
                    warn!(
                        netns_inode = netns,
                        "Ambient UDP producer stop was not acknowledged by the node-agent; retaining fail-closed in-netns guard"
                    );
                }
                // Close the producer (signal its loop to stop). Rather than drop
                // the supervising task's handle fire-and-forget, RETAIN it keyed
                // by netns so the open pass can await this teardown to completion
                // before installing a new producer's rules in the same netns — a
                // registry flap (file disappears then reappears for the same pod
                // netns) must not let this old teardown fire AFTER the new install
                // and delete the fresh chains (codex fail-open race). The handle
                // is `None` for the test mock (no supervising task).
                let mut closed = active.handle.close(retain_guard);
                if close_requested
                    && retain_guard
                    && let Some(handle) = closed.retained_guard_cleanup.take()
                {
                    if let Some(previous) = self.pending_ack_guards.remove(&netns) {
                        previous.handle.disarm();
                    }
                    self.pending_ack_guards.insert(
                        netns,
                        PendingAckUdpGuard {
                            handle,
                            target: active.target,
                            pod_uids: active.pod_uids,
                            unresolved_since: None,
                        },
                    );
                } else if let Some(handle) = closed.retained_guard_cleanup.take() {
                    handle.disarm();
                }
                if let Some(task) = closed.task {
                    // Defensive: an unlikely pre-existing pending teardown for the
                    // same netns is awaited first, so handles cannot accumulate.
                    if let Some(prior) = self.pending_teardowns.remove(&netns) {
                        let _ = prior.await;
                    }
                    self.pending_teardowns.insert(netns, task);
                }
                info!(
                    netns_inode = netns,
                    "Closed Ambient per-pod-netns UDP capture producer"
                );
            }
        }

        // A retained guard has the same registry lifetime as an active producer.
        // Unlike an active handle it has no supervising task, so clean it here
        // synchronously using the stable netns handle captured by the backend.
        let abandoned_guards: Vec<u64> = self
            .guarded
            .iter()
            .filter(|(netns, guarded)| {
                !capture_is_still_justified(
                    **netns,
                    &guarded.pod_uids,
                    &registry_uids,
                    &resolved_uid_netns,
                    &unresolved_uids,
                )
            })
            .map(|(netns, _)| *netns)
            .collect();
        for netns in abandoned_guards {
            let Some(mut guarded) = self.guarded.remove(&netns) else {
                continue;
            };
            let Some((handle, cleaned)) =
                run_guard_blocking(guarded.handle, RetainedUdpGuard::cleanup).await
            else {
                continue;
            };
            guarded.handle = handle;
            if cleaned {
                info!(
                    netns_inode = netns,
                    "Removed abandoned Ambient UDP fail-closed guard"
                );
            } else {
                warn!(
                    netns_inode = netns,
                    "Could not remove abandoned Ambient UDP fail-closed guard; retaining cleanup ownership and retrying"
                );
                self.guarded.insert(netns, guarded);
            }
        }

        // Open producers for newly-seen netns; for an existing netns, refresh pod
        // membership (a shared netns may gain/lose pods without a socket rebind).
        for (netns, pod_uids) in desired {
            let source_identity = consistent_source_identity_for_netns(&targets, &pod_uids);
            // Any target in this netns can open it — they share the namespace.
            let Some(mut target) = targets
                .iter()
                .find(|t| pod_uids.contains(&t.pod_uid))
                .cloned()
            else {
                continue;
            };
            target.source_identity = source_identity.clone();
            let identity_unchanged = self
                .active
                .get(&netns)
                .is_some_and(|active| active.source_identity == source_identity);
            if identity_unchanged {
                if let Some(active) = self.active.get_mut(&netns) {
                    if let Some(dir) = &self.ready_dir {
                        for uid in active.pod_uids.difference(&pod_uids) {
                            let _ = remove_udp_ready_marker(dir, uid);
                        }
                        for uid in pod_uids.difference(&active.pod_uids) {
                            let _ = write_udp_ready_marker(dir, uid);
                        }
                    }
                    active.pod_uids = pod_uids;
                    active.target = target.clone();
                    if let Some(dir) = &self.ready_dir {
                        for uid in &active.pod_uids {
                            let _ = write_udp_ready_marker(dir, uid);
                        }
                    }
                }
                if let Some(mut guarded) = self.guarded.remove(&netns) {
                    let recovered =
                        match run_guard_blocking(guarded.handle, RetainedUdpGuard::recover_active)
                            .await
                        {
                            Some((handle, recovered)) => {
                                guarded.handle = handle;
                                if !recovered {
                                    self.guarded.insert(netns, guarded);
                                }
                                recovered
                            }
                            None => false,
                        };
                    if recovered {
                        info!(
                            netns_inode = netns,
                            "Removed stale Ambient UDP replacement guard after source identity reverted"
                        );
                    } else {
                        warn!(
                            netns_inode = netns,
                            "Could not remove stale Ambient UDP replacement guard; retaining cleanup ownership and retrying"
                        );
                    }
                }
                continue;
            }

            // Source evidence is fixed for a producer, so an identity change
            // requires replacement. Establish a verified DROP guard while the
            // old producer still owns the socket/rules. If preflight or guard
            // verification fails, retain the old producer: its stale stamp is
            // still destination-validated against the live pod UID/SPIFFE pair,
            // while tearing it down here would create plaintext bypass.
            if self.active.contains_key(&netns) {
                let guard_target = target.clone();
                match run_backend_blocking(
                    &self.backend,
                    NetnsUdpGuardResult::Failed,
                    move |backend| backend.prepare_udp_capture_guard(&guard_target, netns),
                )
                .await
                {
                    NetnsUdpGuardResult::Installed(handle) => {
                        if let Some(old_guard) = self.guarded.remove(&netns) {
                            old_guard.handle.disarm();
                        }
                        self.guarded.insert(
                            netns,
                            GuardedUdpCapture {
                                handle,
                                pod_uids: pod_uids.clone(),
                            },
                        );
                    }
                    NetnsUdpGuardResult::Unverified(handle) => {
                        match self.guarded.entry(netns) {
                            std::collections::hash_map::Entry::Occupied(mut entry) => {
                                entry.get_mut().pod_uids = pod_uids.clone();
                                handle.disarm();
                            }
                            std::collections::hash_map::Entry::Vacant(entry) => {
                                entry.insert(GuardedUdpCapture {
                                    handle,
                                    pod_uids: pod_uids.clone(),
                                });
                            }
                        }
                        if let Some(active) = self.active.get_mut(&netns) {
                            active.pod_uids = pod_uids;
                            active.target = target.clone();
                        }
                        continue;
                    }
                    NetnsUdpGuardResult::Failed => {
                        if let Some(active) = self.active.get_mut(&netns) {
                            active.pod_uids = pod_uids;
                            active.target = target.clone();
                        }
                        continue;
                    }
                }
            }
            if let Some(active) = self.active.remove(&netns) {
                // The replacement guard above is verified and must remain in
                // place while the fixed source-evidence producer is swapped.
                // Closing in retain mode tears down the old capture rules but
                // cannot reopen plaintext before the replacement is live.
                let mut closed = active.handle.close(true);
                if let Some(handle) = closed.retained_guard_cleanup.take() {
                    handle.disarm();
                }
                if let Some(task) = closed.task {
                    if let Some(prior) = self.pending_teardowns.remove(&netns) {
                        let _ = prior.await;
                    }
                    self.pending_teardowns.insert(netns, task);
                }
                info!(
                    netns_inode = netns,
                    "Restarting Ambient UDP capture producer after source identity changed"
                );
            }
            if let Some(guarded) = self.guarded.get_mut(&netns) {
                guarded.pod_uids = pod_uids.clone();
            }
            // A marker can survive an ungraceful predecessor. Close the
            // node-agent's BPF gate before any guarded retry and republish only
            // after the producer reaches `Opened` below.
            if let Some(dir) = &self.ready_dir {
                let mut readiness_retracted = true;
                for uid in &pod_uids {
                    readiness_retracted &= remove_udp_ready_marker(dir, uid);
                }
                if !readiness_retracted {
                    warn!(
                        netns_inode = netns,
                        "Ambient UDP producer could not retract stale readiness; retrying before opening capture"
                    );
                    continue;
                }
            }
            // Before installing fresh rules in this netns, await a prior
            // producer's teardown (registry flap: closed then reopened for the
            // same pod netns). Take the handle OUT of the map first, then await
            // with no map borrow held, so the awaited teardown's chain deletion
            // is guaranteed to run BEFORE `open_udp_capture` reinstalls — a
            // lagging old teardown can never delete the new chains (codex). A
            // cancelled/panicked teardown is logged and we proceed to reinstall
            // (the new producer's own pre-teardown reaps any stale rules).
            if let Some(prior) = self.pending_teardowns.remove(&netns)
                && let Err(error) = prior.await
            {
                warn!(
                    netns_inode = netns,
                    %error,
                    "Ambient UDP producer: prior teardown task did not complete cleanly \
                     before reopen; proceeding to reinstall rules"
                );
            }
            let open_target = target.clone();
            match run_backend_blocking(&self.backend, NetnsUdpOpenResult::Failed, move |backend| {
                backend.open_udp_capture(&open_target, netns)
            })
            .await
            {
                NetnsUdpOpenResult::Opened(handle) => {
                    self.disarm_pending_ack_guards_after_reopen(netns, &pod_uids);
                    // The successful backend transition removed all guard jumps.
                    // Disarm the older stable cleanup handle so it cannot later
                    // tear down this new live capture instance.
                    if let Some(guarded) = self.guarded.remove(&netns) {
                        guarded.handle.disarm();
                    }
                    info!(
                        netns_inode = netns,
                        pod_uid = %target.pod_uid,
                        capture_port = self.capture_port,
                        "Opened Ambient per-pod-netns UDP capture producer"
                    );
                    self.active.insert(
                        netns,
                        ActiveUdpCapture {
                            handle,
                            target: target.clone(),
                            source_identity,
                            pod_uids: pod_uids.clone(),
                        },
                    );
                    if let Some(dir) = &self.ready_dir {
                        for uid in &pod_uids {
                            let _ = write_udp_ready_marker(dir, uid);
                        }
                    }
                }
                NetnsUdpOpenResult::Guarded(handle) => {
                    self.disarm_pending_ack_guards_after_reopen(netns, &pod_uids);
                    match self.guarded.entry(netns) {
                        std::collections::hash_map::Entry::Occupied(_) => {
                            // The existing handle already pins the same netns for
                            // cleanup. Keep it and discard the duplicate retry
                            // handle without removing the still-active guard.
                            handle.disarm();
                        }
                        std::collections::hash_map::Entry::Vacant(entry) => {
                            entry.insert(GuardedUdpCapture { handle, pod_uids });
                        }
                    }
                    warn!(
                        netns_inode = netns,
                        pod_uid = %target.pod_uid,
                        "Ambient UDP producer open failed after guard installation; guard retained and retrying"
                    );
                }
                NetnsUdpOpenResult::Failed => {
                    warn!(
                        netns_inode = netns,
                        pod_uid = %target.pod_uid,
                        "Failed to open Ambient per-pod-netns UDP capture producer; will retry"
                    );
                }
            }
        }

        // Reap teardowns that have already finished for netns not reopened this
        // pass, so completed handles for permanently-gone pods don't accumulate.
        // Non-blocking: unfinished teardowns stay retained and are still awaited
        // on a future reopen of that netns (or on shutdown).
        self.pending_teardowns.retain(|_, task| !task.is_finished());

        self.active.len()
    }

    /// Close every producer on graceful shutdown and AWAIT their in-netns rule
    /// teardown (bounded), so the process does not exit while pod netns still hold
    /// this producer's TPROXY/routing rules (codex). The wait is bounded so a pod
    /// netns that has already disappeared (its teardown blocking on `setns`) can't
    /// hang shutdown.
    async fn shutdown_all(&mut self) {
        let mut tasks = tokio::task::JoinSet::new();
        // Preserve the pre-existing shutdown posture for already-closed,
        // unacknowledged producers: leave their fail-closed guards in place.
        // Their pending close tasks are still drained below.
        for (_, pending) in self.pending_ack_guards.drain() {
            pending.handle.disarm();
        }
        for (netns, mut guarded) in self.guarded.drain() {
            // Retained cleanup can spend several seconds in `iptables -w` for
            // each family. Put it under the same bounded JoinSet as active and
            // pending producer teardown so multiple guarded failures cannot
            // serialize unbounded work ahead of the documented shutdown limit.
            tasks.spawn_blocking(move || {
                if !guarded.handle.cleanup() {
                    warn!(
                        netns_inode = netns,
                        "Ambient UDP capture shutdown could not remove a retained fail-closed guard"
                    );
                }
            });
        }
        let ready_dir = self.ready_dir.clone();
        let active_captures: Vec<_> = self
            .active
            .drain()
            .map(|(netns, active)| {
                let close_requested = ready_dir
                    .as_ref()
                    .is_none_or(|dir| request_udp_gate_close(dir, &active.pod_uids));
                if !close_requested {
                    warn!(
                        netns_inode = netns,
                        "Ambient UDP shutdown could not persist its close handshake; retaining the fail-closed guard"
                    );
                }
                (netns, active, close_requested)
            })
            .collect();
        let ack_deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        while active_captures.iter().any(|(_, active, requested)| {
            *requested && !self.udp_not_ready_acknowledged(&active.pod_uids)
        }) && tokio::time::Instant::now() < ack_deadline
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        for (_, active, close_requested) in active_captures {
            let retain_guard =
                !close_requested || !self.udp_not_ready_acknowledged(&active.pod_uids);
            if !retain_guard && let Some(dir) = &self.ready_dir {
                clear_udp_ack_requirement(dir, &active.pod_uids);
            }
            let mut closed = active.handle.close(retain_guard);
            if let Some(handle) = closed.retained_guard_cleanup.take() {
                handle.disarm();
            }
            if let Some(handle) = closed.task {
                tasks.spawn(async move {
                    let _ = handle.await;
                });
            }
        }
        // Also await teardowns already in flight for producers closed but not
        // reopened (registry flap / pod removal between polls), so shutdown does
        // not race ahead of their in-netns rule deletion.
        for (_, task) in self.pending_teardowns.drain() {
            tasks.spawn(async move {
                let _ = task.await;
            });
        }
        if tasks.is_empty() {
            return;
        }
        let drained = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
        if drained.is_err() {
            warn!(
                "Ambient UDP capture: timed out awaiting per-pod-netns rule teardown on shutdown; \
                 some rules may remain until the pod netns is removed"
            );
        }
    }
}

/// Reconciles enrolled pod netns and runs the UDP teardown exactly once per live
/// netns. This is used when Ambient UDP capture is disabled so a pod that was
/// left with stale `FERRUM_MESH_UDP_*` rules by a prior crashed/killed enabled
/// proxy is cleaned without requiring UDP capture to be re-enabled.
pub struct NetnsUdpCleanupManager<B: NetnsUdpCleanupBackend> {
    source: Arc<dyn PodCaptureSource>,
    /// Shared so cleanup commands can run on the blocking pool
    /// ([`run_backend_blocking`]).
    backend: Arc<B>,
    poll_interval: Duration,
    cleaned_netns: HashSet<u64>,
    last_registry_uids: HashSet<String>,
    unresolved_reasons: HashMap<String, String>,
    /// Readiness published by a prior enabled producer. Stale rules may be
    /// removed only after any observed ready marker is retracted and the
    /// node-agent acknowledges that its host-veth gate is closed.
    ready_dir: Option<PathBuf>,
    /// Netns whose previously-observed ready marker was retracted but has not
    /// yet received a closed-gate acknowledgement. This survives reconcile
    /// retries after the marker itself has been removed.
    pending_ack_netns: HashMap<u64, HashSet<String>>,
    last_target_netns_count: usize,
    cleanup_failures_last_pass: usize,
    /// Wall-clock ceiling for the one-shot node preflight. `None` on the
    /// ordinary migration cleanup path, which retries indefinitely.
    deadline: Option<std::time::Instant>,
}

/// Bounded cleanup progress used by the durable UDP placement migration guard.
/// The registry fingerprint is process-local comparison evidence only; pod UIDs
/// are never persisted, logged by the migration controller, or exported as
/// metric labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetnsUdpCleanupProgress {
    pub outstanding: usize,
    pub registry_fingerprint: u64,
    pub failure_reason: Option<super::udp_placement_migration::UdpMigrationFailureReason>,
    pub deadline_elapsed: bool,
}

impl<B: NetnsUdpCleanupBackend> NetnsUdpCleanupManager<B> {
    pub fn new(source: Arc<dyn PodCaptureSource>, backend: B, poll_interval: Duration) -> Self {
        Self {
            source,
            backend: Arc::new(backend),
            poll_interval,
            cleaned_netns: HashSet::new(),
            last_registry_uids: HashSet::new(),
            unresolved_reasons: HashMap::new(),
            ready_dir: None,
            pending_ack_netns: HashMap::new(),
            last_target_netns_count: 0,
            cleanup_failures_last_pass: 0,
            deadline: None,
        }
    }

    pub fn with_ready_dir(mut self, dir: Option<PathBuf>) -> Self {
        self.ready_dir = dir;
        self
    }

    pub fn with_deadline(mut self, deadline: Option<std::time::Instant>) -> Self {
        self.deadline = deadline;
        self
    }

    fn udp_not_ready_acknowledged(&self, pod_uids: &HashSet<String>) -> bool {
        let Some(ready_dir) = &self.ready_dir else {
            return true;
        };
        let Some(registry_dir) = ready_dir.parent() else {
            return false;
        };
        let ack_dir = registry_dir.join(".udp-not-ready");
        pod_uids
            .iter()
            .all(|uid| udp_ready_marker_path(&ack_dir, uid).is_some_and(|path| path.is_file()))
    }

    pub async fn run(mut self, mut shutdown: watch::Receiver<bool>) {
        info!(
            poll_secs = self.poll_interval.as_secs_f64(),
            "Ambient UDP disabled stale-rule cleanup manager started"
        );
        loop {
            self.cleanup_once().await;
            tokio::select! {
                _ = tokio::time::sleep(self.poll_interval) => {}
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    }

    /// Run one exact-name, dual-stack predecessor cleanup pass and return only
    /// bounded progress. A migration supervisor requires two identical complete
    /// passes under one exact node-agent registry publication proof before it
    /// persists completion.
    pub async fn migration_cleanup_once(&mut self) -> NetnsUdpCleanupProgress {
        let targets = match self.source.list_complete_targets() {
            Ok(targets) => targets,
            Err(_) => {
                return NetnsUdpCleanupProgress {
                    outstanding: 1,
                    registry_fingerprint: 0,
                    failure_reason: Some(
                        super::udp_placement_migration::UdpMigrationFailureReason::RegistryNotSynchronized,
                    ),
                    deadline_elapsed: false,
                };
            }
        };
        self.cleanup_targets(targets).await;
        let deadline_elapsed = owned_shell::deadline_elapsed(self.deadline);
        let outstanding = self
            .last_target_netns_count
            .saturating_sub(self.cleaned_netns.len())
            .saturating_add(self.unresolved_reasons.len());
        let failure_reason = if deadline_elapsed {
            None
        } else if !self.unresolved_reasons.is_empty() {
            Some(super::udp_placement_migration::UdpMigrationFailureReason::PodNetnsUnresolved)
        } else if !self.pending_ack_netns.is_empty() {
            Some(
                super::udp_placement_migration::UdpMigrationFailureReason::GateAcknowledgementMissing,
            )
        } else if self.cleanup_failures_last_pass != 0 {
            Some(super::udp_placement_migration::UdpMigrationFailureReason::PodCleanupFailed)
        } else {
            None
        };
        let mut uids: Vec<&str> = self.last_registry_uids.iter().map(String::as_str).collect();
        uids.sort_unstable();
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        use std::hash::{Hash, Hasher};
        uids.hash(&mut hasher);
        NetnsUdpCleanupProgress {
            outstanding,
            registry_fingerprint: hasher.finish(),
            failure_reason,
            deadline_elapsed,
        }
    }

    async fn cleanup_once(&mut self) -> usize {
        let targets = self.source.list_targets();
        self.cleanup_targets(targets).await
    }

    async fn cleanup_targets(&mut self, targets: Vec<PodCaptureTarget>) -> usize {
        let registry_uids: HashSet<String> = targets.iter().map(|t| t.pod_uid.clone()).collect();
        if registry_uids != self.last_registry_uids {
            info!(
                target_count = registry_uids.len(),
                pod_uids = ?registry_uids,
                "Ambient UDP disabled cleanup registry changed"
            );
            self.last_registry_uids = registry_uids.clone();
        }

        let mut desired: HashMap<u64, (PodCaptureTarget, HashSet<String>)> = HashMap::new();
        let mut unresolved_uids = HashSet::new();
        for target in &targets {
            if owned_shell::deadline_elapsed(self.deadline) {
                return 0;
            }
            match self.backend.netns_key_until(target, self.deadline) {
                NetnsUdpKeyOutcome::Resolved(netns) => {
                    if self.unresolved_reasons.remove(&target.pod_uid).is_some() {
                        info!(
                            pod_uid = %target.pod_uid,
                            cgroup = %target.cgroup_path,
                            netns_inode = netns,
                            "Ambient UDP disabled cleanup: pod netns resolved after retry"
                        );
                    }
                    let entry = desired
                        .entry(netns)
                        .or_insert_with(|| (target.clone(), HashSet::new()));
                    entry.1.insert(target.pod_uid.clone());
                }
                NetnsUdpKeyOutcome::Unresolved(error) => {
                    unresolved_uids.insert(target.pod_uid.clone());
                    let previous = self
                        .unresolved_reasons
                        .insert(target.pod_uid.clone(), error.clone());
                    if previous.as_deref() == Some(error.as_str()) {
                        debug!(
                            pod_uid = %target.pod_uid,
                            cgroup = %target.cgroup_path,
                            %error,
                            "Ambient UDP disabled cleanup: pod netns still not resolvable; will retry"
                        );
                    } else {
                        warn!(
                            pod_uid = %target.pod_uid,
                            cgroup = %target.cgroup_path,
                            %error,
                            "Ambient UDP disabled cleanup: pod netns not resolvable; will retry"
                        );
                    }
                }
                NetnsUdpKeyOutcome::DeadlineElapsed => {
                    return 0;
                }
            }
        }
        self.unresolved_reasons
            .retain(|uid, _| unresolved_uids.contains(uid));

        let desired_netns: HashSet<u64> = desired.keys().copied().collect();
        self.last_target_netns_count = desired_netns.len();
        self.cleanup_failures_last_pass = 0;
        self.cleaned_netns
            .retain(|netns| desired_netns.contains(netns));
        // A transient cgroup/PID lookup miss omits the netns from `desired` but
        // must not erase an already-started readiness handshake. Retain it while
        // any owning UID is still in the registry; otherwise a later successful
        // lookup would see no marker and could clean rules without an ack.
        self.pending_ack_netns
            .retain(|_, pod_uids| pod_uids.iter().any(|uid| registry_uids.contains(uid)));

        // Retract every stale producer marker before deleting any rules. A
        // marker observed here may have left the node-agent's BPF ready bit
        // open across a rollout, so wait for the corresponding closed-gate ack
        // against one shared deadline. Targets with no marker never advertised
        // a live producer and need no handshake.
        let mut candidates = Vec::new();
        for (netns, (target, pod_uids)) in desired {
            if self.cleaned_netns.contains(&netns) {
                continue;
            }
            let mut requires_ack = self.pending_ack_netns.contains_key(&netns);
            let mut marker_exists = false;
            if let Some(dir) = &self.ready_dir {
                for uid in &pod_uids {
                    marker_exists |=
                        udp_ready_marker_path(dir, uid).is_some_and(|marker| marker.is_file());
                    requires_ack |= udp_ack_requirement_exists(dir, uid);
                }
            }
            requires_ack |= marker_exists;
            // A ready marker is the request edge: persist the requirement and
            // invalidate any stale ack before retracting readiness. If that
            // ordering cannot be completed, this pass is never allowed to trust
            // an old ack or remove the retained guard.
            let handshake_valid = !marker_exists
                || self
                    .ready_dir
                    .as_ref()
                    .is_some_and(|dir| request_udp_gate_close(dir, &pod_uids));
            if requires_ack {
                self.pending_ack_netns.insert(netns, pod_uids.clone());
            }
            candidates.push((netns, target, pod_uids, requires_ack, handshake_valid));
        }
        if candidates
            .iter()
            .any(|candidate| candidate.3 && candidate.4)
        {
            let ack_budget = owned_shell::remaining(self.deadline)
                .unwrap_or(Duration::from_secs(1))
                .min(Duration::from_secs(1));
            let ack_deadline = tokio::time::Instant::now() + ack_budget;
            while candidates
                .iter()
                .any(|(_, _, pod_uids, requires_ack, valid)| {
                    *requires_ack && *valid && !self.udp_not_ready_acknowledged(pod_uids)
                })
                && tokio::time::Instant::now() < ack_deadline
                && !owned_shell::deadline_elapsed(self.deadline)
            {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }

        let mut cleaned = 0;
        for (netns, target, pod_uids, requires_ack, handshake_valid) in candidates {
            if owned_shell::deadline_elapsed(self.deadline) {
                break;
            }
            if !handshake_valid || (requires_ack && !self.udp_not_ready_acknowledged(&pod_uids)) {
                warn!(
                    netns_inode = netns,
                    pod_uid = %target.pod_uid,
                    "Ambient UDP disabled cleanup was not acknowledged by the node-agent; preserving stale fail-closed rules and retrying"
                );
                continue;
            }
            self.pending_ack_netns.remove(&netns);
            if let Some(dir) = &self.ready_dir {
                clear_udp_ack_requirement(dir, &pod_uids);
            }
            let cleanup_target = target.clone();
            let deadline = self.deadline;
            match run_backend_blocking(
                &self.backend,
                NetnsUdpCleanupCommandOutcome::Failed,
                move |backend| backend.cleanup_udp_capture_until(&cleanup_target, netns, deadline),
            )
            .await
            {
                NetnsUdpCleanupCommandOutcome::Succeeded => {
                    self.cleaned_netns.insert(netns);
                    cleaned += 1;
                    info!(
                        netns_inode = netns,
                        pod_uid = %target.pod_uid,
                        "Ambient UDP disabled cleanup: stale pod-netns UDP rules removed"
                    );
                }
                NetnsUdpCleanupCommandOutcome::DeadlineElapsed => break,
                NetnsUdpCleanupCommandOutcome::Failed => {
                    self.cleanup_failures_last_pass += 1;
                    warn!(
                        netns_inode = netns,
                        pod_uid = %target.pod_uid,
                        "Ambient UDP disabled cleanup failed; will retry"
                    );
                }
            }
        }
        cleaned
    }
}

/// Preflight the external tools the Ambient UDP producer needs — a shell plus
/// `ip` + `iptables` (and `ip6tables` when IPv6 UDP capture is REQUIRED) — before
/// starting the manager. The producer runs `sh -c` scripts that call
/// `ip`/`iptables`/`ip6tables` inside each pod netns; a distroless runtime image
/// ships none of them, so without this check every pod's `open_udp_capture` would
/// fail `NotFound`, return `None`, and the manager would retry forever with
/// nothing captured (codex). Fail startup with a clear, actionable message
/// instead. `require_ip6tables` mirrors the per-pod script's FATAL `ip6tables`
/// preflight (`CaptureConfig::udp_ipv6_capture_required`): with
/// `FERRUM_MESH_IP6TABLES_ENABLED=required` + IPv6 UDP CIDRs, an image missing
/// `ip6tables` would otherwise pass startup and then fail every per-pod setup
/// forever — the exact failure mode this check exists to prevent (codex).
/// Non-`cfg`-gated so the `cfg!(target_os = "linux")` runtime gate at the call
/// site compiles on every platform; it only runs on Linux.
pub fn preflight_capture_tools(require_ip6tables: bool) -> Result<(), String> {
    match preflight_capture_tools_until(require_ip6tables, None) {
        Ok(()) => Ok(()),
        Err(OwnedShellError::Io(e)) => Err(format!(
            "Ambient UDP capture is enabled but `sh` is not available in the runtime image \
             (the producer runs in-netns `sh -c` scripts that call `ip`/`iptables`): {e}. Use a \
             runtime image that ships a shell + iproute2 + iptables, or unset \
             FERRUM_MESH_CAPTURE_UDP_ENABLED."
        )),
        Err(OwnedShellError::Failed { .. }) => {
            let tools = if require_ip6tables {
                "`ip`, `iptables` with the mangle table, and `ip6tables` with the mangle table \
                 (IPv6 UDP capture is set to `required`)"
            } else {
                "`ip` and/or `iptables` with the mangle table"
            };
            Err(format!(
                "Ambient UDP capture is enabled but {tools} are not available in the runtime image; \
                 the per-pod-netns producer needs them to install UDP TPROXY rules. Use a runtime \
                 image that ships iproute2 + iptables (the distroless default lacks them), or unset \
                 FERRUM_MESH_CAPTURE_UDP_ENABLED."
            ))
        }
        Err(error) => Err(format!(
            "Ambient UDP capture tool probe failed: {}",
            error
                .deadline_operator_reason()
                .unwrap_or("unexpected tool probe failure")
        )),
    }
}

/// Same tool probe as [`preflight_capture_tools`], bounded by the one-shot
/// preflight's wall-clock deadline when supplied.
///
/// Returns the typed [`OwnedShellError`] so callers can distinguish a reaped
/// deadline from one whose owned descendants could not be proven terminated
/// without classifying formatted strings.
pub fn preflight_capture_tools_until(
    require_ip6tables: bool,
    deadline: Option<std::time::Instant>,
) -> Result<(), OwnedShellError> {
    owned_shell::run_sh_c(&preflight_capture_tools_probe(require_ip6tables), deadline)
}

fn preflight_capture_tools_probe(require_ip6tables: bool) -> String {
    let wait = crate::capture::XTABLES_LOCK_WAIT_SECONDS;
    let mut probe = format!(
        "command -v ip >/dev/null 2>&1 && command -v iptables >/dev/null 2>&1 && \
         iptables -t mangle -w {wait} -L >/dev/null 2>&1"
    );
    if require_ip6tables {
        probe.push_str(&format!(
            " && command -v ip6tables >/dev/null 2>&1 && \
             ip6tables -t mangle -w {wait} -L >/dev/null 2>&1"
        ));
    }
    probe
}

/// Production backend: resolves each pod's netns from its cgroup, installs the
/// UDP TPROXY rules + binds the transparent capture socket INSIDE that netns, and
/// runs the shared capture loop with a pod-netns reply-socket factory.
pub struct ProxyNetnsUdpBackend {
    state: Arc<super::ProxyState>,
    capture_config: crate::capture::CaptureConfig,
    capture_port: u16,
    session_limiter: Arc<super::mesh_udp_capture::MeshUdpSessionLimiter>,
    cleanup_interval_seconds: u64,
    recvmmsg_batch_size: usize,
    session_shard_amount: usize,
}

impl ProxyNetnsUdpBackend {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        state: Arc<super::ProxyState>,
        capture_config: crate::capture::CaptureConfig,
        capture_port: u16,
        max_sessions: usize,
        cleanup_interval_seconds: u64,
        recvmmsg_batch_size: usize,
        session_shard_amount: usize,
    ) -> Self {
        Self {
            state,
            capture_config,
            capture_port,
            session_limiter: Arc::new(super::mesh_udp_capture::MeshUdpSessionLimiter::new(
                max_sessions,
            )),
            cleanup_interval_seconds,
            recvmmsg_batch_size,
            session_shard_amount,
        }
    }
}

/// Production disabled-mode cleanup backend: resolve each enrolled pod netns and
/// run the exact Ferrum UDP teardown there. No sockets are opened and no setup
/// rules are installed.
pub struct ProxyNetnsUdpCleanupBackend {
    include_v6: bool,
    /// Where TARGET pids are resolved from. `None` is this process's own
    /// `/proc`, which is what the mesh data plane's cleanup phase always uses.
    ///
    /// The one-shot Ambient UDP node preflight sets it to a read-only mount of
    /// the HOST's procfs (issue #3809). That is what lets the preflight run as
    /// an init container in the ambient pod without pod-scoped `hostPID`, which
    /// Kubernetes would otherwise hand to the long-running proxy container for
    /// its whole lifetime. It never affects `/proc/self/ns/net`: the caller's
    /// own namespace identity and the `setns` save/restore handle both stay on
    /// this container's own procfs.
    target_proc_root: Option<PathBuf>,
}

impl ProxyNetnsUdpCleanupBackend {
    pub fn new(include_v6: bool) -> Self {
        Self {
            include_v6,
            target_proc_root: None,
        }
    }

    /// Resolve TARGET pids through `root` instead of this process's own `/proc`.
    pub fn with_target_proc_root(mut self, root: Option<PathBuf>) -> Self {
        self.target_proc_root = root;
        self
    }

    #[cfg(target_os = "linux")]
    fn proc_root(&self) -> &Path {
        self.target_proc_root
            .as_deref()
            .unwrap_or_else(|| Path::new(super::netns_capture::DEFAULT_PROC_ROOT))
    }
}

#[cfg(target_os = "linux")]
impl NetnsUdpCleanupBackend for ProxyNetnsUdpCleanupBackend {
    fn netns_key(&self, target: &PodCaptureTarget) -> Result<u64, String> {
        match self.netns_key_until(target, None) {
            NetnsUdpKeyOutcome::Resolved(key) => Ok(key),
            NetnsUdpKeyOutcome::Unresolved(error) => Err(error),
            NetnsUdpKeyOutcome::DeadlineElapsed => {
                Err("procfs scan exceeded the Ambient UDP preflight deadline".to_string())
            }
        }
    }

    fn netns_key_until(
        &self,
        target: &PodCaptureTarget,
        deadline: Option<std::time::Instant>,
    ) -> NetnsUdpKeyOutcome {
        if owned_shell::deadline_elapsed(deadline) {
            return NetnsUdpKeyOutcome::DeadlineElapsed;
        }
        match super::netns_capture::netns_inode_for_cgroup_at_until(
            self.proc_root(),
            &target.cgroup_path,
            deadline,
        ) {
            Ok(inode) => NetnsUdpKeyOutcome::Resolved(inode),
            Err(error) if super::netns_capture::is_proc_scan_deadline(&error) => {
                NetnsUdpKeyOutcome::DeadlineElapsed
            }
            Err(error) => NetnsUdpKeyOutcome::Unresolved(error.to_string()),
        }
    }

    fn cleanup_udp_capture(&self, target: &PodCaptureTarget, expected_netns: u64) -> bool {
        matches!(
            self.cleanup_udp_capture_until(target, expected_netns, None),
            NetnsUdpCleanupCommandOutcome::Succeeded
        )
    }

    fn cleanup_udp_capture_until(
        &self,
        target: &PodCaptureTarget,
        expected_netns: u64,
        deadline: Option<std::time::Instant>,
    ) -> NetnsUdpCleanupCommandOutcome {
        if owned_shell::deadline_elapsed(deadline) {
            return NetnsUdpCleanupCommandOutcome::DeadlineElapsed;
        }
        let netns = match super::netns_capture::open_pod_netns_handle_at_until(
            self.proc_root(),
            &target.cgroup_path,
            deadline,
        ) {
            Ok(file) => file,
            Err(error) if super::netns_capture::is_proc_scan_deadline(&error) => {
                return NetnsUdpCleanupCommandOutcome::DeadlineElapsed;
            }
            Err(error) => {
                warn!(
                    pod_uid = %target.pod_uid,
                    cgroup = %target.cgroup_path,
                    %error,
                    "Ambient UDP disabled cleanup: could not open pod netns handle"
                );
                return NetnsUdpCleanupCommandOutcome::Failed;
            }
        };
        let opened_netns = match netns
            .metadata()
            .map(|m| std::os::unix::fs::MetadataExt::ino(&m))
        {
            Ok(inode) => inode,
            Err(error) => {
                warn!(
                    pod_uid = %target.pod_uid,
                    cgroup = %target.cgroup_path,
                    %error,
                    "Ambient UDP disabled cleanup: could not read opened pod netns identity"
                );
                return NetnsUdpCleanupCommandOutcome::Failed;
            }
        };
        if opened_netns != expected_netns {
            warn!(
                pod_uid = %target.pod_uid,
                cgroup = %target.cgroup_path,
                reconciled_netns_inode = expected_netns,
                opened_netns_inode = opened_netns,
                "Ambient UDP disabled cleanup: pod netns changed between reconcile and cleanup"
            );
            return NetnsUdpCleanupCommandOutcome::Failed;
        }
        match super::netns_capture::host_netns_inode() {
            Ok(host_ino) if opened_netns == host_ino => {
                warn!(
                    pod_uid = %target.pod_uid,
                    cgroup = %target.cgroup_path,
                    netns_inode = opened_netns,
                    "Ambient UDP disabled cleanup: target resolves to the host/proxy netns; \
                     refusing to run pod UDP teardown in the node namespace"
                );
                return NetnsUdpCleanupCommandOutcome::Failed;
            }
            Ok(_) => {}
            Err(error) => {
                warn!(
                    pod_uid = %target.pod_uid,
                    cgroup = %target.cgroup_path,
                    %error,
                    "Ambient UDP disabled cleanup: could not compare pod vs host netns identity"
                );
                return NetnsUdpCleanupCommandOutcome::Failed;
            }
        }

        let teardown_script = crate::capture::IptablesPlan::udp_teardown_script(self.include_v6);
        match super::netns_capture::run_in_netns(&netns, move || {
            run_shell_script_until(&teardown_script, deadline)
        }) {
            Ok(()) => NetnsUdpCleanupCommandOutcome::Succeeded,
            Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {
                NetnsUdpCleanupCommandOutcome::DeadlineElapsed
            }
            Err(error) => {
                warn!(
                    pod_uid = %target.pod_uid,
                    netns_inode = opened_netns,
                    %error,
                    "Ambient UDP disabled cleanup: pod-netns UDP teardown failed"
                );
                NetnsUdpCleanupCommandOutcome::Failed
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
impl NetnsUdpCleanupBackend for ProxyNetnsUdpCleanupBackend {
    fn netns_key(&self, _target: &PodCaptureTarget) -> Result<u64, String> {
        match self.netns_key_until(_target, None) {
            NetnsUdpKeyOutcome::Resolved(key) => Ok(key),
            NetnsUdpKeyOutcome::Unresolved(error) => Err(error),
            NetnsUdpKeyOutcome::DeadlineElapsed => {
                Err("procfs scan exceeded the Ambient UDP preflight deadline".to_string())
            }
        }
    }

    fn netns_key_until(
        &self,
        _target: &PodCaptureTarget,
        deadline: Option<std::time::Instant>,
    ) -> NetnsUdpKeyOutcome {
        let _ = (self.include_v6, self.target_proc_root.as_deref());
        if owned_shell::deadline_elapsed(deadline) {
            NetnsUdpKeyOutcome::DeadlineElapsed
        } else {
            NetnsUdpKeyOutcome::Unresolved("Ambient UDP disabled cleanup is Linux-only".to_string())
        }
    }

    fn cleanup_udp_capture(&self, _target: &PodCaptureTarget, _expected_netns: u64) -> bool {
        let _ = self.include_v6;
        false
    }

    fn cleanup_udp_capture_until(
        &self,
        _target: &PodCaptureTarget,
        _expected_netns: u64,
        deadline: Option<std::time::Instant>,
    ) -> NetnsUdpCleanupCommandOutcome {
        let _ = self.include_v6;
        if owned_shell::deadline_elapsed(deadline) {
            NetnsUdpCleanupCommandOutcome::DeadlineElapsed
        } else {
            NetnsUdpCleanupCommandOutcome::Failed
        }
    }
}

#[cfg(target_os = "linux")]
impl NetnsUdpBackend for ProxyNetnsUdpBackend {
    fn netns_key(&self, target: &PodCaptureTarget) -> Result<u64, String> {
        super::netns_capture::netns_inode_for_cgroup(&target.cgroup_path).map_err(|e| e.to_string())
    }

    fn prepare_udp_capture_guard(
        &self,
        target: &PodCaptureTarget,
        expected_netns: u64,
    ) -> NetnsUdpGuardResult {
        use crate::capture::{Ip6TablesMode, IptablesPlan};

        let setup_script = match IptablesPlan::udp_setup_script(&self.capture_config) {
            Ok(script) => script,
            Err(error) => {
                warn!(
                    error = %crate::startup::sanitize_startup_cause(error, &[]),
                    "Ambient UDP producer replacement: invalid capture configuration"
                );
                return NetnsUdpGuardResult::Failed;
            }
        };
        if setup_script.is_empty() {
            return NetnsUdpGuardResult::Failed;
        }
        let include_v6 = self.capture_config.ip6tables_mode != Ip6TablesMode::Disabled;
        let teardown_script = IptablesPlan::udp_teardown_script(include_v6);
        let guard_script = IptablesPlan::udp_fail_closed_script(&self.capture_config);
        let guard_teardown_script = IptablesPlan::udp_fail_closed_teardown_script();
        let capture_output_release_script = IptablesPlan::udp_capture_output_release_script();

        let netns = match super::netns_capture::open_pod_netns_handle(&target.cgroup_path) {
            Ok(file) => Arc::new(file),
            Err(error) => {
                warn!(
                    pod_uid = %target.pod_uid,
                    cgroup = %target.cgroup_path,
                    %error,
                    "Ambient UDP producer replacement: could not open pod netns before guarding"
                );
                return NetnsUdpGuardResult::Failed;
            }
        };
        let opened_netns = match netns
            .metadata()
            .map(|m| std::os::unix::fs::MetadataExt::ino(&m))
        {
            Ok(inode) => inode,
            Err(error) => {
                warn!(
                    pod_uid = %target.pod_uid,
                    %error,
                    "Ambient UDP producer replacement: could not validate pod netns before guarding"
                );
                return NetnsUdpGuardResult::Failed;
            }
        };
        if opened_netns != expected_netns {
            warn!(
                pod_uid = %target.pod_uid,
                reconciled_netns_inode = expected_netns,
                opened_netns_inode = opened_netns,
                "Ambient UDP producer replacement: pod netns changed before guard installation"
            );
            return NetnsUdpGuardResult::Failed;
        }
        match super::netns_capture::host_netns_inode() {
            Ok(host_ino) if opened_netns == host_ino => {
                warn!(
                    pod_uid = %target.pod_uid,
                    netns_inode = opened_netns,
                    "Ambient UDP producer replacement: refusing to guard the host/proxy netns"
                );
                return NetnsUdpGuardResult::Failed;
            }
            Ok(_) => {}
            Err(error) => {
                warn!(
                    pod_uid = %target.pod_uid,
                    %error,
                    "Ambient UDP producer replacement: could not compare pod and host netns"
                );
                return NetnsUdpGuardResult::Failed;
            }
        }

        let retained_guard = {
            let cleanup_netns = netns.clone();
            let cleanup_pod_uid = target.pod_uid.clone();
            let recovery_netns = netns.clone();
            let recovery_pod_uid = target.pod_uid.clone();
            let recovery_guard_teardown = guard_teardown_script.clone();
            RetainedUdpGuard::with_active_recovery(
                Box::new(move || {
                    let capture_release = capture_output_release_script.clone();
                    if let Err(error) =
                        super::netns_capture::run_in_netns(cleanup_netns.as_ref(), move || {
                            run_shell_script(&capture_release)
                        })
                    {
                        warn!(
                            pod_uid = %cleanup_pod_uid,
                            %error,
                            "Ambient UDP producer replacement: capture cleanup failed with guard retained"
                        );
                        return false;
                    }
                    let strict_release = guard_teardown_script.clone();
                    if let Err(error) =
                        super::netns_capture::run_in_netns(cleanup_netns.as_ref(), move || {
                            run_shell_script(&strict_release)
                        })
                    {
                        warn!(
                            pod_uid = %cleanup_pod_uid,
                            %error,
                            "Ambient UDP producer replacement: guard cleanup failed; will retry"
                        );
                        return false;
                    }
                    let cleanup = teardown_script.clone();
                    let _ = super::netns_capture::run_in_netns(cleanup_netns.as_ref(), move || {
                        run_shell_script(&cleanup)
                    });
                    true
                }),
                Box::new(move || {
                    let strict_release = recovery_guard_teardown.clone();
                    if let Err(error) =
                        super::netns_capture::run_in_netns(recovery_netns.as_ref(), move || {
                            run_shell_script(&strict_release)
                        })
                    {
                        warn!(
                            pod_uid = %recovery_pod_uid,
                            %error,
                            "Ambient UDP producer replacement: could not release reverted-identity guard"
                        );
                        return false;
                    }
                    true
                }),
            )
        };
        let guard_result = super::netns_capture::run_in_netns(netns.as_ref(), move || {
            run_shell_script(&guard_script)
        });
        match guard_result {
            Ok(()) => NetnsUdpGuardResult::Installed(retained_guard),
            Err(error) => {
                warn!(
                    pod_uid = %target.pod_uid,
                    %error,
                    "Ambient UDP producer replacement: fail-closed guard could not be verified; retaining old producer"
                );
                NetnsUdpGuardResult::Unverified(retained_guard)
            }
        }
    }

    fn open_udp_capture(
        &self,
        target: &PodCaptureTarget,
        expected_netns: u64,
    ) -> NetnsUdpOpenResult {
        use crate::capture::{Ip6TablesMode, IptablesPlan};

        // The UDP-only setup + teardown scripts for THIS pod netns. `host_netns`
        // is never set here (the producer runs against the pod netns), but the
        // scripts still fail closed if UDP capture is somehow disabled.
        let setup_script = match IptablesPlan::udp_setup_script(&self.capture_config) {
            Ok(script) => script,
            Err(error) => {
                warn!(
                    error = %crate::startup::sanitize_startup_cause(error, &[]),
                    "Ambient UDP producer: invalid capture configuration; not opening"
                );
                return NetnsUdpOpenResult::Failed;
            }
        };
        if setup_script.is_empty() {
            warn!(
                pod_uid = %target.pod_uid,
                "Ambient UDP producer: empty UDP setup script (capture disabled?); not opening"
            );
            return NetnsUdpOpenResult::Failed;
        }
        let include_v6 = self.capture_config.ip6tables_mode != Ip6TablesMode::Disabled;
        let teardown_script = IptablesPlan::udp_teardown_script(include_v6);
        let capture_teardown_script = IptablesPlan::udp_capture_rules_teardown_script(include_v6);
        let fail_closed_script = IptablesPlan::udp_fail_closed_script(&self.capture_config);
        let fail_closed_on_stop = fail_closed_script.clone();
        let fail_closed_teardown_script = IptablesPlan::udp_fail_closed_teardown_script();
        let capture_output_release_script = IptablesPlan::udp_capture_output_release_script();

        // Stable netns handle for the whole capture lifetime (survives PID exit).
        let netns = match super::netns_capture::open_pod_netns_handle(&target.cgroup_path) {
            Ok(file) => Arc::new(file),
            Err(error) => {
                warn!(
                    pod_uid = %target.pod_uid,
                    cgroup = %target.cgroup_path,
                    %error,
                    "Ambient UDP producer: could not open pod netns handle"
                );
                return NetnsUdpOpenResult::Failed;
            }
        };

        let opened_netns = match netns
            .metadata()
            .map(|m| std::os::unix::fs::MetadataExt::ino(&m))
        {
            Ok(inode) => inode,
            Err(error) => {
                warn!(
                    pod_uid = %target.pod_uid,
                    cgroup = %target.cgroup_path,
                    %error,
                    "Ambient UDP producer: could not read opened pod netns identity; \
                     refusing to install pod UDP rules (fail closed)"
                );
                return NetnsUdpOpenResult::Failed;
            }
        };
        if opened_netns != expected_netns {
            warn!(
                pod_uid = %target.pod_uid,
                cgroup = %target.cgroup_path,
                reconciled_netns_inode = expected_netns,
                opened_netns_inode = opened_netns,
                "Ambient UDP producer: pod netns changed between reconcile and open; \
                 refusing to install rules under a stale key"
            );
            return NetnsUdpOpenResult::Failed;
        }

        // Refuse to run pod UDP setup INSIDE the host/proxy network namespace.
        // A registry entry can resolve to the host netns for a mesh-labeled
        // `hostNetwork` workload, or a stale/manual entry whose cgroup points at
        // a host-netns process. Running the setup there would install the
        // TPROXY/OUTPUT rules in the NODE namespace and divert host UDP into a
        // pod capture socket. Compare the identity of the netns we are about to
        // `setns` into (the inode of the opened `/proc/<pid>/ns/net` handle)
        // against our own (host) netns inode; skip when they match. Fail closed:
        // if either inode cannot be read we cannot prove the target is not the
        // host netns, so we do NOT install rules.
        match super::netns_capture::host_netns_inode() {
            Ok(host_ino) => {
                if opened_netns == host_ino {
                    warn!(
                        pod_uid = %target.pod_uid,
                        cgroup = %target.cgroup_path,
                        netns_inode = opened_netns,
                        "Ambient UDP producer: target resolves to the host/proxy netns \
                         (hostNetwork or stale entry); refusing to install pod UDP rules \
                         in the node namespace"
                    );
                    return NetnsUdpOpenResult::Failed;
                }
            }
            Err(error) => {
                warn!(
                    pod_uid = %target.pod_uid,
                    cgroup = %target.cgroup_path,
                    %error,
                    "Ambient UDP producer: could not compare pod vs host netns identity; \
                     refusing to install pod UDP rules (fail closed)"
                );
                return NetnsUdpOpenResult::Failed;
            }
        }

        // Transfer this stable-netns teardown owner to the manager on any error
        // after guard installation is attempted. This closes the lifecycle hole
        // where a registry entry could disappear before a retry created an active
        // producer handle, leaving the retained OUTPUT guard orphaned.
        let retained_guard = {
            let netns = netns.clone();
            let pod_uid = target.pod_uid.clone();
            let teardown_script = teardown_script.clone();
            let guard_teardown_script = fail_closed_teardown_script.clone();
            let capture_output_release_script = capture_output_release_script.clone();
            RetainedUdpGuard::new(Box::new(move || {
                // Detach any partially installed normal capture path while the
                // fail-closed guard still protects selected egress. Otherwise a
                // successful guard release followed by a hidden normal-teardown
                // failure could leave a socketless TPROXY jump black-holing UDP.
                let capture_release = capture_output_release_script.clone();
                if let Err(error) = super::netns_capture::run_in_netns(netns.as_ref(), move || {
                    run_shell_script(&capture_release)
                }) {
                    warn!(
                        pod_uid = %pod_uid,
                        %error,
                        "Ambient UDP producer: retained partial-capture cleanup failed; will retry with guard active"
                    );
                    return false;
                }

                let strict_release = guard_teardown_script.clone();
                if let Err(error) = super::netns_capture::run_in_netns(netns.as_ref(), move || {
                    run_shell_script(&strict_release)
                }) {
                    warn!(
                        pod_uid = %pod_uid,
                        %error,
                        "Ambient UDP producer: retained fail-closed guard cleanup failed; will retry"
                    );
                    return false;
                }

                // Once every guard jump is provably gone, the remaining normal
                // capture teardown is safe to keep best-effort and cannot leave
                // selected workload egress black-holed.
                let cleanup = teardown_script.clone();
                let _ = super::netns_capture::run_in_netns(netns.as_ref(), move || {
                    run_shell_script(&cleanup)
                });
                true
            }))
        };

        // Best-effort in-netns teardown of the normal capture rules only. It
        // leaves the pre-bind fail-closed guard in place, so a retry after a
        // bind/adoption/setup failure never reopens egress, and a verified
        // replacement guard that coexists with this producer while its task
        // shuts down survives: guard ownership lives in the manager until the
        // replacement socket and rules are ready. `Fn` (clones its captures per
        // call) so it can be borrowed on the error paths AND moved into the
        // loop's cleanup task.
        let teardown_capture_rules = {
            let netns = netns.clone();
            let capture_teardown_script = capture_teardown_script.clone();
            move || {
                let netns = netns.clone();
                let capture_teardown_script = capture_teardown_script.clone();
                let _ = super::netns_capture::run_in_netns(netns.as_ref(), move || {
                    run_shell_script(&capture_teardown_script)
                });
            }
        };

        // Install a scope-exact DROP guard first, then reap/rebuild the normal
        // capture state and bind the socket — all inside the pod netns on one
        // `setns`-bound thread. The guard uses independent alternating chains, so
        // neither stale-state cleanup nor a retry flushes the active guard. It is
        // removed only after the socket is adopted below and the complete TPROXY
        // ruleset is live.
        let bind_addr = std::net::SocketAddr::new(
            std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            self.capture_port,
        );
        let setup_for_thread = setup_script;
        let teardown_pre = capture_teardown_script.clone();
        let fail_closed_for_thread = fail_closed_script.clone();
        let bind_result = super::netns_capture::run_in_netns(netns.as_ref(), move || {
            // Guard before touching stale state or attempting the unprivileged
            // bind. A workload that pre-bound the port can no longer win a
            // capture-bypass window between cleanup and bind failure.
            run_shell_script(&fail_closed_for_thread)?;
            // Reap only normal capture state; the dedicated guard stays live.
            let _ = run_shell_script(&teardown_pre);
            let (socket, bound_addr, v4_origdst, v6_origdst) =
                super::mesh_udp_capture::bind_mesh_udp_capture_socket(bind_addr)
                    .map_err(|error| std::io::Error::other(error.to_string()))?;
            if let Err(error) = run_shell_script(&setup_for_thread) {
                let _ = run_shell_script(&teardown_pre);
                return Err(error);
            }
            Ok((socket, bound_addr, v4_origdst, v6_origdst))
        });
        let (std_socket, bound_addr, v4_origdst, v6_origdst) = match bind_result {
            Ok(result) => result,
            Err(error) => {
                warn!(
                    pod_uid = %target.pod_uid,
                    %error,
                    "Ambient UDP producer: in-netns guard / socket bind / rule install failed; fail-closed guard retained when installed"
                );
                return NetnsUdpOpenResult::Guarded(retained_guard);
            }
        };

        let frontend_socket = match tokio::net::UdpSocket::from_std(std_socket) {
            Ok(socket) => socket,
            Err(error) => {
                warn!(
                    pod_uid = %target.pod_uid,
                    %error,
                    "Ambient UDP producer: could not adopt in-netns capture socket; retaining fail-closed guard"
                );
                teardown_capture_rules();
                return NetnsUdpOpenResult::Guarded(retained_guard);
            }
        };

        // The Tokio socket now owns the bound descriptor and the complete live
        // capture rules are installed. Remove the temporary guard so traffic
        // switches directly from fail-closed DROP to TPROXY capture. If setns or
        // guard cleanup fails, keep the guard and remove normal capture state;
        // the next reconcile retries without a plaintext bypass.
        let guard_teardown = {
            let script = fail_closed_teardown_script;
            super::netns_capture::run_in_netns(netns.as_ref(), move || run_shell_script(&script))
        };
        if let Err(error) = guard_teardown {
            warn!(
                pod_uid = %target.pod_uid,
                %error,
                "Ambient UDP producer: could not remove pre-bind fail-closed guard; restoring guard before abandoning live capture"
            );
            // Guard release can be partially successful (for example v4 jumps
            // removed before a v6 xtables resource error). Reinstall and verify
            // the scope-exact guard before removing live rules. If restoration
            // itself fails, preserve the normal TPROXY rules until the next
            // reconcile rather than creating a plaintext path; dropping the
            // bound socket then remains fail-closed (socketless local delivery).
            let restore_script = fail_closed_script;
            let restored = super::netns_capture::run_in_netns(netns.as_ref(), move || {
                run_shell_script(&restore_script)
            });
            if restored.is_ok() {
                teardown_capture_rules();
            } else if let Err(restore_error) = restored {
                warn!(
                    pod_uid = %target.pod_uid,
                    error = %restore_error,
                    "Ambient UDP producer: could not restore fail-closed guard after partial release; preserving live capture rules until retry"
                );
            }
            return NetnsUdpOpenResult::Guarded(retained_guard);
        }

        let reply_socket_factory: Arc<dyn super::mesh_udp_capture::ReplySocketFactory> = Arc::new(
            super::mesh_udp_capture::PodNetnsReplySocketFactory::new(netns.clone()),
        );
        let runtime = super::mesh_udp_capture::MeshUdpCaptureRuntime {
            state: self.state.clone(),
            cleanup_interval_seconds: self.cleanup_interval_seconds,
            recvmmsg_batch_size: self.recvmmsg_batch_size,
            session_shard_amount: self.session_shard_amount,
            session_limiter: self.session_limiter.clone(),
            // Fixed for this producer's whole lifetime: the socket lives inside
            // ONE pod netns, so every datagram it receives is that pod's.
            source_identity: super::mesh_udp_capture::CapturedSourceEvidence::Fixed(
                target.source_identity.clone().map(Arc::new),
            ),
            reply_socket_factory,
        };

        let (stop_tx, stop_rx) = watch::channel(false);
        let (retain_guard_tx, retain_guard_rx) = watch::channel(false);
        let pod_uid = target.pod_uid.clone();
        info!(
            pod_uid = %pod_uid,
            bound = %bound_addr,
            v4_origdst,
            v6_origdst,
            "Ambient UDP producer: per-pod-netns capture socket bound and rules installed"
        );
        // Keep the supervising task's handle so graceful shutdown can await its
        // in-netns teardown (codex): the task runs the capture loop until stopped,
        // then removes THIS netns's UDP rules.
        let task = tokio::spawn(async move {
            let _ = super::mesh_udp_capture::run_mesh_udp_capture_on_socket(
                frontend_socket,
                bound_addr,
                v4_origdst,
                v6_origdst,
                runtime,
                stop_rx,
                None,
                None,
            )
            .await;
            // The loop ended (pod removed / shutdown / error): tear down THIS
            // netns's UDP rules. `setns` + `sh -c` are blocking, so run them off
            // the runtime. Best-effort: an already-gone pod netns is expected.
            let _ = tokio::task::spawn_blocking(move || {
                if *retain_guard_rx.borrow() {
                    let netns_for_guard = netns.clone();
                    let guarded = super::netns_capture::run_in_netns(
                        netns_for_guard.as_ref(),
                        move || run_shell_script(&fail_closed_on_stop),
                    );
                    if guarded.is_ok() {
                        teardown_capture_rules();
                    } else if let Err(error) = guarded {
                        warn!(
                            pod_uid = %pod_uid,
                            %error,
                            "Ambient UDP producer could not retain fail-closed guard; preserving socketless capture rules"
                        );
                    }
                } else {
                    teardown_capture_rules();
                }
                debug!(pod_uid = %pod_uid, retain_guard = *retain_guard_rx.borrow(), "Ambient UDP producer: per-pod-netns UDP stop cleanup completed");
            })
            .await;
        });

        NetnsUdpOpenResult::Opened(OpenedUdpCapture::new(
            stop_tx,
            retain_guard_tx,
            task,
            retained_guard,
        ))
    }
}

#[cfg(not(target_os = "linux"))]
impl NetnsUdpBackend for ProxyNetnsUdpBackend {
    fn netns_key(&self, _target: &PodCaptureTarget) -> Result<u64, String> {
        Err("Ambient per-pod-netns UDP capture is Linux-only".to_string())
    }

    fn prepare_udp_capture_guard(
        &self,
        _target: &PodCaptureTarget,
        _expected_netns: u64,
    ) -> NetnsUdpGuardResult {
        NetnsUdpGuardResult::Failed
    }

    fn open_udp_capture(
        &self,
        _target: &PodCaptureTarget,
        _expected_netns: u64,
    ) -> NetnsUdpOpenResult {
        // Touch every field so the non-Linux build does not flag them dead.
        let _ = (
            &self.state,
            &self.capture_config,
            self.capture_port,
            &self.session_limiter,
            self.cleanup_interval_seconds,
            self.recvmmsg_batch_size,
            self.session_shard_amount,
        );
        warn!("Ambient per-pod-netns UDP capture is Linux-only; not opening");
        NetnsUdpOpenResult::Failed
    }
}

/// Run a shell script (`sh -c`) synchronously and fail on a non-zero exit. Called
/// only from inside a `setns`-bound thread ([`super::netns_capture::run_in_netns`]),
/// so the child process inherits the pod netns — the same mechanism `ip netns
/// exec` uses. An empty script is a no-op. Setup and guarded-to-live transition
/// scripts carry `set -e`; final cleanup removes guard jumps strictly, then uses
/// per-command `|| true` guards for the remaining already-absent state.
#[cfg(target_os = "linux")]
fn run_shell_script(script: &str) -> std::io::Result<()> {
    run_shell_script_until(script, None)
}

#[cfg(target_os = "linux")]
fn run_shell_script_until(
    script: &str,
    deadline: Option<std::time::Instant>,
) -> std::io::Result<()> {
    match owned_shell::run_sh_c(script, deadline) {
        Ok(()) => Ok(()),
        Err(OwnedShellError::DeadlineCleanupFailed { .. }) => {
            tracing::warn!(
                "in-netns script exceeded its deadline and owned descendants could not be proven terminated"
            );
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "in-netns script exceeded its deadline and owned descendants could not be proven terminated",
            ))
        }
        Err(OwnedShellError::DeadlineElapsed) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "in-netns script exceeded its deadline",
        )),
        Err(OwnedShellError::DeadlineUnsupported { .. }) => Err(std::io::Error::other(
            "in-netns script cannot be run under a hard deadline",
        )),
        Err(OwnedShellError::Io(error)) => Err(error),
        Err(OwnedShellError::Failed { status, stderr }) => Err(std::io::Error::other(format!(
            "in-netns script failed (exit {:?}): {}",
            status.code(),
            stderr.trim()
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// One ordered lifecycle event, recorded so the reopen-after-close ordering
    /// (teardown-before-install) can be asserted, not just the open/close sets.
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Event {
        Opened(u64),
        TornDown(u64),
    }

    /// Mock backend: maps each pod cgroup path to a caller-provided netns inode
    /// and records every open/close so the reconcile diff can be asserted without
    /// a real netns, `setns`, or iptables.
    struct MockBackend {
        netns_by_cgroup: Mutex<HashMap<String, Option<u64>>>,
        open_netns_by_cgroup: Mutex<HashMap<String, Option<u64>>>,
        opened: Arc<Mutex<Vec<u64>>>,
        closed: Arc<Mutex<Vec<u64>>>,
        retained_guards: Arc<Mutex<Vec<u64>>>,
        guard_cleanups: Arc<Mutex<Vec<u64>>>,
        /// Ordered open/teardown log across all netns, used by the reopen-race
        /// regression test to prove a prior teardown completes before reinstall.
        events: Arc<Mutex<Vec<Event>>>,
        /// netns inodes for which `open_udp_capture` should fail (retry testing).
        fail_open: Mutex<HashSet<u64>>,
        /// Netns inodes whose identity-replacement guard cannot be installed.
        fail_guard_prepare: Mutex<HashSet<u64>>,
        /// Netns inodes whose replacement guard attempt is unverified after it
        /// may have installed a partial guard.
        unverified_guard_prepare: Mutex<HashSet<u64>>,
        /// Retained-guard cleanup fails once for these netns, exercising manager
        /// ownership across a transient xtables-style cleanup error.
        fail_guard_cleanup_once: Arc<Mutex<HashSet<u64>>>,
        /// When true, `close()` returns a real supervising task that records the
        /// teardown only AFTER yielding — so a reopen that does not await it would
        /// record `Opened(N)` before `TornDown(N)` in `events`. This models the
        /// production lagging fire-and-forget teardown the fix must serialize.
        slow_teardown: bool,
    }

    impl MockBackend {
        fn new(mapping: &[(&str, Option<u64>)]) -> Self {
            Self {
                netns_by_cgroup: Mutex::new(
                    mapping.iter().map(|(c, n)| (c.to_string(), *n)).collect(),
                ),
                open_netns_by_cgroup: Mutex::new(HashMap::new()),
                opened: Arc::new(Mutex::new(Vec::new())),
                closed: Arc::new(Mutex::new(Vec::new())),
                retained_guards: Arc::new(Mutex::new(Vec::new())),
                guard_cleanups: Arc::new(Mutex::new(Vec::new())),
                events: Arc::new(Mutex::new(Vec::new())),
                fail_open: Mutex::new(HashSet::new()),
                fail_guard_prepare: Mutex::new(HashSet::new()),
                unverified_guard_prepare: Mutex::new(HashSet::new()),
                fail_guard_cleanup_once: Arc::new(Mutex::new(HashSet::new())),
                slow_teardown: false,
            }
        }

        /// Variant whose closed producers carry a real (lagging) teardown task, so
        /// the reopen path must await it. Mirrors the production supervising task.
        fn new_with_slow_teardown(mapping: &[(&str, Option<u64>)]) -> Self {
            let mut backend = Self::new(mapping);
            backend.slow_teardown = true;
            backend
        }

        fn set_netns(&self, cgroup: &str, netns: Option<u64>) {
            self.netns_by_cgroup
                .lock()
                .unwrap()
                .insert(cgroup.to_string(), netns);
        }

        fn set_open_netns(&self, cgroup: &str, netns: Option<u64>) {
            self.open_netns_by_cgroup
                .lock()
                .unwrap()
                .insert(cgroup.to_string(), netns);
        }

        fn set_fail_open(&self, netns: u64, fail: bool) {
            let mut set = self.fail_open.lock().unwrap();
            if fail {
                set.insert(netns);
            } else {
                set.remove(&netns);
            }
        }

        fn set_fail_guard_prepare(&self, netns: u64, fail: bool) {
            let mut set = self.fail_guard_prepare.lock().unwrap();
            if fail {
                set.insert(netns);
            } else {
                set.remove(&netns);
            }
        }

        fn set_unverified_guard_prepare(&self, netns: u64, unverified: bool) {
            let mut set = self.unverified_guard_prepare.lock().unwrap();
            if unverified {
                set.insert(netns);
            } else {
                set.remove(&netns);
            }
        }

        fn fail_next_guard_cleanup(&self, netns: u64) {
            self.fail_guard_cleanup_once.lock().unwrap().insert(netns);
        }
    }

    impl NetnsUdpBackend for MockBackend {
        fn netns_key(&self, target: &PodCaptureTarget) -> Result<u64, String> {
            match self
                .netns_by_cgroup
                .lock()
                .unwrap()
                .get(&target.cgroup_path)
            {
                Some(Some(netns)) => Ok(*netns),
                _ => Err(format!("netns unresolved for {}", target.cgroup_path)),
            }
        }

        fn prepare_udp_capture_guard(
            &self,
            _target: &PodCaptureTarget,
            expected_netns: u64,
        ) -> NetnsUdpGuardResult {
            if self
                .fail_guard_prepare
                .lock()
                .unwrap()
                .contains(&expected_netns)
            {
                return NetnsUdpGuardResult::Failed;
            }
            if self
                .unverified_guard_prepare
                .lock()
                .unwrap()
                .contains(&expected_netns)
            {
                let cleanup_closed = self.closed.clone();
                let cleanup_events = self.events.clone();
                let recovery_closed = self.closed.clone();
                let recovery_events = self.events.clone();
                return NetnsUdpGuardResult::Unverified(RetainedUdpGuard::with_active_recovery(
                    Box::new(move || {
                        cleanup_closed.lock().unwrap().push(expected_netns);
                        cleanup_events
                            .lock()
                            .unwrap()
                            .push(Event::TornDown(expected_netns));
                        true
                    }),
                    Box::new(move || {
                        recovery_closed.lock().unwrap().push(expected_netns);
                        recovery_events
                            .lock()
                            .unwrap()
                            .push(Event::TornDown(expected_netns));
                        true
                    }),
                ));
            }
            let closed = self.closed.clone();
            let events = self.events.clone();
            NetnsUdpGuardResult::Installed(RetainedUdpGuard::new(Box::new(move || {
                closed.lock().unwrap().push(expected_netns);
                events.lock().unwrap().push(Event::TornDown(expected_netns));
                true
            })))
        }

        fn open_udp_capture(
            &self,
            target: &PodCaptureTarget,
            expected_netns: u64,
        ) -> NetnsUdpOpenResult {
            let open_netns = self
                .open_netns_by_cgroup
                .lock()
                .unwrap()
                .get(&target.cgroup_path)
                .copied();
            let netns = open_netns
                .unwrap_or_else(|| {
                    *self
                        .netns_by_cgroup
                        .lock()
                        .unwrap()
                        .get(&target.cgroup_path)
                        .unwrap()
                })
                .unwrap();
            if netns != expected_netns {
                return NetnsUdpOpenResult::Failed;
            }
            if self.fail_open.lock().unwrap().contains(&netns) {
                let closed = self.closed.clone();
                let events = self.events.clone();
                let fail_once = self.fail_guard_cleanup_once.clone();
                return NetnsUdpOpenResult::Guarded(RetainedUdpGuard::new(Box::new(move || {
                    if fail_once.lock().unwrap().remove(&netns) {
                        return false;
                    }
                    closed.lock().unwrap().push(netns);
                    events.lock().unwrap().push(Event::TornDown(netns));
                    true
                })));
            }
            self.opened.lock().unwrap().push(netns);
            self.events.lock().unwrap().push(Event::Opened(netns));
            let (stop_tx, mut stop_rx) = watch::channel(false);
            let closed = self.closed.clone();
            let retained_guards = self.retained_guards.clone();
            let guard_cleanups = self.guard_cleanups.clone();
            let fail_once = self.fail_guard_cleanup_once.clone();
            let events = self.events.clone();
            let retained_guard_cleanup = RetainedUdpGuard::new(Box::new(move || {
                if fail_once.lock().unwrap().remove(&netns) {
                    return false;
                }
                guard_cleanups.lock().unwrap().push(netns);
                true
            }));
            if self.slow_teardown {
                // Real supervising task, like production: wait for the stop
                // signal, then yield before recording teardown so a non-awaited
                // reopen would interleave ahead of it.
                let task = tokio::spawn(async move {
                    let _ = stop_rx.changed().await;
                    tokio::task::yield_now().await;
                    tokio::task::yield_now().await;
                    closed.lock().unwrap().push(netns);
                    events.lock().unwrap().push(Event::TornDown(netns));
                });
                let (retain_guard_tx, _) = watch::channel(false);
                NetnsUdpOpenResult::Opened(OpenedUdpCapture::new(
                    stop_tx,
                    retain_guard_tx,
                    task,
                    retained_guard_cleanup,
                ))
            } else {
                NetnsUdpOpenResult::Opened(OpenedUdpCapture::with_on_close(
                    stop_tx,
                    Box::new(move |retain_guard| {
                        if retain_guard {
                            retained_guards.lock().unwrap().push(netns);
                        }
                        closed.lock().unwrap().push(netns);
                        events.lock().unwrap().push(Event::TornDown(netns));
                    }),
                    Some(retained_guard_cleanup),
                ))
            }
        }
    }

    impl NetnsUdpCleanupBackend for MockBackend {
        fn netns_key(&self, target: &PodCaptureTarget) -> Result<u64, String> {
            match self
                .netns_by_cgroup
                .lock()
                .unwrap()
                .get(&target.cgroup_path)
            {
                Some(Some(netns)) => Ok(*netns),
                _ => Err(format!("netns unresolved for {}", target.cgroup_path)),
            }
        }

        fn cleanup_udp_capture(&self, target: &PodCaptureTarget, expected_netns: u64) -> bool {
            let netns = *self
                .netns_by_cgroup
                .lock()
                .unwrap()
                .get(&target.cgroup_path)
                .unwrap();
            let Some(netns) = netns else {
                return false;
            };
            if netns != expected_netns || self.fail_open.lock().unwrap().contains(&netns) {
                return false;
            }
            self.closed.lock().unwrap().push(netns);
            self.events.lock().unwrap().push(Event::TornDown(netns));
            true
        }
    }

    struct StaticSource(Mutex<Vec<PodCaptureTarget>>);
    impl PodCaptureSource for StaticSource {
        fn list_targets(&self) -> Vec<PodCaptureTarget> {
            self.0
                .lock()
                .unwrap()
                .iter()
                .map(|t| PodCaptureTarget {
                    pod_uid: t.pod_uid.clone(),
                    cgroup_path: t.cgroup_path.clone(),
                    source_identity: t.source_identity.clone(),
                    source_ips: t.source_ips,
                })
                .collect()
        }
    }

    fn target(uid: &str, cgroup: &str) -> PodCaptureTarget {
        PodCaptureTarget {
            pod_uid: uid.to_string(),
            cgroup_path: cgroup.to_string(),
            source_identity: None,
            source_ips: Default::default(),
        }
    }

    #[test]
    fn shared_netns_conflicting_source_evidence_is_suppressed() {
        let uid_a = "6ba7b810-9dad-11d1-80b4-00c04fd430c8";
        let uid_b = "6ba7b811-9dad-11d1-80b4-00c04fd430c8";
        let principal =
            crate::identity::SpiffeId::new("spiffe://cluster.local/ns/default/sa/client").unwrap();
        let mut a = target(uid_a, "/cg/shared");
        a.source_identity =
            crate::modes::mesh::hbone::UdpSourceIdentity::new(principal.clone(), uid_a);
        let mut b = target(uid_b, "/cg/shared");
        b.source_identity = crate::modes::mesh::hbone::UdpSourceIdentity::new(principal, uid_b);
        let uids = HashSet::from([uid_a.to_string(), uid_b.to_string()]);

        assert!(consistent_source_identity_for_netns(&[a, b], &uids).is_none());
    }

    fn manager(
        source: Arc<StaticSource>,
        backend: MockBackend,
    ) -> NetnsUdpCaptureManager<MockBackend> {
        NetnsUdpCaptureManager::new(15011, source, backend, Duration::from_secs(2))
    }

    fn cleanup_manager(
        source: Arc<dyn PodCaptureSource>,
        backend: MockBackend,
    ) -> NetnsUdpCleanupManager<MockBackend> {
        NetnsUdpCleanupManager::new(source, backend, Duration::from_secs(2))
    }

    #[test]
    fn close_propagates_fail_closed_guard_retention() {
        let retained = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let observed = retained.clone();
        let (stop_tx, _) = watch::channel(false);
        let handle = OpenedUdpCapture::with_on_close(
            stop_tx,
            Box::new(move |retain_guard| {
                observed.store(retain_guard, std::sync::atomic::Ordering::Release);
            }),
            None,
        );

        assert!(handle.close(true).task.is_none());
        assert!(retained.load(std::sync::atomic::Ordering::Acquire));
    }

    #[tokio::test]
    async fn opens_one_producer_per_netns_and_dedupes_shared_netns() {
        // Two pods in ONE netns (shared) + one pod in another → 2 producers.
        let source = Arc::new(StaticSource(Mutex::new(vec![
            target("pod-a", "/cg/a"),
            target("pod-b", "/cg/b"),
            target("pod-c", "/cg/c"),
        ])));
        let backend = MockBackend::new(&[
            ("/cg/a", Some(100)),
            ("/cg/b", Some(100)),
            ("/cg/c", Some(200)),
        ]);
        let opened = backend.opened.clone();
        let mut mgr = manager(source, backend);
        assert_eq!(mgr.reconcile_once().await, 2);
        let mut got = opened.lock().unwrap().clone();
        got.sort_unstable();
        assert_eq!(got, vec![100, 200], "one producer per distinct netns");
        // Idempotent: a second reconcile opens nothing new.
        assert_eq!(mgr.reconcile_once().await, 2);
        assert_eq!(opened.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn readiness_marker_is_post_open_idempotent_and_removed_before_close() {
        let source = Arc::new(StaticSource(Mutex::new(vec![target("pod-a", "/cg/a")])));
        let backend = MockBackend::new(&[("/cg/a", Some(100))]);
        let ready_root = tempfile::tempdir().unwrap();
        let ready_dir = ready_root.path().join(".udp-ready");
        let mut mgr = manager(source.clone(), backend).with_ready_dir(Some(ready_dir.clone()));

        assert_eq!(mgr.reconcile_once().await, 1);
        assert!(
            ready_dir.join("pod-a").is_file(),
            "readiness is published only after open succeeds"
        );
        assert_eq!(mgr.reconcile_once().await, 1, "reconcile stays idempotent");
        assert!(ready_dir.join("pod-a").is_file());

        let ack_dir = ready_root.path().join(".udp-not-ready");
        std::fs::create_dir_all(&ack_dir).unwrap();
        std::fs::write(ack_dir.join("pod-a"), b"").unwrap();
        source.0.lock().unwrap().clear();
        assert_eq!(mgr.reconcile_once().await, 0);
        assert!(
            !ready_dir.join("pod-a").exists(),
            "readiness closes before producer teardown"
        );
    }

    #[tokio::test]
    async fn identity_change_keeps_active_producer_until_replacement_guard_is_verified() {
        let uid = "6ba7b810-9dad-11d1-80b4-00c04fd430c8";
        let source = Arc::new(StaticSource(Mutex::new(vec![target(uid, "/cg/a")])));
        let backend = MockBackend::new(&[("/cg/a", Some(100))]);
        let opened = backend.opened.clone();
        let closed = backend.closed.clone();
        let mut mgr = manager(source.clone(), backend);

        mgr.reconcile_once().await;
        let mut attributed = target(uid, "/cg/a");
        attributed.source_identity = crate::modes::mesh::hbone::UdpSourceIdentity::new(
            crate::identity::SpiffeId::new("spiffe://cluster.local/ns/default/sa/client").unwrap(),
            uid,
        );
        *source.0.lock().unwrap() = vec![attributed];
        mgr.backend.set_fail_guard_prepare(100, true);

        mgr.reconcile_once().await;

        assert_eq!(*opened.lock().unwrap(), vec![100]);
        assert!(
            closed.lock().unwrap().is_empty(),
            "pre-guard failure must not tear down the live producer"
        );
        assert!(
            mgr.active
                .get(&100)
                .is_some_and(|active| active.source_identity.is_none()),
            "the old producer remains active until replacement is guarded"
        );

        mgr.backend.set_fail_guard_prepare(100, false);
        mgr.reconcile_once().await;

        assert_eq!(*opened.lock().unwrap(), vec![100, 100]);
        assert_eq!(*closed.lock().unwrap(), vec![100]);
        assert!(
            mgr.active
                .get(&100)
                .is_some_and(|active| active.source_identity.is_some())
        );
    }

    #[tokio::test]
    async fn missing_node_agent_ack_retains_fail_closed_guard_on_stop() {
        let source = Arc::new(StaticSource(Mutex::new(vec![target("pod-a", "/cg/a")])));
        let backend = MockBackend::new(&[("/cg/a", Some(100))]);
        let retained = backend.retained_guards.clone();
        let ready_root = tempfile::tempdir().unwrap();
        let ready_dir = ready_root.path().join(".udp-ready");
        let mut mgr = manager(source.clone(), backend).with_ready_dir(Some(ready_dir));

        assert_eq!(mgr.reconcile_once().await, 1);
        source.0.lock().unwrap().clear();
        assert_eq!(mgr.reconcile_once().await, 0);
        assert_eq!(
            *retained.lock().unwrap(),
            vec![100],
            "producer teardown must retain the in-netns guard without BPF-close acknowledgement"
        );
    }

    #[test]
    fn persisting_existing_ack_requirement_refreshes_its_mtime() {
        let registry_root = tempfile::tempdir().unwrap();
        let ready_dir = registry_root.path().join(".udp-ready");
        let request_dir = registry_root.path().join(".udp-ack-required");
        std::fs::create_dir_all(&request_dir).unwrap();
        let request = request_dir.join("pod-a");
        std::fs::write(&request, b"").unwrap();
        let old_time = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1);
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&request)
            .unwrap();
        file.set_times(std::fs::FileTimes::new().set_modified(old_time))
            .unwrap();

        assert!(persist_udp_ack_requirement(&ready_dir, "pod-a"));
        assert!(std::fs::metadata(request).unwrap().modified().unwrap() > old_time);
    }

    #[tokio::test]
    async fn late_ack_cleans_guard_retained_by_timed_out_close() {
        let source = Arc::new(StaticSource(Mutex::new(vec![target("pod-a", "/cg/a")])));
        let backend = MockBackend::new(&[("/cg/a", Some(100))]);
        let cleaned = backend.guard_cleanups.clone();
        let registry_root = tempfile::tempdir().unwrap();
        let ready_dir = registry_root.path().join(".udp-ready");
        let mut mgr = manager(source.clone(), backend).with_ready_dir(Some(ready_dir.clone()));

        assert_eq!(mgr.reconcile_once().await, 1);
        source.0.lock().unwrap().clear();
        assert_eq!(mgr.reconcile_once().await, 0);
        assert_eq!(mgr.pending_ack_guards.len(), 1);
        let ack_dir = registry_root.path().join(".udp-not-ready");
        std::fs::create_dir_all(&ack_dir).unwrap();
        std::fs::write(ack_dir.join("pod-a"), b"").unwrap();
        mgr.backend.set_netns("/cg/a", None);

        assert_eq!(mgr.reconcile_once().await, 0);
        assert!(mgr.pending_ack_guards.is_empty());
        assert_eq!(*cleaned.lock().unwrap(), vec![100]);
        assert!(
            !registry_root
                .path()
                .join(".udp-ack-required")
                .join("pod-a")
                .exists(),
            "the durable request clears only after strict retained-guard cleanup"
        );
    }

    #[tokio::test]
    async fn late_ack_tracking_yields_when_uid_reenters_registry() {
        let source = Arc::new(StaticSource(Mutex::new(vec![target("pod-a", "/cg/a")])));
        let backend = MockBackend::new(&[("/cg/a", Some(100))]);
        let opened = backend.opened.clone();
        let cleaned = backend.guard_cleanups.clone();
        let registry_root = tempfile::tempdir().unwrap();
        let ready_dir = registry_root.path().join(".udp-ready");
        let mut mgr = manager(source.clone(), backend).with_ready_dir(Some(ready_dir));

        assert_eq!(mgr.reconcile_once().await, 1);
        source.0.lock().unwrap().clear();
        assert_eq!(mgr.reconcile_once().await, 0);
        assert_eq!(mgr.pending_ack_guards.len(), 1);

        let ack_dir = registry_root.path().join(".udp-not-ready");
        std::fs::create_dir_all(&ack_dir).unwrap();
        std::fs::write(ack_dir.join("pod-a"), b"").unwrap();
        source.0.lock().unwrap().push(target("pod-a", "/cg/a"));
        mgr.backend.set_open_netns("/cg/a", Some(200));
        assert_eq!(mgr.reconcile_once().await, 0);
        assert_eq!(
            mgr.pending_ack_guards.len(),
            1,
            "a failed reopen must retain the prior stable cleanup owner"
        );
        assert!(cleaned.lock().unwrap().is_empty());

        mgr.backend.set_open_netns("/cg/a", Some(100));
        assert_eq!(mgr.reconcile_once().await, 1);
        assert!(mgr.pending_ack_guards.is_empty());
        assert!(
            cleaned.lock().unwrap().is_empty(),
            "late-ack cleanup must not fight the normal same-UID reopen teardown"
        );
        assert_eq!(*opened.lock().unwrap(), vec![100, 100]);
        assert!(
            ack_dir.join("pod-a").is_file(),
            "same-UID re-entry must win before late-ack consumption and leave marker ownership to the normal handshake"
        );
    }

    #[tokio::test]
    async fn late_ack_guard_cleanup_failure_retries_without_clearing_request() {
        let source = Arc::new(StaticSource(Mutex::new(vec![target("pod-a", "/cg/a")])));
        let backend = MockBackend::new(&[("/cg/a", Some(100))]);
        let cleaned = backend.guard_cleanups.clone();
        let registry_root = tempfile::tempdir().unwrap();
        let ready_dir = registry_root.path().join(".udp-ready");
        let mut mgr = manager(source.clone(), backend).with_ready_dir(Some(ready_dir));

        assert_eq!(mgr.reconcile_once().await, 1);
        source.0.lock().unwrap().clear();
        assert_eq!(mgr.reconcile_once().await, 0);
        mgr.backend.fail_next_guard_cleanup(100);
        let ack_dir = registry_root.path().join(".udp-not-ready");
        std::fs::create_dir_all(&ack_dir).unwrap();
        std::fs::write(ack_dir.join("pod-a"), b"").unwrap();

        assert_eq!(mgr.reconcile_once().await, 0);
        assert_eq!(mgr.pending_ack_guards.len(), 1);
        assert!(cleaned.lock().unwrap().is_empty());
        assert!(
            registry_root
                .path()
                .join(".udp-ack-required")
                .join("pod-a")
                .is_file(),
            "cleanup failure must preserve the durable request for retry"
        );

        assert_eq!(mgr.reconcile_once().await, 0);
        assert!(mgr.pending_ack_guards.is_empty());
        assert_eq!(*cleaned.lock().unwrap(), vec![100]);
    }

    #[tokio::test]
    async fn late_ack_tracking_retires_when_closed_netns_dies() {
        let source = Arc::new(StaticSource(Mutex::new(vec![target("pod-a", "/cg/a")])));
        let backend = MockBackend::new(&[("/cg/a", Some(100))]);
        let cleaned = backend.guard_cleanups.clone();
        let registry_root = tempfile::tempdir().unwrap();
        let ready_dir = registry_root.path().join(".udp-ready");
        let mut mgr = manager(source.clone(), backend).with_ready_dir(Some(ready_dir));

        assert_eq!(mgr.reconcile_once().await, 1);
        source.0.lock().unwrap().clear();
        assert_eq!(mgr.reconcile_once().await, 0);
        assert_eq!(mgr.pending_ack_guards.len(), 1);

        mgr.backend.set_netns("/cg/a", None);
        assert_eq!(mgr.reconcile_once().await, 0);
        assert_eq!(mgr.pending_ack_guards.len(), 1);
        mgr.pending_ack_guards
            .get_mut(&100)
            .unwrap()
            .unresolved_since =
            Some(Instant::now() - RETAINED_GUARD_NETNS_MISSING_GRACE - Duration::from_secs(1));
        assert_eq!(mgr.reconcile_once().await, 0);
        assert!(mgr.pending_ack_guards.is_empty());
        assert!(
            cleaned.lock().unwrap().is_empty(),
            "a dead netns needs no in-netns guard teardown"
        );
    }

    #[tokio::test]
    async fn different_uid_netns_reuse_disarms_stale_late_ack_cleanup() {
        let source = Arc::new(StaticSource(Mutex::new(vec![target("pod-a", "/cg/a")])));
        let backend = MockBackend::new(&[("/cg/a", Some(100)), ("/cg/b", Some(100))]);
        let cleaned = backend.guard_cleanups.clone();
        let registry_root = tempfile::tempdir().unwrap();
        let ready_dir = registry_root.path().join(".udp-ready");
        let mut mgr = manager(source.clone(), backend).with_ready_dir(Some(ready_dir));

        assert_eq!(mgr.reconcile_once().await, 1);
        source.0.lock().unwrap().clear();
        assert_eq!(mgr.reconcile_once().await, 0);
        assert_eq!(mgr.pending_ack_guards.len(), 1);

        *source.0.lock().unwrap() = vec![target("pod-b", "/cg/b")];
        assert_eq!(mgr.reconcile_once().await, 1);
        assert!(mgr.pending_ack_guards.is_empty());

        let ack_dir = registry_root.path().join(".udp-not-ready");
        std::fs::create_dir_all(&ack_dir).unwrap();
        std::fs::write(ack_dir.join("pod-a"), b"").unwrap();
        assert_eq!(mgr.reconcile_once().await, 1);
        assert!(
            cleaned.lock().unwrap().is_empty(),
            "an old UID's late ack must never tear down a new producer reusing the netns"
        );
    }

    #[tokio::test]
    async fn batch_pod_removal_awaits_acks_against_one_shared_deadline() {
        // Node drain / mass scale-down: N pods in N distinct netns all go away in a
        // single reconcile pass and the node-agent never acks. A per-netns 1s ack
        // wait would cost ~N seconds; the shared-deadline poll must bound the whole
        // gone pass to ~1s of virtual time while still retaining every fail-closed
        // guard. This intentionally uses real time because this crate does not enable
        // Tokio's `test-util` feature; the gap between ~1s and ~N seconds is wide.
        const N: u64 = 8;
        let initial: Vec<PodCaptureTarget> = (0..N)
            .map(|i| target(&format!("pod-{i}"), &format!("/cg/{i}")))
            .collect();
        let netns_pairs: Vec<(String, Option<u64>)> = (0..N)
            .map(|i| (format!("/cg/{i}"), Some(100 + i)))
            .collect();
        let backend_map: Vec<(&str, Option<u64>)> = netns_pairs
            .iter()
            .map(|(cg, ns)| (cg.as_str(), *ns))
            .collect();
        let source = Arc::new(StaticSource(Mutex::new(initial)));
        let backend = MockBackend::new(&backend_map);
        let retained = backend.retained_guards.clone();
        let ready_root = tempfile::tempdir().unwrap();
        let ready_dir = ready_root.path().join(".udp-ready");
        let mut mgr = manager(source.clone(), backend).with_ready_dir(Some(ready_dir));

        assert_eq!(mgr.reconcile_once().await, N as usize);
        // Every pod leaves at once; no `.udp-not-ready` acks are ever published.
        source.0.lock().unwrap().clear();

        let start = tokio::time::Instant::now();
        assert_eq!(mgr.reconcile_once().await, 0);
        let elapsed = start.elapsed();

        // One shared ~1s deadline, not N × 1s.
        assert!(
            elapsed < Duration::from_secs(2),
            "batch removal must bound the ack wait to one shared deadline, took {elapsed:?}"
        );
        let mut got = retained.lock().unwrap().clone();
        got.sort_unstable();
        let expected: Vec<u64> = (0..N).map(|i| 100 + i).collect();
        assert_eq!(
            got, expected,
            "every unacknowledged producer must retain its fail-closed guard"
        );
    }

    #[tokio::test]
    async fn identity_revert_releases_unverified_guard_without_restarting_active_producer() {
        let uid = "6ba7b810-9dad-11d1-80b4-00c04fd430c8";
        let source = Arc::new(StaticSource(Mutex::new(vec![target(uid, "/cg/a")])));
        let backend = MockBackend::new(&[("/cg/a", Some(100))]);
        let opened = backend.opened.clone();
        let released = backend.closed.clone();
        let mut mgr = manager(source.clone(), backend);

        mgr.reconcile_once().await;
        let mut attributed = target(uid, "/cg/a");
        attributed.source_identity = crate::modes::mesh::hbone::UdpSourceIdentity::new(
            crate::identity::SpiffeId::new("spiffe://cluster.local/ns/default/sa/client").unwrap(),
            uid,
        );
        *source.0.lock().unwrap() = vec![attributed];
        mgr.backend.set_unverified_guard_prepare(100, true);
        mgr.reconcile_once().await;
        assert_eq!(mgr.guarded.len(), 1);
        assert_eq!(*opened.lock().unwrap(), vec![100]);

        *source.0.lock().unwrap() = vec![target(uid, "/cg/a")];
        mgr.reconcile_once().await;

        assert!(mgr.guarded.is_empty());
        assert_eq!(*opened.lock().unwrap(), vec![100]);
        assert_eq!(
            *released.lock().unwrap(),
            vec![100],
            "identity reversion must release only the retained guard"
        );
        assert!(
            mgr.active
                .get(&100)
                .is_some_and(|active| active.source_identity.is_none())
        );
    }

    #[tokio::test]
    async fn unverified_guard_retry_refreshes_shared_netns_membership() {
        let uid_a = "6ba7b810-9dad-11d1-80b4-00c04fd430c8";
        let uid_b = "16b2c3d4-9dad-11d1-80b4-00c04fd430c8";
        let attributed = |uid: &str, principal: &str| {
            let mut capture_target = target(uid, "/cg/a");
            capture_target.source_identity = crate::modes::mesh::hbone::UdpSourceIdentity::new(
                crate::identity::SpiffeId::new(principal).unwrap(),
                uid,
            );
            capture_target
        };
        let source = Arc::new(StaticSource(Mutex::new(vec![attributed(
            uid_a,
            "spiffe://cluster.local/ns/default/sa/old-client",
        )])));
        let backend = MockBackend::new(&[("/cg/a", Some(100))]);
        let mut mgr = manager(source.clone(), backend);

        mgr.reconcile_once().await;
        mgr.backend.set_unverified_guard_prepare(100, true);
        *source.0.lock().unwrap() = vec![attributed(
            uid_a,
            "spiffe://cluster.local/ns/default/sa/new-client",
        )];
        mgr.reconcile_once().await;

        *source.0.lock().unwrap() = vec![
            attributed(uid_a, "spiffe://cluster.local/ns/default/sa/new-client"),
            attributed(uid_b, "spiffe://cluster.local/ns/default/sa/sidecar"),
        ];
        mgr.reconcile_once().await;

        assert_eq!(
            mgr.guarded
                .get(&100)
                .map(|guarded| guarded.pod_uids.clone()),
            Some(HashSet::from([uid_a.to_string(), uid_b.to_string()])),
            "the retained cleanup handle must track the current shared-netns membership"
        );
    }

    #[tokio::test]
    async fn closes_producer_and_cleans_up_when_pod_removed() {
        let targets = Mutex::new(vec![target("pod-a", "/cg/a")]);
        let source = Arc::new(StaticSource(targets));
        let backend = MockBackend::new(&[("/cg/a", Some(100))]);
        let closed = backend.closed.clone();
        let mut mgr = manager(source.clone(), backend);
        assert_eq!(mgr.reconcile_once().await, 1);
        // Pod removed from the registry → producer closed + cleanup invoked.
        source.0.lock().unwrap().clear();
        assert_eq!(mgr.reconcile_once().await, 0);
        assert_eq!(
            *closed.lock().unwrap(),
            vec![100],
            "closing a producer must run its teardown"
        );
    }

    #[tokio::test]
    async fn transient_unresolvable_netns_does_not_flap_producer() {
        let source = Arc::new(StaticSource(Mutex::new(vec![target("pod-a", "/cg/a")])));
        let backend = MockBackend::new(&[("/cg/a", Some(100))]);
        let closed = backend.closed.clone();
        // Take a raw pointer-free reference by keeping the source Arc; we mutate
        // the backend map through a shared handle instead.
        let netns_map_probe = "/cg/a";
        let mut mgr = manager(source, backend);
        assert_eq!(mgr.reconcile_once().await, 1);
        // Netns momentarily unresolvable (container restart) — producer retained.
        mgr.backend.set_netns(netns_map_probe, None);
        assert_eq!(
            mgr.reconcile_once().await,
            1,
            "an unresolvable-but-still-registered pod keeps its producer (grace)"
        );
        assert!(
            closed.lock().unwrap().is_empty(),
            "must not flap on a PID race"
        );
        // Resolves again → still one, no reopen.
        mgr.backend.set_netns(netns_map_probe, Some(100));
        assert_eq!(mgr.reconcile_once().await, 1);
    }

    #[tokio::test]
    async fn pod_moving_netns_reopens_in_new_netns() {
        let source = Arc::new(StaticSource(Mutex::new(vec![target("pod-a", "/cg/a")])));
        let backend = MockBackend::new(&[("/cg/a", Some(100))]);
        let opened = backend.opened.clone();
        let closed = backend.closed.clone();
        let mut mgr = manager(source, backend);
        assert_eq!(mgr.reconcile_once().await, 1);
        // Pod's sandbox restarted into a new netns inode.
        mgr.backend.set_netns("/cg/a", Some(300));
        assert_eq!(mgr.reconcile_once().await, 1);
        assert_eq!(
            *closed.lock().unwrap(),
            vec![100],
            "old netns producer closed"
        );
        assert_eq!(*opened.lock().unwrap(), vec![100, 300], "new netns opened");
    }

    #[tokio::test]
    async fn open_failure_is_retried_next_reconcile() {
        let source = Arc::new(StaticSource(Mutex::new(vec![target("pod-a", "/cg/a")])));
        let backend = MockBackend::new(&[("/cg/a", Some(100))]);
        backend.set_fail_open(100, true);
        let opened = backend.opened.clone();
        let mut mgr = manager(source, backend);
        // First pass fails to open → no active producer.
        assert_eq!(mgr.reconcile_once().await, 0);
        assert!(opened.lock().unwrap().is_empty());
        assert_eq!(
            mgr.guarded.len(),
            1,
            "failed open retains cleanup ownership"
        );
        // Recover → next reconcile opens it.
        mgr.backend.set_fail_open(100, false);
        assert_eq!(mgr.reconcile_once().await, 1);
        assert_eq!(*opened.lock().unwrap(), vec![100]);
        assert!(
            mgr.guarded.is_empty(),
            "live capture disarms retained cleanup"
        );
    }

    #[tokio::test]
    async fn retained_guard_is_cleaned_when_registry_entry_disappears() {
        let source = Arc::new(StaticSource(Mutex::new(vec![target("pod-a", "/cg/a")])));
        let backend = MockBackend::new(&[("/cg/a", Some(100))]);
        backend.set_fail_open(100, true);
        let cleaned = backend.closed.clone();
        let mut mgr = manager(source.clone(), backend);

        assert_eq!(mgr.reconcile_once().await, 0);
        assert_eq!(mgr.guarded.len(), 1);

        // Removal can race ahead of the next successful bind. The manager must
        // use the retained stable-netns cleanup owner rather than relying on a
        // now-missing cgroup/proc lookup or active producer handle.
        source.0.lock().unwrap().clear();
        assert_eq!(mgr.reconcile_once().await, 0);
        assert!(mgr.guarded.is_empty());
        assert_eq!(*cleaned.lock().unwrap(), vec![100]);
    }

    #[tokio::test]
    async fn retained_guard_cleanup_failure_is_retried() {
        let source = Arc::new(StaticSource(Mutex::new(vec![target("pod-a", "/cg/a")])));
        let backend = MockBackend::new(&[("/cg/a", Some(100))]);
        backend.set_fail_open(100, true);
        backend.fail_next_guard_cleanup(100);
        let cleaned = backend.closed.clone();
        let mut mgr = manager(source.clone(), backend);

        assert_eq!(mgr.reconcile_once().await, 0);
        source.0.lock().unwrap().clear();
        assert_eq!(mgr.reconcile_once().await, 0);
        assert_eq!(
            mgr.guarded.len(),
            1,
            "a failed strict cleanup keeps the stable-netns owner"
        );
        assert!(cleaned.lock().unwrap().is_empty());

        assert_eq!(mgr.reconcile_once().await, 0);
        assert!(mgr.guarded.is_empty());
        assert_eq!(*cleaned.lock().unwrap(), vec![100]);
    }

    #[tokio::test]
    async fn opened_netns_mismatch_skips_stale_key_and_retries() {
        let source = Arc::new(StaticSource(Mutex::new(vec![target("pod-a", "/cg/a")])));
        let backend = MockBackend::new(&[("/cg/a", Some(100))]);
        backend.set_open_netns("/cg/a", Some(200));
        let opened = backend.opened.clone();
        let mut mgr = manager(source, backend);

        assert_eq!(
            mgr.reconcile_once().await,
            0,
            "a producer must not be marked active under a stale reconciled inode"
        );
        assert!(
            opened.lock().unwrap().is_empty(),
            "mismatched second lookup must not install rules"
        );

        mgr.backend.set_netns("/cg/a", Some(200));
        assert_eq!(mgr.reconcile_once().await, 1);
        assert_eq!(
            *opened.lock().unwrap(),
            vec![200],
            "the next consistent reconcile opens under the actual netns"
        );
    }

    #[tokio::test]
    async fn shutdown_all_closes_every_producer() {
        let source = Arc::new(StaticSource(Mutex::new(vec![
            target("pod-a", "/cg/a"),
            target("pod-c", "/cg/c"),
        ])));
        let backend = MockBackend::new(&[("/cg/a", Some(100)), ("/cg/c", Some(200))]);
        let closed = backend.closed.clone();
        let mut mgr = manager(source, backend);
        assert_eq!(mgr.reconcile_once().await, 2);
        mgr.shutdown_all().await;
        let mut got = closed.lock().unwrap().clone();
        got.sort_unstable();
        assert_eq!(got, vec![100, 200], "shutdown closes every producer");
    }

    #[tokio::test]
    async fn shutdown_persists_ack_requirement_before_retracting_readiness() {
        let source = Arc::new(StaticSource(Mutex::new(vec![target("pod-a", "/cg/a")])));
        let backend = MockBackend::new(&[("/cg/a", Some(100))]);
        let retained = backend.retained_guards.clone();
        let registry_root = tempfile::tempdir().unwrap();
        let ready_dir = registry_root.path().join(".udp-ready");
        let mut mgr = manager(source, backend).with_ready_dir(Some(ready_dir.clone()));

        assert_eq!(mgr.reconcile_once().await, 1);
        mgr.shutdown_all().await;

        assert!(!ready_dir.join("pod-a").exists());
        assert!(
            registry_root
                .path()
                .join(".udp-ack-required")
                .join("pod-a")
                .is_file(),
            "shutdown must durably record the unacknowledged handoff before removing readiness"
        );
        assert_eq!(*retained.lock().unwrap(), vec![100]);
    }

    #[tokio::test]
    async fn shutdown_all_cleans_retained_guard() {
        let source = Arc::new(StaticSource(Mutex::new(vec![target("pod-a", "/cg/a")])));
        let backend = MockBackend::new(&[("/cg/a", Some(100))]);
        backend.set_fail_open(100, true);
        let cleaned = backend.closed.clone();
        let mut mgr = manager(source, backend);

        assert_eq!(mgr.reconcile_once().await, 0);
        assert_eq!(mgr.guarded.len(), 1);
        mgr.shutdown_all().await;

        assert!(mgr.guarded.is_empty());
        assert_eq!(
            *cleaned.lock().unwrap(),
            vec![100],
            "shutdown must remove a guard retained after producer setup failed"
        );
    }

    /// The core codex fix: a registry flap (a pod's netns closed, then the same
    /// netns reopened before the old teardown finished) must AWAIT the prior
    /// teardown to completion BEFORE the new producer installs its rules — so the
    /// lagging teardown can never delete the fresh `FERRUM_MESH_UDP_*` chains and
    /// silently drop the pod out of mesh capture. With the (lagging) slow-teardown
    /// mock, a fire-and-forget close would record `Opened(100)` before
    /// `TornDown(100)`; the fix forces `TornDown(100)` first.
    #[tokio::test]
    async fn reopening_same_netns_awaits_prior_teardown_before_reinstall() {
        let source = Arc::new(StaticSource(Mutex::new(vec![target("pod-a", "/cg/a")])));
        let backend = MockBackend::new_with_slow_teardown(&[("/cg/a", Some(100))]);
        let events = backend.events.clone();
        let mut mgr = manager(source.clone(), backend);
        // Open the producer for netns 100.
        assert_eq!(mgr.reconcile_once().await, 1);
        // Registry file for the pod disappears → producer closed (teardown starts
        // but lags, mirroring the fire-and-forget supervising task).
        source.0.lock().unwrap().clear();
        assert_eq!(mgr.reconcile_once().await, 0);
        // Registry file reappears for the SAME pod netns → producer reopened. The
        // reopen must await the lagging teardown first.
        source.0.lock().unwrap().push(target("pod-a", "/cg/a"));
        assert_eq!(mgr.reconcile_once().await, 1);
        // Ordering proof: the first netns-100 teardown completed BEFORE the second
        // netns-100 open, so the old teardown cannot delete the new chains.
        let log = events.lock().unwrap().clone();
        let second_open = log
            .iter()
            .enumerate()
            .filter(|(_, e)| **e == Event::Opened(100))
            .nth(1)
            .map(|(i, _)| i)
            .expect("netns 100 must be opened twice (flap → reopen)");
        let first_teardown = log
            .iter()
            .position(|e| *e == Event::TornDown(100))
            .expect("the first producer must have been torn down");
        assert!(
            first_teardown < second_open,
            "prior teardown must complete before reinstall; got {log:?}"
        );
    }

    /// A netns closed but not reopened must still have its lagging teardown drained
    /// on shutdown (not just the currently-active producers), so the process does
    /// not exit ahead of that netns's in-netns rule deletion.
    #[tokio::test]
    async fn shutdown_drains_pending_teardown_of_closed_producer() {
        let source = Arc::new(StaticSource(Mutex::new(vec![target("pod-a", "/cg/a")])));
        let backend = MockBackend::new_with_slow_teardown(&[("/cg/a", Some(100))]);
        let closed = backend.closed.clone();
        let mut mgr = manager(source.clone(), backend);
        assert_eq!(mgr.reconcile_once().await, 1);
        // Pod removed → producer closed; its teardown is still in flight (pending).
        source.0.lock().unwrap().clear();
        assert_eq!(mgr.reconcile_once().await, 0);
        // Shutdown must await the pending teardown, so it is recorded by the time
        // shutdown returns.
        mgr.shutdown_all().await;
        assert_eq!(
            *closed.lock().unwrap(),
            vec![100],
            "shutdown must drain the pending teardown of a closed-but-not-reopened producer"
        );
    }

    #[tokio::test]
    async fn disabled_cleanup_reaps_each_netns_once_and_dedupes_shared_netns() {
        let source = Arc::new(StaticSource(Mutex::new(vec![
            target("pod-a", "/cg/a"),
            target("pod-b", "/cg/b"),
            target("pod-c", "/cg/c"),
        ])));
        let backend = MockBackend::new(&[
            ("/cg/a", Some(100)),
            ("/cg/b", Some(100)),
            ("/cg/c", Some(200)),
        ]);
        let cleaned = backend.closed.clone();
        let mut mgr = cleanup_manager(source, backend);

        assert_eq!(mgr.cleanup_once().await, 2);
        let mut got = cleaned.lock().unwrap().clone();
        got.sort_unstable();
        assert_eq!(got, vec![100, 200], "cleanup runs once per netns");

        assert_eq!(
            mgr.cleanup_once().await,
            0,
            "already-cleaned netns are skipped"
        );
        let mut got = cleaned.lock().unwrap().clone();
        got.sort_unstable();
        assert_eq!(got, vec![100, 200]);
    }

    #[tokio::test]
    async fn disabled_cleanup_retries_failed_netns_cleanup() {
        let source = Arc::new(StaticSource(Mutex::new(vec![target("pod-a", "/cg/a")])));
        let backend = MockBackend::new(&[("/cg/a", Some(100))]);
        backend.set_fail_open(100, true);
        let cleaned = backend.closed.clone();
        let mut mgr = cleanup_manager(source, backend);

        assert_eq!(mgr.cleanup_once().await, 0);
        assert!(cleaned.lock().unwrap().is_empty());

        mgr.backend.set_fail_open(100, false);
        assert_eq!(mgr.cleanup_once().await, 1);
        assert_eq!(*cleaned.lock().unwrap(), vec![100]);
    }

    #[tokio::test]
    async fn disabled_cleanup_waits_for_closed_gate_ack_before_removing_rules() {
        let source = Arc::new(StaticSource(Mutex::new(vec![target("pod-a", "/cg/a")])));
        let backend = MockBackend::new(&[("/cg/a", Some(100))]);
        let cleaned = backend.closed.clone();
        let registry_root = tempfile::tempdir().unwrap();
        let ready_dir = registry_root.path().join(".udp-ready");
        std::fs::create_dir_all(&ready_dir).unwrap();
        std::fs::write(ready_dir.join("pod-a"), b"").unwrap();
        let ack_dir = registry_root.path().join(".udp-not-ready");
        std::fs::create_dir_all(&ack_dir).unwrap();
        std::fs::write(ack_dir.join("pod-a"), b"stale").unwrap();
        let mut mgr = cleanup_manager(source, backend).with_ready_dir(Some(ready_dir.clone()));

        assert_eq!(mgr.cleanup_once().await, 0);
        assert!(
            !ready_dir.join("pod-a").exists(),
            "disabled cleanup must retract stale producer readiness first"
        );
        assert!(
            cleaned.lock().unwrap().is_empty(),
            "rules must remain fail closed while the host-veth gate closure is unverified"
        );
        assert!(
            !ack_dir.join("pod-a").exists(),
            "the durable handoff must invalidate a stale ack before retracting readiness"
        );
        assert!(
            registry_root
                .path()
                .join(".udp-ack-required")
                .join("pod-a")
                .is_file(),
            "the ack requirement must survive a cleanup-manager restart"
        );

        // Recreate the manager to prove the durable requirement, rather than its
        // in-memory pending map, preserves the guard-handoff contract.
        let source = mgr.source.clone();
        let backend = MockBackend::new(&[("/cg/a", Some(100))]);
        let restarted_cleaned = backend.closed.clone();
        let mut mgr = cleanup_manager(source, backend).with_ready_dir(Some(ready_dir.clone()));

        std::fs::write(ack_dir.join("pod-a"), b"").unwrap();
        assert_eq!(mgr.cleanup_once().await, 1);
        assert_eq!(*restarted_cleaned.lock().unwrap(), vec![100]);
        assert!(
            !registry_root
                .path()
                .join(".udp-ack-required")
                .join("pod-a")
                .exists(),
            "a verified handoff clears the durable pending record"
        );
    }

    #[test]
    fn preflight_probe_checks_required_ip6tables_mangle_table() {
        let probe = preflight_capture_tools_probe(true);
        assert!(probe.contains("command -v ip6tables"));
        assert!(
            probe.contains("ip6tables -t mangle"),
            "IPv6 UDP preflight must probe the mangle table, not only the binary: {probe}"
        );
        assert!(
            !probe.contains("ip6tables -t nat"),
            "UDP preflight must not probe the nat table: {probe}"
        );
    }
}
