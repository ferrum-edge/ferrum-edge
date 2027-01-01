//! Raw UDP datagram proxy with session tracking and optional DTLS encryption.
//!
//! Each UDP proxy binds its own dedicated port. Client datagrams are forwarded
//! to the backend via per-client sessions. Backend replies are forwarded back
//! to the original client address. Sessions are cleaned up after an idle timeout.
//!
//! **Backend DTLS**: When `backend_scheme` is `Dtls`, backend connections are
//! wrapped with DTLS 1.2/1.3 encryption using the `dimpl` crate. The proxy TLS
//! settings (`backend_tls_verify_server_cert`, etc.) control the DTLS handshake.
//!
//! **Frontend DTLS**: When `frontend_dtls_config` is provided, the listener
//! accepts DTLS-encrypted connections from clients instead of plain UDP. Each
//! client gets a dedicated DTLS session with transparent encrypt/decrypt.
//! Decrypted datagrams are forwarded to the backend (plain UDP or DTLS).
//!
//! **Datagram client-address metadata**: when the proxy sets
//! `stream_proxy_protocol: true`, every datagram must arrive wrapped in the
//! authenticated PROXY v2 DGRAM envelope described in
//! [`crate::proxy::datagram_client_address`]. The socket peer stays
//! `direct_client_ip`; the envelope's forwarded address becomes `client_ip`.
//! Anything that does not decode is dropped (issue #3289) — including an
//! envelope minted for another listener (issue #3856) and a duplicate or stale
//! authenticated sequence (issue #3862), both refused at the same single
//! receive boundary, before any session, hook, or backend effect.

#[cfg(all(target_os = "linux", feature = "bench-udp-profile"))]
use crate::udp_profile::BatchField;

use bytes::Bytes;
use dashmap::DashMap;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tracing::{debug, error, info, warn};

use crate::circuit_breaker::{BreakerOutcome, CircuitBreakerCache};
use crate::config::db_backend::NamespacedResourceId;
use crate::config::types::{BackendScheme, Proxy};
use crate::consumer_index::ConsumerIndex;
use crate::dns::DnsCache;
use crate::health_check::HealthChecker;
use crate::load_balancer::{LoadBalancerCache, LoadBalancerCacheInner};
use crate::plugins::{
    CorrelationIdState, Direction, Plugin, PluginResult, ProxyProtocol, StreamBytesKind,
    StreamConnectionContext, StreamTransactionSummary, UdpDatagramContext, UdpDatagramDirection,
    UdpDatagramVerdict, UdpMetadataSink,
};
use crate::proxy::datagram_client_address::{
    DatagramClientAddressGate, DatagramClientIdentity, DatagramMetadataError,
};
use crate::proxy::stream_error::{
    StreamSetupError, StreamSetupKind, TargetTransportRefusals, find_stream_setup_error,
    stream_dns_setup_error,
};
use crate::proxy::target_presence::{SessionTarget, SessionTargetEnd, TargetLookups};
use crate::proxy::udp_port_handoff::UdpPortHold;
use crate::proxy::{HalfOpenProbeGuard, LoadBalancerConnectionGuard};
use crate::request_epoch::{RequestEpoch, RequestEpochStore};

/// Maximum datagram size for UDP forwarding.
const MAX_UDP_DATAGRAM_SIZE: usize = 65535;

/// Canonical identity used at every UDP/DTLS session-admission boundary.
pub fn udp_session_client_ip(client_addr: SocketAddr) -> Arc<str> {
    crate::util::client_identity::canonical_ip_arc(client_addr.ip())
}

/// Typed form of [`udp_session_client_ip`]: the same canonical identity
/// (IPv4-mapped IPv6 folded to IPv4), computed once per session for
/// [`UdpDatagramContext::client_ip_addr`].
#[inline]
pub fn udp_session_client_addr(client_addr: SocketAddr) -> IpAddr {
    crate::util::client_identity::canonical_ip(client_addr.ip())
}

/// Canonical client endpoint for diagnostics. Transport paths retain the raw
/// socket address for reply routing and DTLS demux, but log fields must not
/// split one IPv4 client across native and mapped-IPv6 representations.
#[inline]
fn udp_client_log_addr(client_addr: SocketAddr) -> SocketAddr {
    crate::util::client_identity::canonical_socket_addr(client_addr)
}

/// Count and (rate-limited) report a datagram refused by the client-address
/// metadata gate.
///
/// The record names the field that failed and the socket peer; it never carries
/// payload bytes, tag material, or the forwarded address a hostile sender was
/// trying to assert.
fn record_client_address_metadata_drop(
    metrics: &UdpProxyMetrics,
    proxy_id: &str,
    listen_port: u16,
    socket_peer: SocketAddr,
    error: &DatagramMetadataError,
) {
    metrics
        .client_address_metadata_drops
        .fetch_add(1, Ordering::Relaxed);
    if let Some(suppressed) = metrics
        .client_address_metadata_warn
        .on_event(coarse_epoch_millis())
    {
        warn!(
            proxy_id = %proxy_id,
            listen_port = listen_port,
            peer = %udp_client_log_addr(socket_peer),
            reason = error.reason(),
            suppressed = suppressed,
            "Dropping datagram: client-address metadata refused ({error})"
        );
    }
}

/// Admit one backend→client datagram against the session's remaining
/// per-request amplification budget. Unlimited proxies skip the check — both
/// the explicit `Some(0.0)` operator opt-out and a `None` from a proxy that
/// never ran `normalize_fields()` (a test fixture or an internal constructor),
/// which must not start charging a budget it never had. Empty responses still
/// consume one unit of remaining budget (plain UDP, DTLS, and batched paths
/// share this helper). Drops are rate-limited and never log client addresses,
/// sizes, factors, or payload.
fn admit_udp_response(
    remaining: &AtomicU64,
    factor: Option<f32>,
    len: u64,
    proxy_id: &str,
    listen_port: u16,
) -> bool {
    if crate::udp_amplification::factor_is_unlimited(factor) {
        return true;
    }
    udp_count!(AmplificationChargeCalls, 1);
    if crate::udp_amplification::charge_response_budget(remaining, len) {
        crate::udp_amplification::record_response_allowed();
        true
    } else {
        let n = crate::udp_amplification::record_response_dropped();
        if n == 1 || n.is_multiple_of(100) {
            warn!(
                proxy_id = %proxy_id,
                listen_port,
                drops = n,
                "UDP response dropped: exceeds amplification budget"
            );
        }
        false
    }
}

fn publish_session_request_budget(session: &UdpSession, request_size: u64) {
    if let Some(factor) = session.amplification_factor {
        udp_count!(RequestBudgetCalls, 1);
        crate::udp_amplification::publish_request_budget(
            &session.response_budget_remaining,
            request_size,
            factor,
        );
    }
}

/// Conditions one listener can meet once per datagram or once per session, each
/// with its own [`UdpWarningLog`] so that many events of one kind do not hide the
/// first one of another.
#[derive(Default)]
struct UdpListenerWarnings {
    /// A plain-UDP session could not be set up, or its first datagram could not
    /// be forwarded.
    session_setup: UdpWarningLog,
    /// The circuit breaker of the selected backend was open.
    breaker_open: UdpWarningLog,
    /// The selected target requires a transport a UDP or DTLS proxy cannot
    /// provide.
    target_transport: TargetTransportRefusals,
    /// Mesh `REGISTRY_ONLY` did not admit the selected destination.
    unregistered_destination: UdpWarningLog,
    /// The frontend socket reported an error instead of a datagram.
    frontend_receive: UdpWarningLog,
    /// A reply datagram could not be sent to its client. The batched reply paths
    /// that keep the session alive after such a failure exist only on Linux.
    #[cfg(target_os = "linux")]
    reply_send: UdpWarningLog,
}

/// How often one condition happened on a listener, and the limiter for its warning.
/// The frontend DTLS server uses it for its own conditions.
///
/// A failed setup or handshake frees its session slots right away, so no session limit
/// bounds how often it can happen. The warning is therefore emitted at most once per
/// limiter window, with the running total and the number of records withheld since the
/// last one. The client address rides only on the records that are emitted.
#[derive(Default)]
pub(crate) struct UdpWarningLog {
    limiter: crate::util::atomic_log_rate_limiter::AtomicLogRateLimiter,
    pub(crate) events: AtomicU64,
    /// Events covered by the records emitted so far.
    reported: AtomicU64,
}

/// The accounting an emitted record carries.
pub(crate) struct UdpWarningDue {
    /// Events of this kind on the listener that this record and the earlier ones
    /// cover: the previous record's total, plus `suppressed`, plus this event.
    pub(crate) total: u64,
    /// Events since the previous record that were counted but not logged.
    pub(crate) suppressed: u64,
}

impl UdpWarningLog {
    /// Count one event. `Some` when the caller should log it.
    ///
    /// Reads the precise clock: only a proxy listener keeps the coarse one running,
    /// and a DTLS server can also run without a proxy.
    pub(crate) fn on_event(&self) -> Option<UdpWarningDue> {
        self.events.fetch_add(1, Ordering::Relaxed);
        let suppressed = self
            .limiter
            .on_event(crate::socket_opts::monotonic_now_ms())?;
        // Both numbers come from the one count that the limiter took, so events
        // that other sessions report at the same moment cannot separate them.
        let covered = suppressed.saturating_add(1);
        let total = self
            .reported
            .fetch_add(covered, Ordering::Relaxed)
            .saturating_add(covered);
        Some(UdpWarningDue { total, suppressed })
    }
}

const UDP_TRAFFIC_COUNTER_SHARDS: usize = 16;

#[derive(Default)]
struct UdpTrafficShard {
    datagrams: AtomicU64,
    bytes: AtomicU64,
}

static NEXT_UDP_TRAFFIC_SHARD: AtomicUsize = AtomicUsize::new(0);

#[inline]
fn udp_traffic_shard() -> usize {
    thread_local! {
        static SHARD: usize =
            NEXT_UDP_TRAFFIC_SHARD.fetch_add(1, Ordering::Relaxed)
                & (UDP_TRAFFIC_COUNTER_SHARDS - 1);
    }
    SHARD.with(|&shard| shard)
}

/// Metrics for a single UDP proxy listener.
pub struct UdpProxyMetrics {
    pub active_sessions: AtomicU64,
    /// Bumped with `Release` whenever a session is removed from the listener's
    /// session table so the recv loop's local session cache sweeps expired
    /// `Arc<UdpSession>` pins at the start of its next batch without per-packet
    /// overhead.
    session_eviction_epoch: AtomicU64,
    /// Coalesced wakeup fired on session eviction so an otherwise quiet
    /// listener promptly drops cached expired `Arc<UdpSession>` pins (and their
    /// backend socket FDs) instead of retaining them until the next datagram.
    session_eviction_notify: tokio::sync::Notify,
    /// DTLS demux peers tracked by the frontend DTLS server. Includes peers
    /// that have not completed the handshake yet.
    pub dtls_demux_sessions: Arc<AtomicU64>,
    // Listener-local accounting below is internal (issue #7186): it backs
    // tests and in-process diagnostics and is not an exported Prometheus or
    // admin metric. Operators read UDP traffic through the stream transaction
    // summaries and `ferrum_stream_*` metrics instead.
    pub total_sessions: AtomicU64,
    /// Cache-line-padded sharded datagram/byte counters eliminating cross-core
    /// atomic contention across concurrent per-session reply tasks and the
    /// listener recv loop.
    traffic_out: [crossbeam_utils::CachePadded<UdpTrafficShard>; UDP_TRAFFIC_COUNTER_SHARDS],
    /// Client→backend datagrams dropped because a session's bounded
    /// `on_udp_datagram` ingress queue was full or closed. Fail-closed:
    /// overload never bypasses required hooks.
    pub hook_ingress_drops: AtomicU64,
    /// Payload bytes retained across all established-session hook queues and
    /// in-flight hook awaits for this listener. Used as a listener-wide
    /// admission budget.
    hook_ingress_queued_bytes: AtomicUsize,
    /// Client→backend datagrams dropped because a session's bounded
    /// backend-send writer was full or already closing (issue #5045). This is
    /// gateway backpressure, never a policy refusal.
    pub egress_queue_drops: AtomicU64,
    /// Client→backend sends handed to a per-session writer because the
    /// connected backend socket was not immediately writable, or because the
    /// backend leg terminates DTLS. Separates real local socket pressure from
    /// queue drops.
    pub egress_handoffs: AtomicU64,
    /// Backend send failures observed by a per-session egress writer. The
    /// inline fast path reports its own errors to the receive loop instead.
    pub egress_send_errors: AtomicU64,
    /// Payload bytes retained across all per-session egress writers on this
    /// listener. Used as a listener-wide admission budget.
    egress_queued_bytes: AtomicUsize,
    /// Datagrams dropped by the client-address metadata gate: untrusted peer,
    /// missing/failed authentication, malformed envelope, a binding that names
    /// another listener, a duplicate/stale/malformed freshness record, replay
    /// state exhaustion, or a forwarded client that disagreed with the
    /// established session. Every one of these is a fail-closed refusal, never a
    /// fallback
    /// to the socket peer. This is internal listener-local accounting shared
    /// with the frontend DTLS demuxer so both datagram paths report one
    /// counter; it is not an exported Prometheus or admin metric.
    pub client_address_metadata_drops: Arc<AtomicU64>,
    /// Bounds the per-listener rate of the metadata-drop warning so a hostile
    /// flood cannot turn one dropped datagram into one log record.
    client_address_metadata_warn: crate::util::atomic_log_rate_limiter::AtomicLogRateLimiter,
    /// Gateway-wide per-effective-source-IP session admission
    /// (`FERRUM_UDP_MAX_SESSIONS_PER_IP`, issue #4544).
    ///
    /// A HANDLE to the ONE map `ProxyState` owns: a per-listener copy would let
    /// one source hold `max` sessions on every listener. `Default` is the
    /// disabled dimension, which is what standalone/test constructors get.
    pub per_ip_admission: crate::proxy::PerIpStreamAdmission,
    /// Sessions refused at slot reservation because the effective source IP
    /// already held `FERRUM_UDP_MAX_SESSIONS_PER_IP` sessions. Fixed
    /// cardinality: one listener-local counter, never labelled by client
    /// address.
    pub per_ip_rejections: AtomicU64,
    /// Rate-limited warnings for conditions that can repeat once per datagram or
    /// once per session.
    warnings: UdpListenerWarnings,
}

impl Default for UdpProxyMetrics {
    fn default() -> Self {
        Self {
            active_sessions: AtomicU64::new(0),
            session_eviction_epoch: AtomicU64::new(0),
            session_eviction_notify: tokio::sync::Notify::new(),
            dtls_demux_sessions: Arc::new(AtomicU64::new(0)),
            total_sessions: AtomicU64::new(0),
            traffic_out: std::array::from_fn(|_| {
                crossbeam_utils::CachePadded::new(UdpTrafficShard::default())
            }),
            hook_ingress_drops: AtomicU64::new(0),
            hook_ingress_queued_bytes: AtomicUsize::new(0),
            egress_queue_drops: AtomicU64::new(0),
            egress_handoffs: AtomicU64::new(0),
            egress_send_errors: AtomicU64::new(0),
            egress_queued_bytes: AtomicUsize::new(0),
            client_address_metadata_drops: Arc::new(AtomicU64::new(0)),
            client_address_metadata_warn:
                crate::util::atomic_log_rate_limiter::AtomicLogRateLimiter::default(),
            per_ip_admission: crate::proxy::PerIpStreamAdmission::default(),
            per_ip_rejections: AtomicU64::new(0),
            warnings: UdpListenerWarnings::default(),
        }
    }
}

impl UdpProxyMetrics {
    /// Build listener metrics carrying the gateway-wide per-source-IP session
    /// admission handle. Observability counters remain listener-local.
    pub fn with_per_ip_admission(per_ip_admission: crate::proxy::PerIpStreamAdmission) -> Self {
        Self {
            per_ip_admission,
            ..Default::default()
        }
    }

    /// Record settled outbound datagrams and bytes into the calling thread's
    /// cache-line-padded shard.
    #[inline]
    pub fn record_datagrams_out(&self, datagrams: u64, bytes: u64) {
        let shard = &self.traffic_out[udp_traffic_shard()];
        shard.datagrams.fetch_add(datagrams, Ordering::Relaxed);
        shard.bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Sum settled outbound datagrams across all shards.
    pub fn datagrams_out(&self) -> u64 {
        self.traffic_out
            .iter()
            .map(|shard| shard.datagrams.load(Ordering::Relaxed))
            .fold(0u64, u64::wrapping_add)
    }

    /// Sum settled outbound bytes across all shards.
    pub fn bytes_out(&self) -> u64 {
        self.traffic_out
            .iter()
            .map(|shard| shard.bytes.load(Ordering::Relaxed))
            .fold(0u64, u64::wrapping_add)
    }

    #[inline]
    fn note_session_evicted(&self) {
        self.session_eviction_epoch.fetch_add(1, Ordering::Release);
        self.session_eviction_notify.notify_one();
    }
}

/// Emit a rate-limited warning for a session refused by the per-source-IP
/// admission bound (first refusal, then every 100th).
///
/// Deliberately omits the client address: this is a hostile-source path, so the
/// log record must stay fixed-cardinality just like the counter it reads.
fn record_udp_per_ip_rejection(metrics: &UdpProxyMetrics, proxy_id: &str, listen_port: u16) {
    let n = metrics.per_ip_rejections.fetch_add(1, Ordering::Relaxed) + 1;
    if n == 1 || n.is_multiple_of(100) {
        warn!(
            proxy_id = %proxy_id,
            listen_port,
            limit = metrics.per_ip_admission.max,
            rejections = n,
            "UDP/DTLS session refused: per-source-IP session limit reached"
        );
    }
}

/// Connected plain-UDP backend socket wrapper.
///
/// On Unix, [`Self::try_send`] issues a direct non-blocking `libc::send(2)`
/// without touching Tokio's `ScheduledIo` readiness word, eliminating
/// cross-core cache-line bouncing between ingress `try_send` and the reply
/// task's `epoll` `READABLE` updates while preserving exact `WouldBlock` and
/// async `send` behavior.
#[derive(Clone)]
struct UdpBackendSocket(Arc<UdpSocket>);

impl UdpBackendSocket {
    #[inline]
    fn try_send(&self, data: &[u8]) -> std::io::Result<usize> {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let ret = unsafe {
                libc::send(
                    self.0.as_raw_fd(),
                    data.as_ptr() as *const libc::c_void,
                    data.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if ret >= 0 {
                Ok(ret as usize)
            } else {
                Err(std::io::Error::last_os_error())
            }
        }
        #[cfg(not(unix))]
        {
            self.0.try_send(data)
        }
    }

    #[inline]
    async fn send(&self, data: &[u8]) -> std::io::Result<usize> {
        self.0.send(data).await
    }
}

/// A UDP session tracking a single client's connection to a backend.
///
/// `#[repr(C)]` packs every hot ingress-path field into the opening cache lines
/// (keeping ~100+ active sessions resident in L1D), isolates cross-core
/// `response_budget_remaining` and reply-side `bytes_received` onto independent
/// `CachePadded` lines to prevent false sharing, and relegates cold
/// disconnect/teardown metadata to the tail.
#[repr(C)]
struct UdpSession {
    // ── Hot ingress cache lines (read-mostly + ingress-only) ────────────────
    /// Plain UDP backend socket. `None` when using DTLS (traffic goes through `dtls_conn`).
    backend_socket: Option<UdpBackendSocket>,
    /// DTLS connection wrapping the backend socket (set when `backend_scheme == Dtls`).
    dtls_conn: Option<Arc<crate::dtls::DtlsConnection>>,
    /// Datagrams this session's egress writer owns: queued in the channel plus
    /// the one whose send is in flight. NON-ZERO IS THE FIFO FENCE — while the
    /// writer owns anything, the listener's `try_send` fast path must queue
    /// behind it, or a later datagram would overtake an earlier one on the wire.
    egress_inflight: AtomicUsize,
    /// Last packet activity on a process-monotonic clock (coarse millis).
    /// Never derived from wall/UTC time — NTP corrections must not freeze or
    /// prematurely fire idle expiry.
    last_activity: AtomicU64,
    bytes_sent: AtomicU64,
    datagram_plugins: Arc<[Arc<dyn Plugin>]>,
    /// Copied from the proxy at session admission. `None` skips the guard.
    amplification_factor: Option<f32>,
    /// Set to `true` by the idle-cleanup task immediately before the
    /// session is removed from the session map. The recv-loop
    /// `last_client` fast path checks this flag and falls through to
    /// session creation when it sees an expired session, so
    /// a cached `Arc<UdpSession>` that survived the map removal can't
    /// keep routing traffic through an orphaned backend leg. Without
    /// this gate the fast path serves stale sessions for as long as
    /// the cache holds them, which silently bypasses the configured
    /// `udp_idle_timeout_seconds`.
    expired: std::sync::atomic::AtomicBool,
    /// Set by idle cleanup before [`Self::stop_notify`] so the reply task can
    /// observe stop either via this flag (register-then-check) or via the
    /// permit stored by [`signal_udp_reply_task_stop`]. Also observed by the
    /// hook-ingress worker (flag only — that worker must not wait on
    /// [`Self::stop_notify`]).
    stop_reply_task: std::sync::atomic::AtomicBool,
    /// Set by teardown so a late datagram cannot respawn an egress writer for a
    /// session that is already being retired.
    egress_closed: std::sync::atomic::AtomicBool,
    /// Authenticated forwarded client this session was admitted with, when the
    /// listener runs the datagram client-address gate. Later datagrams from the
    /// same socket peer must carry the same value; a different one is dropped
    /// rather than silently attributed to this session's identity.
    forwarded_client: Option<SocketAddr>,
    /// Local destination IP captured from IP(v6)_PKTINFO cmsg on the first
    /// inbound datagram that exposes one. Used as the reply source address on
    /// send so the kernel can skip the routing-table lookup and return traffic
    /// exits the same interface the client targeted. Written once via
    /// `OnceLock::set`; reads are lock-free atomic loads. Empty when pktinfo
    /// is disabled, unsupported, or the first datagram did not carry a cmsg
    /// (e.g., it came through tokio's cmsg-less `recv_from`).
    local_addr: std::sync::OnceLock<crate::socket_opts::PktinfoLocal>,
    /// Exact Service destination ownership pinned at admission for a shared
    /// NodeWaypoint listener. The router republishes in place, so every late
    /// client forward and backend reply revalidates this capability against
    /// the current table before emitting traffic.
    node_waypoint_destination: Option<NodeWaypointUdpSessionDestination>,
    /// NodeWaypoint source-workload attribution pinned at admission (issue
    /// #3286). `None` only for non-NodeWaypoint listeners. NodeWaypoint sessions
    /// retain state even when mesh-wide-only policy admits an unattributable
    /// source, so every subsequent datagram is fenced by the exact accepted
    /// mesh-slice policy generation and either still resolves to the pinned
    /// binding/miss or ends the session. Pod churn, interface reuse, registry
    /// removal, and policy-only updates therefore cannot keep relaying under
    /// stale evidence.
    node_waypoint_source: Option<NodeWaypointUdpSessionSource>,
    /// Absolute authorization lifetime of the credential that admitted this
    /// plain-UDP session, plus the once-only settlement latch shared with the
    /// post-admission setup stages (issue #3816).
    ///
    /// `None` for an unauthenticated session — no principal was admitted, so
    /// there is no authorization lifetime to bound, and every datagram path
    /// below short-circuits without reading a clock.
    authorization: Option<UdpSessionAuthorization>,

    // ── Cache-line isolated cross-core / reply-side atomics ─────────────────
    /// Remaining backend→client payload-byte budget. Each policy-admitted
    /// client datagram **accrues** its per-request budget onto this slot
    /// (saturating, capped at a fixed multiple of one request's budget) and
    /// every response datagram charges it, so an in-flight reply is charged
    /// against the budget its request earned rather than a later request's.
    /// Lives on the session (not the backend) so weighted multi-backend
    /// selection cannot reset or multiply the budget.
    /// Cache-line padded to prevent false sharing with read-mostly session
    /// metadata and ingress-only counters.
    response_budget_remaining: crossbeam_utils::CachePadded<AtomicU64>,
    bytes_received: crossbeam_utils::CachePadded<AtomicU64>,

    // ── Cold metadata, hooks, and teardown state ────────────────────────────
    /// Session creation on the same monotonic clock used by `last_activity`.
    /// `duration_ms` in disconnect summaries is `disconnected − created` on
    /// this clock; wall timestamps are stored separately for rendering.
    created_at: AtomicU64,
    /// Civil/UTC connect time for human-readable `timestamp_connected` only.
    connected_wall_at: crate::time_compat::UtcTimestamp,
    /// Backend target for logging (e.g., "10.0.2.10:5353").
    backend_target: String,
    /// Follows that target through later configuration and discovery. Locked
    /// only by the periodic session cleanup, never for a datagram. `None` only
    /// for directly constructed test sessions.
    route_target: Option<std::sync::Mutex<SessionTarget>>,
    /// DNS-resolved IP address of the backend for logging.
    backend_resolved_ip: String,
    /// SNI hostname extracted from the first DTLS ClientHello during passthrough mode.
    sni_hostname: Option<String>,
    /// Identified consumer username (gateway Consumer or external identity) resolved
    /// during `on_stream_connect`. Carried to `on_stream_disconnect` for logging.
    consumer_username: Option<String>,
    /// Namespace of `consumer_username`, carried to the disconnect summary for
    /// billing (GHSA-q9vj-rf66-3j58).
    principal_origin: Option<crate::plugins::utils::principal::PrincipalOrigin>,
    /// Authentication mechanism that succeeded, carried to `on_stream_disconnect`.
    auth_method: Option<&'static str>,
    /// Plugin metadata from on_stream_connect, carried to on_stream_disconnect.
    metadata: std::sync::Mutex<crate::plugins::MetadataMap>,
    /// Per-instance execution-trigger decisions taken during
    /// `on_stream_connect`, carried so `on_stream_disconnect` agrees. Opaque and
    /// immutable for the session's lifetime — unlike `metadata`, no plugin can
    /// write it.
    plugin_trigger_decisions: crate::plugins::StreamTriggerDecisions,
    /// Immutable authoritative correlation ownership captured after admission.
    /// Per-datagram hooks mutate only `metadata`; disconnect-summary construction
    /// re-projects this state after cloning that final writable map.
    correlation_ids: CorrelationIdState,
    /// Ends this session when its proxy's datagram-hook policy changes after
    /// admission. `None` only for directly constructed test sessions.
    datagram_policy_fence: Option<UdpDatagramPolicyFence>,
    /// Plugins and proxy metadata resolved from the RequestEpoch used to create this session.
    ///
    /// Declared after `datagram_plugins` and `datagram_policy_fence`, which hold
    /// some of the same plugins: fields drop in order, so the last reference a
    /// session holds to a retired plugin is released through this guard.
    plugins: crate::proxy::relay_shards::DropArcOnMainRuntime<Vec<Arc<dyn Plugin>>>,
    datagram_client_ip: Arc<str>,
    /// Typed form of `datagram_client_ip`, computed once at admission.
    datagram_client_addr: IpAddr,
    datagram_proxy_id: Arc<str>,
    datagram_proxy_name: Option<Arc<str>>,
    /// Nature of the per-datagram payloads this (plain-UDP-frontend) session
    /// hands to `on_udp_datagram`: `PlaintextWire` for plain UDP, or
    /// `EncryptedWire` for passthrough proxies that forward ciphertext. The
    /// DTLS-terminating frontend path reports `DecryptedApp` inline instead.
    datagram_payload_kind: StreamBytesKind,
    proxy_id: String,
    proxy_name: Option<String>,
    /// Ownership generation captured at UDP/DTLS session admission.
    proxy_lifecycle_generation: Option<u64>,
    proxy_namespace: String,
    backend_scheme: BackendScheme,
    listen_port: u16,
    idle_timeout_ms: u64,
    /// Per-session **reply-task** stop wake. Signaled with `Notify::notify_one`
    /// (permit storing) so a store+notify cannot be lost if the reply task has
    /// not yet registered a waiter between loop-top checks. Dedicated to the
    /// backend reply task: a second waiter (for example the hook-ingress
    /// worker) would steal the single `notify_one` permit and leave `recv`
    /// blocked after cleanup.
    stop_notify: Arc<tokio::sync::Notify>,
    /// RAII guard that increments [`crate::overload::OverloadState::active_connections`]
    /// on construction and decrements on drop. Each UDP session counts as one
    /// connection toward the global pressure-shedding threshold so pure-UDP
    /// gateways and mixed deployments contribute correctly to overload state
    /// (parity with TCP/H3, which carry their own `ConnectionGuard` in the
    /// per-connection task). Removal paths take the guard before the final
    /// `Arc<UdpSession>` drops so listener-local caches cannot pin the global
    /// overload counter past session expiry.
    overload_guard: std::sync::Mutex<Option<crate::overload::ConnectionGuard>>,
    /// RAII guard that increments the load balancer's active-connection gauge
    /// for the selected backend target on construction and decrements it on
    /// drop, so `least_connections` distributes UDP/DTLS sessions instead of
    /// pinning every one to the first healthy target (issue #4514). `None` for
    /// direct-backend proxies, which own no balancer.
    ///
    /// Released through the SAME take-before-final-removal path as
    /// [`Self::overload_guard`] ([`Self::release_session_guards`]) so listener-local
    /// caches cannot pin the gauge past session expiry, and so there is exactly
    /// one eager release path rather than two.
    lb_guard: std::sync::Mutex<Option<LoadBalancerConnectionGuard>>,
    /// RAII guard holding this session's per-effective-source-IP slot
    /// (`FERRUM_UDP_MAX_SESSIONS_PER_IP`, issue #4544). `None` when the
    /// dimension is disabled.
    ///
    /// Released through the SAME take-before-final-removal path as
    /// [`Self::overload_guard`] and [`Self::lb_guard`]
    /// ([`Self::release_session_guards`]), so the counter cannot leak on idle
    /// expiry, authorization-lifetime expiry, or listener shutdown, and a
    /// listener-local session cache cannot pin a source's budget past session
    /// expiry.
    per_ip_guard: std::sync::Mutex<Option<crate::proxy::PerIpConnectionGuard>>,
    /// Bounded client→backend ingress channel for sessions that run
    /// `on_udp_datagram` hooks. The shared listener recv loop enqueues here
    /// (never awaits hooks) so a slow Redis/I/O-bound plugin for one client
    /// cannot stall every other session on the listener. `None` when the
    /// session has no datagram hooks (inline forward path). Taken on session
    /// expiry/stop so the per-session worker observes channel close promptly.
    hook_ingress_tx: std::sync::Mutex<Option<mpsc::Sender<Bytes>>>,
    /// Bytes currently queued in [`Self::hook_ingress_tx`], shared with the
    /// ingress worker so the recv loop can enforce a per-session byte cap
    /// without walking the channel.
    hook_ingress_queued_bytes: Arc<AtomicUsize>,
    /// Dedicated cancellation wake for an in-flight datagram hook. Unlike
    /// `stop_notify`, this is not shared with the backend reply task.
    hook_ingress_stop_notify: Arc<tokio::sync::Notify>,
    /// Wakes the setup task that still forwards the datagrams it retained. It
    /// is the only waiter; see [`Self::retired`].
    setup_stop_notify: tokio::sync::Notify,
    /// Bounded client→backend backend-send writer (issue #5045). `None` until
    /// this session first has to hand a send off — a `WouldBlock` on the
    /// connected backend socket, or DTLS origination — so an uncongested plain
    /// UDP session never allocates the channel and never spawns the task.
    /// Taken by teardown so the worker observes channel close promptly.
    egress_tx: std::sync::Mutex<Option<mpsc::Sender<UdpEgressDatagram>>>,
    /// Payload bytes this session's egress writer owns, charged at admission
    /// and released when the datagram leaves the writer.
    egress_queued_bytes: AtomicUsize,
}

/// The admitted plain-UDP session's absolute authorization plan and its
/// once-only settlement latch.
///
/// The plan is anchored at session admission and NEVER refreshed by relayed
/// datagrams: continuous traffic cannot extend an admitted credential's
/// authorized lifetime. The latch is shared (an `Arc` internally) with the
/// post-admission setup stages, so exactly one termination is counted and
/// exactly one bounded class is stamped no matter which phase — setup, the
/// client→backend direction, or the backend reply task — observed the expiry
/// first.
#[derive(Debug, Clone)]
struct UdpSessionAuthorization {
    plan: crate::proxy::auth_lifetime::StreamAuthDeadline,
    latch: crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
}

/// Source evidence pinned by an admitted NodeWaypoint UDP/DTLS session.
/// Keeping the resolver beside the binding lets both client datagrams and
/// backend replies revalidate against the current registry AND live slice.
#[derive(Clone)]
struct NodeWaypointUdpSessionSource {
    scoping: crate::proxy::node_waypoint_udp_identity::NodeWaypointUdpSourceScoping,
    /// Present when admission attributed the source to an enrolled pod. `None`
    /// is still stateful: mesh-wide-only policy may admit an unattributable
    /// source, but the miss and policy generation below remain pinned so a
    /// later scoped-policy update cannot leave that session on the old chain.
    binding: Option<Arc<crate::proxy::node_waypoint_udp_identity::NodeWaypointUdpSourceBinding>>,
    ingress_ifindex: Option<u32>,
    policy_generation: u64,
    unresolved_refusal:
        Option<crate::proxy::node_waypoint_udp_identity::NodeWaypointUdpSourceRefusal>,
}

/// Destination evidence pinned by an admitted shared-listener UDP session.
/// Unlike the source-workload fence, this is absent on ordinary listeners and
/// on the single-claimant direct-node-address boundary.
#[derive(Clone)]
struct NodeWaypointUdpSessionDestination {
    router: Arc<crate::proxy::node_waypoint_udp_destination::NodeWaypointUdpDestinationRouter>,
    destination: IpAddr,
    owner: Arc<NamespacedResourceId>,
}

impl NodeWaypointUdpSessionDestination {
    #[inline]
    fn revalidate(
        &self,
    ) -> Result<(), crate::proxy::node_waypoint_udp_destination::NodeWaypointUdpDestinationRefusal>
    {
        self.router
            .revalidate_owner(self.destination, self.owner.as_ref())
            .map(|_| ())
            .map_err(|(refusal, _)| refusal)
    }
}

impl NodeWaypointUdpSessionSource {
    fn revalidate(
        &self,
        ingress_ifindex: Option<u32>,
        source: IpAddr,
    ) -> Result<(), crate::proxy::node_waypoint_udp_identity::NodeWaypointUdpSourceRefusal> {
        if let Some(binding) = self.binding.as_deref() {
            self.scoping.revalidate_at_policy_generation(
                binding,
                self.policy_generation,
                ingress_ifindex,
                source,
            )
        } else {
            self.scoping.revalidate_unattributed(
                self.policy_generation,
                self.unresolved_refusal.unwrap_or(
                    crate::proxy::node_waypoint_udp_identity::NodeWaypointUdpSourceRefusal::AttributionChanged,
                ),
                ingress_ifindex,
                source,
            )
        }
    }

    /// Re-authorize a datagram whose ingress interface is the DATAGRAM's, not
    /// the session's. A UDP session is keyed by a forgeable source tuple, so a
    /// refusal here must not be allowed to end a session whose own pinned
    /// evidence is still current. The classification itself lives in
    /// [`crate::proxy::node_waypoint_udp_identity`].
    fn revalidate_datagram(
        &self,
        ingress_ifindex: Option<u32>,
        source: IpAddr,
    ) -> Result<(), crate::proxy::node_waypoint_udp_identity::NodeWaypointUdpDatagramVerdict> {
        let pinned_iface = self.ingress_ifindex;
        if let Some(binding) = self.binding.as_deref() {
            return self.scoping.revalidate_datagram_at_policy_generation(
                binding,
                self.policy_generation,
                pinned_iface,
                ingress_ifindex,
                source,
            );
        }

        // For an unattributable session the ingress interface is still exact
        // kernel evidence. A forged tuple arriving on a different interface is
        // dropped alone when the session's own pinned miss remains current; it
        // must not become a cross-workload teardown primitive.
        if ingress_ifindex != pinned_iface {
            return match self.revalidate(pinned_iface, source) {
                Ok(()) => Err(
                    crate::proxy::node_waypoint_udp_identity::NodeWaypointUdpDatagramVerdict::DropDatagram(
                        self.scoping.record_attribution_changed(),
                    ),
                ),
                Err(refusal) => Err(
                    crate::proxy::node_waypoint_udp_identity::NodeWaypointUdpDatagramVerdict::CloseSession(
                        refusal,
                    ),
                ),
            };
        }
        self.revalidate(ingress_ifindex, source).map_err(
            crate::proxy::node_waypoint_udp_identity::NodeWaypointUdpDatagramVerdict::CloseSession,
        )
    }
}

/// Datagram-hook policy fence for one established UDP/DTLS session.
///
/// A session binds its datagram-hook list ONCE, at first-datagram admission,
/// from one plugin-cache generation (issue #3734 trigger decisions belong to
/// that generation too). Without a fence, a reload that adds, removes, or
/// reconfigures a datagram hook on the session's proxy — for example
/// tightening `udp_rate_limiting` during a flood — never reached a flow that
/// keeps sending, because every admitted datagram refreshes its idle timer.
///
/// The fence compares the published configuration generation with the last
/// one it verified: two atomic loads (the session's verified generation and the
/// store's published mirror) while nothing changed, so the
/// per-datagram path stays allocation-, lock-, and hash-free. When the
/// generation moves it reads, through an `ArcSwap` guard, the proxy's CURRENT
/// datagram-hook policy digest — precomputed when the plugin cache built the
/// entry from the plugin configs' ids, triggers, priorities, and config
/// documents (`plugin_cache::udp_datagram_policy_digest`) — and compares it
/// with the admission digest. A reload that leaves the proxy's datagram-hook
/// configs unchanged (an unrelated delta, or a full rebuild that reconstructs
/// identical instances) re-verifies and the session continues; a real policy
/// change ends the session so the client's next datagram is admitted —
/// stream-connect chain, trigger decisions, and hook list — under the current
/// generation.
pub(crate) struct UdpDatagramPolicyFence {
    store: Arc<RequestEpochStore>,
    namespace: String,
    proxy_id: String,
    /// Digest of the proxy's datagram-hook policy in the admission generation.
    admitted_digest: crate::plugin_cache::UdpDatagramPolicyDigest,
    /// Pins the admission generation's instances: an instance that contributes
    /// `Arc` identity (not built through the cache funnel) to the digest must
    /// not be freed and its address reused while the session compares against it.
    _admitted_plugins: Arc<Vec<Arc<dyn Plugin>>>,
    verified_generation: AtomicU64,
}

impl UdpDatagramPolicyFence {
    pub(crate) fn new(
        store: Arc<RequestEpochStore>,
        admission_epoch: &RequestEpoch,
        namespace: &str,
        proxy_id: &str,
        admitted_plugins: Arc<Vec<Arc<dyn Plugin>>>,
    ) -> Self {
        Self {
            store,
            namespace: namespace.to_owned(),
            proxy_id: proxy_id.to_owned(),
            admitted_digest: admission_epoch
                .plugin_cache
                .udp_datagram_policy_digest(namespace, proxy_id),
            _admitted_plugins: admitted_plugins,
            verified_generation: AtomicU64::new(admission_epoch.config_generation()),
        }
    }

    /// Whether the session's admitted datagram hooks are still the proxy's
    /// current ones.
    #[inline]
    pub(crate) fn is_current(&self) -> bool {
        let verified = self.verified_generation.load(Ordering::Acquire);
        if self.store.published_config_generation() == verified {
            return true;
        }
        self.reverify(verified)
    }

    #[cold]
    fn reverify(&self, verified: u64) -> bool {
        self.store.with_current(|epoch| {
            let generation = epoch.config_generation();
            if generation == verified {
                return true;
            }
            let current = epoch
                .plugin_cache
                .udp_datagram_policy_digest(&self.namespace, &self.proxy_id);
            if current != self.admitted_digest {
                return false;
            }
            self.verified_generation
                .fetch_max(generation, Ordering::AcqRel);
            true
        })
    }
}

/// Error recorded when a session ends because its proxy's datagram-hook policy
/// changed after admission.
pub(crate) fn udp_datagram_policy_changed_error() -> anyhow::Error {
    anyhow::anyhow!(
        "UDP datagram plugin policy for this proxy changed after session admission; \
         closing the session so the next datagram is admitted under the current policy"
    )
}

impl UdpSession {
    /// Revalidate the session's admission-time capabilities before a side
    /// effect, retiring the session fail-closed when one no longer holds:
    /// NodeWaypoint destination ownership (removal or reownership) and the
    /// datagram-hook policy generation ([`UdpDatagramPolicyFence`]). The reply
    /// task remains the identity-aware map remover and accounting owner; flag
    /// + wake prevents any further send.
    fn revalidate_destination(&self) -> Result<(), anyhow::Error> {
        if let Some(fence) = self.datagram_policy_fence.as_ref()
            && !fence.is_current()
        {
            self.expired.store(true, Ordering::Release);
            signal_udp_reply_task_stop(&self.stop_reply_task, self.stop_notify.as_ref());
            self.close_hook_ingress();
            return Err(udp_datagram_policy_changed_error());
        }
        let Some(destination) = self.node_waypoint_destination.as_ref() else {
            return Ok(());
        };
        if let Err(refusal) = destination.revalidate() {
            destination
                .router
                .warn_session_refusal(&self.proxy_id, refusal);
            self.expired.store(true, Ordering::Release);
            signal_udp_reply_task_stop(&self.stop_reply_task, self.stop_notify.as_ref());
            self.close_hook_ingress();
            return Err(anyhow::anyhow!(
                "NodeWaypoint UDP destination ownership no longer valid ({})",
                refusal.as_str()
            ));
        }
        Ok(())
    }

    /// Why this session must end with its target, if it must. A session that is
    /// already being retired keeps the reason it has.
    fn target_end(
        &self,
        lookups: &mut TargetLookups<'_>,
        now: Instant,
    ) -> Option<SessionTargetEnd> {
        if self.expired.load(Ordering::Acquire) {
            return None;
        }
        self.route_target
            .as_ref()?
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .check(lookups, now)
    }

    /// The bounded termination class when this session's authorization
    /// lifetime has elapsed, WITHOUT settling anything.
    ///
    /// One monotonic instant comparison for an authenticated session and a
    /// single `Option` discriminant test for an unauthenticated one, so the
    /// unauthenticated plain-UDP datagram path never consults a clock and is
    /// byte-for-byte what it was.
    #[inline]
    fn authorization_expired_now(
        &self,
    ) -> Option<crate::proxy::auth_lifetime::StreamAuthTermination> {
        let authorization = self.authorization.as_ref();
        udp_reply_expired_at_commit(authorization.map(|authorization| authorization.plan))
    }

    /// Settle this session's authorization expiry exactly once.
    ///
    /// Returns `true` for the FIRST caller only — the one that recorded the
    /// fixed-cardinality `stream_udp` counter and stamped the bounded class
    /// into the session metadata that `build_udp_stream_summary` reads. Every
    /// later caller pays only the latch's compare-exchange, so a datagram
    /// burst arriving between expiry and teardown never takes the metadata
    /// mutex.
    fn settle_authorization_expiry(
        &self,
        termination: crate::proxy::auth_lifetime::StreamAuthTermination,
    ) -> bool {
        let Some(authorization) = self.authorization.as_ref() else {
            return false;
        };
        settle_stream_udp_auth_expiry(termination, &authorization.latch, &self.metadata)
    }

    /// The bounded class this session was terminated with, if the
    /// authorization contract ended it. Read at reply-task exit so the
    /// disconnect summary reports the security decision whichever direction
    /// observed it.
    fn observed_authorization_termination(
        &self,
    ) -> Option<crate::proxy::auth_lifetime::StreamAuthTermination> {
        self.authorization.as_ref()?.latch.observed()
    }

    /// Hot-path authorization gate for one client→backend datagram.
    ///
    /// Returns the bounded termination class when this datagram must be
    /// refused. The FIRST observer also wakes the backend reply task, which
    /// owns the single teardown (map removal, socket/task/channel close,
    /// overload + active-session release, disconnect summary) — so an elapsed
    /// deadline drops the datagram immediately instead of waiting for a timer
    /// task to be scheduled.
    fn refuse_if_authorization_expired(
        &self,
    ) -> Option<crate::proxy::auth_lifetime::StreamAuthTermination> {
        let termination = self.authorization_expired_now()?;
        if self.settle_authorization_expiry(termination) {
            // Permit-storing wake: the reply task may be parked in `recv` with
            // no backend datagram coming, and teardown must not wait for one.
            signal_udp_reply_task_stop(&self.stop_reply_task, self.stop_notify.as_ref());
        }
        Some(termination)
    }

    /// Eagerly release every per-session RAII guard — the global overload
    /// connection count, the load balancer's active-connection gauge for the
    /// selected target, and the per-source-IP session slot. One function so
    /// they can never diverge; all are idempotent, and all are also released by
    /// `Drop` if a teardown path never reaches here.
    fn release_session_guards(&self) {
        let mut guard = self
            .overload_guard
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.take();
        let mut lb_guard = self
            .lb_guard
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        lb_guard.take();
        let mut per_ip_guard = self
            .per_ip_guard
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        per_ip_guard.take();
    }

    /// Drop the hook-ingress sender so an idle per-session worker wakes from
    /// `recv` and exits without waiting for further client datagrams. This is
    /// the worker's cancellation / idle-wake path (paired with reply-task stop
    /// and session expiry). It must not share [`Self::stop_notify`].
    ///
    /// Also closes the bounded backend-send writer: both are per-session
    /// client→backend workers, neither may outlive the session, and routing
    /// both through this ONE call is what keeps every existing teardown site
    /// (idle cleanup, reply-task exit, expiry, listener shutdown) exactly-once
    /// correct for the writer without a second closing contract to keep in step.
    fn close_hook_ingress(&self) {
        let mut guard = self
            .hook_ingress_tx
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.take();
        // `notify_one` stores a permit if the worker is between its stop-flag
        // check and registering the hook-cancellation waiter.
        udp_count!(HookNotifyCalls, 1);
        self.hook_ingress_stop_notify.notify_one();
        drop(guard);
        self.setup_stop_notify.notify_one();
        self.close_egress_writer();
    }

    /// Wait until this session is being torn down.
    ///
    /// Every teardown marks the session before it calls
    /// [`Self::close_hook_ingress`], and `notify_one` keeps its permit, so the
    /// one waiter cannot miss it.
    async fn retired(&self) {
        while !self.stop_reply_task.load(Ordering::Acquire) && !self.expired.load(Ordering::Acquire)
        {
            self.setup_stop_notify.notified().await;
        }
    }

    /// Drop the egress-writer sender so an idle per-session backend-send worker
    /// wakes from `recv` and exits, and fence off any respawn for this
    /// generation. Idempotent, and also reached from the worker's own exit.
    fn close_egress_writer(&self) {
        self.egress_closed.store(true, Ordering::Release);
        let mut guard = self
            .egress_tx
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.take();
    }

    /// `true` while this session's egress writer still owns at least one
    /// datagram (queued or in flight).
    ///
    /// One atomic load on the datagram fast path. When it is set, the listener
    /// MUST queue rather than `try_send`: a socket that became writable again
    /// would otherwise let a newly arrived datagram overtake the ones already
    /// waiting in this session's FIFO. The count is released only after a
    /// dequeued datagram's send has settled, so it stays set across the
    /// in-flight send too.
    #[inline]
    fn egress_writer_engaged(&self) -> bool {
        self.egress_inflight.load(Ordering::Acquire) > 0
    }
}

/// Signal a UDP backend reply task to exit without waiting for backend traffic.
///
/// Stores the stop flag, then wakes with `Notify::notify_one` so a permit is
/// retained when the reply task has not yet registered a waiter. Paired with
/// [`udp_reply_recv_until_stop`]'s register-then-check ordering, store+notify
/// cannot be missed in the gap that previously lost `notify_waiters` wakes.
pub(crate) fn signal_udp_reply_task_stop(
    stop_flag: &std::sync::atomic::AtomicBool,
    stop_notify: &tokio::sync::Notify,
) {
    stop_flag.store(true, std::sync::atomic::Ordering::Release);
    udp_count!(ReplyNotifyCalls, 1);
    stop_notify.notify_one();
}

/// Wait until listener or global shutdown flips true.
///
/// Composed into [`udp_reply_recv_until_stop`]'s cancel arm so the production
/// reply loop and the deterministic stop tests share one register-then-check
/// implementation. Stack-allocated via `async fn` (no per-datagram heap).
async fn udp_reply_shutdown_cancel(
    listener_shutdown: &mut tokio::sync::watch::Receiver<bool>,
    global_shutdown: &mut Option<tokio::sync::watch::Receiver<bool>>,
) {
    tokio::select! {
        _ = listener_shutdown.changed() => {},
        _ = async {
            match global_shutdown.as_mut() {
                Some(rx) => {
                    let _ = rx.changed().await;
                }
                None => std::future::pending::<()>().await,
            }
        } => {},
    }
}

/// Wait until the listener or the gateway stops. Unlike
/// [`udp_reply_shutdown_cancel`], this also returns when the stop came before
/// the receivers were cloned.
async fn udp_listener_stopped(
    listener_shutdown: &mut watch::Receiver<bool>,
    global_shutdown: &mut Option<watch::Receiver<bool>>,
) {
    let global = async {
        let stopped = match global_shutdown.as_mut() {
            Some(rx) => rx.wait_for(|stop| *stop).await.is_ok(),
            None => false,
        };
        if !stopped {
            // No global signal, or its sender is gone: nothing to wait on.
            std::future::pending::<()>().await;
        }
    };
    tokio::select! {
        // A dropped per-listener sender means the handle that owned this
        // listener is gone, which is a stop as well.
        _ = listener_shutdown.wait_for(|stop| *stop) => {}
        () = global => {}
    }
}

/// The signals that stop a listener: its own and the gateway's.
#[derive(Clone)]
pub(crate) struct UdpListenerStop {
    listener: watch::Receiver<bool>,
    gateway: Option<watch::Receiver<bool>>,
}

impl UdpListenerStop {
    fn new(listener: &watch::Receiver<bool>, gateway: Option<&watch::Receiver<bool>>) -> Self {
        Self {
            listener: listener.clone(),
            gateway: gateway.cloned(),
        }
    }

    pub(crate) fn is_stopped(&self) -> bool {
        // As in [`udp_listener_stopped`], a dropped per-listener sender is a stop.
        self.listener.has_changed().is_err()
            || *self.listener.borrow()
            || self.gateway.as_ref().is_some_and(|stop| *stop.borrow())
    }

    async fn stopped(&mut self) {
        udp_listener_stopped(&mut self.listener, &mut self.gateway).await;
    }
}

/// Send one reply unless its session or its listener has stopped. Returns `None`
/// when a stop wins, also when the send becomes ready together with it.
pub(crate) async fn udp_reply_send_unless_stopped<F>(
    stop_flag: &std::sync::atomic::AtomicBool,
    stop_notify: &tokio::sync::Notify,
    listener_shutdown: &mut watch::Receiver<bool>,
    global_shutdown: &mut Option<watch::Receiver<bool>>,
    send: F,
) -> Option<F::Output>
where
    F: std::future::Future,
{
    let notified = stop_notify.notified();
    tokio::pin!(notified);
    // Registered before the flags are read, as in [`udp_reply_recv_until_stop`].
    notified.as_mut().enable();
    if stop_flag.load(Ordering::Acquire)
        || shutdown_watch_triggered(listener_shutdown)
        || global_shutdown
            .as_ref()
            .is_some_and(shutdown_watch_triggered)
    {
        return None;
    }

    tokio::select! {
        biased;
        _ = notified => None,
        _ = udp_reply_shutdown_cancel(listener_shutdown, global_shutdown) => None,
        sent = send => Some(sent),
    }
}

/// Race `recv` against the per-session reply-task stop signal and an optional
/// additional cancellation future (listener/global shutdown in production;
/// `pending()` in unit tests).
///
/// Registers as a `Notify` waiter (via `Notified::enable`) **before** loading
/// `stop_flag`, then selects the already-enabled future against `recv` and
/// `cancel`. Returns `None` when stop or cancel wins (or stop was already
/// set); `Some` when `recv` completes first. This is the sole copy of the
/// register-then-check ordering used by `create_session`'s reply loop.
pub(crate) async fn udp_reply_recv_until_stop<F, C, T>(
    stop_flag: &std::sync::atomic::AtomicBool,
    stop_notify: &tokio::sync::Notify,
    recv: F,
    cancel: C,
) -> Option<T>
where
    F: std::future::Future<Output = T>,
    C: std::future::Future<Output = ()>,
{
    let notified = stop_notify.notified();
    tokio::pin!(notified);
    // Register before the flag load so a concurrent store+notify cannot land
    // between the check and select registration (notify_waiters lost-wakeup).
    notified.as_mut().enable();

    if stop_flag.load(std::sync::atomic::Ordering::Acquire) {
        return None;
    }

    tokio::select! {
        result = recv => Some(result),
        _ = notified => None,
        _ = cancel => None,
    }
}

/// Number of sets in the listener-local 2-way set-associative session cache
/// (256 sets × 2 ways = 512 entries, ~36 KiB, fits in L1D cache). Eliminates
/// DashMap shard locking and per-datagram `Arc` refcount atomics across
/// concurrent UDP clients while checking `expired` on every lookup and sweeping
/// evicted pins whenever `UdpProxyMetrics::session_eviction_epoch` advances.
const UDP_SESSION_CACHE_SETS: usize = 256;

#[derive(Default)]
struct UdpSessionCacheSet {
    ways: [Option<(UdpSessionKey, Arc<UdpSession>)>; 2],
    next_victim: u8,
}

struct UdpSessionLocalCache {
    sets: Box<[UdpSessionCacheSet]>,
}

impl UdpSessionLocalCache {
    fn new() -> Self {
        let mut sets = Vec::with_capacity(UDP_SESSION_CACHE_SETS);
        for _ in 0..UDP_SESSION_CACHE_SETS {
            sets.push(UdpSessionCacheSet::default());
        }
        Self {
            sets: sets.into_boxed_slice(),
        }
    }

    #[inline]
    fn set_index(key: &UdpSessionKey) -> usize {
        let ip_mix = match key.client.ip() {
            IpAddr::V4(v4) => u32::from(v4) as u64,
            IpAddr::V6(v6) => {
                let s = v6.segments();
                ((s[0] as u64) << 48)
                    ^ ((s[5] as u64) << 32)
                    ^ ((s[6] as u64) << 16)
                    ^ (s[7] as u64)
            }
        };
        let port = key.client.port() as u64;
        let dst_mix = match key.destination {
            None => 0,
            Some(IpAddr::V4(v4)) => u32::from(v4) as u64,
            Some(IpAddr::V6(v6)) => {
                let s = v6.segments();
                ((s[6] as u64) << 16) ^ (s[7] as u64)
            }
        };
        let mut h = ip_mix
            ^ port.wrapping_mul(0x9e37_79b9_7f4a_7c15)
            ^ dst_mix.wrapping_mul(0x517c_c1b7_2722_0a95)
            ^ key.listener_generation;
        h ^= h >> 30;
        h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        h ^= h >> 27;
        (h as usize) & (UDP_SESSION_CACHE_SETS - 1)
    }

    /// Locate a live cached session and return its `(set_idx, way_idx)` slot
    /// indices without cloning/dropping an `Arc` or holding a mutable borrow
    /// across a miss fallback. Clears expired entries immediately.
    #[inline]
    fn find_live(&mut self, key: &UdpSessionKey) -> Option<(usize, usize)> {
        let set_idx = Self::set_index(key);
        let set = &mut self.sets[set_idx];
        for (way_idx, slot) in set.ways.iter_mut().enumerate() {
            let matches = matches!(slot, Some((cached_key, _)) if cached_key == key);
            if matches {
                let is_expired = slot
                    .as_ref()
                    .is_some_and(|(_, s)| s.expired.load(Ordering::Acquire));
                if is_expired {
                    udp_count!(LastClientExpired, 1);
                    *slot = None;
                    return None;
                }
                return Some((set_idx, way_idx));
            }
        }
        None
    }

    /// Borrow the session at `(set_idx, way_idx)` returned by [`Self::find_live`].
    #[inline]
    fn get_slot(&self, set_idx: usize, way_idx: usize) -> &Arc<UdpSession> {
        &self.sets[set_idx].ways[way_idx]
            .as_ref()
            .expect("live slot index from find_live")
            .1
    }

    /// Insert a session resolved from `sessions` and return a direct borrow.
    #[inline]
    fn insert(&mut self, key: UdpSessionKey, session: Arc<UdpSession>) -> &Arc<UdpSession> {
        let set = &mut self.sets[Self::set_index(&key)];
        let idx = if set.ways[0].is_none() {
            0
        } else if set.ways[1].is_none() {
            1
        } else {
            let v = (set.next_victim & 1) as usize;
            set.next_victim ^= 1;
            v
        };
        set.ways[idx] = Some((key, session));
        &set.ways[idx].as_ref().unwrap().1
    }

    /// Remove a session key (e.g., after NodeWaypoint source revocation).
    fn remove(&mut self, key: &UdpSessionKey) {
        let set = &mut self.sets[Self::set_index(key)];
        for slot in &mut set.ways {
            if matches!(slot, Some((cached_key, _)) if cached_key == key) {
                *slot = None;
            }
        }
    }

    /// Drop any expired `Arc<UdpSession>` pins after a session eviction epoch bump.
    fn sweep_expired(&mut self) {
        for set in self.sets.iter_mut() {
            for slot in &mut set.ways {
                if slot
                    .as_ref()
                    .is_some_and(|(_, s)| s.expired.load(Ordering::Acquire))
                {
                    *slot = None;
                }
            }
        }
    }
}

/// Resolve a live `last_client` cache hit, clearing the entry when the cached
/// session has been marked expired.
///
/// The idle-cleanup path removes sessions from the map but the recv loop may
/// still hold an `Arc` in `last_client`. Clearing on the fast-path expired
/// check prevents a quiet listener from pinning the backend socket/session
/// until some later datagram overwrites the cache.
pub(crate) fn take_udp_last_client_if_live<T>(
    last_client: &mut Option<(UdpSessionKey, Arc<T>)>,
    client_addr: &UdpSessionKey,
    is_expired: impl FnOnce(&T) -> bool,
) -> Option<Arc<T>> {
    match last_client {
        Some((cached_addr, cached)) if cached_addr == client_addr => {
            if is_expired(cached.as_ref()) {
                udp_count!(LastClientExpired, 1);
                *last_client = None;
                None
            } else {
                Some(Arc::clone(cached))
            }
        }
        _ => None,
    }
}

/// Identity of one UDP session on one listener.
///
/// The client tuple ALONE is not a session identity on a shared same-port
/// NodeWaypoint listener (issue #3861): one client socket may legitimately
/// address ClusterIP A and ClusterIP B on the same port at the same time, and
/// those are two different Services with different upstreams, policy scopes,
/// plugin decisions, accounting and reply sources. Keying by the client tuple
/// alone would collide them and let one Service's session serve the other's
/// traffic.
///
/// Destination IP alone is also not enough. The route table can republish in
/// place without restarting the listener; if exact destination X changes
/// ownership from namespaced Service A to namespaced Service B, B's datagram
/// must not hit A's established session, pending setup, or last-client cache.
/// The whole destination-table generation is also not the identity: adding or
/// removing unrelated route B must not change A's owner key, and an equivalent
/// republication of A must remain equal.
///
/// The key therefore carries:
///
/// * `client` — the source tuple (forgeable; never an authorization input),
/// * `destination` — the canonical local destination IP selected from the
///   kernel-reported address, `None` on listeners that do no destination
///   routing (every ordinary UDP listener, and a single-claimant NodeWaypoint
///   listener serving the direct-node-address boundary),
/// * `destination_owner` — the authoritative `NamespacedResourceId` of the
///   selected route (`Arc`-cloned from the immutable table; never a datagram
///   field, port-only inference, pointer equality, or a digest). `None` on
///   the same undestined listeners as `destination`. Namespace is part of
///   the identity.
/// * `listener_generation` — the spawn generation of the bound socket that owns
///   this session. It is constant for a listener's lifetime, so a destination
///   table republication does NOT invalidate established sessions of an
///   unchanged owner; a rebind does.
///
/// Hash and equality compare the inner namespaced identity, not the `Arc`
/// pointer, so hasher collisions cannot alias tenants and equivalent
/// republications remain equal. Not `Copy`: clone the key at every insert,
/// remove, pending-gate, and teardown site so lifecycle accounting cannot
/// drop a stale key.
#[derive(Clone, Debug)]
pub struct UdpSessionKey {
    pub client: SocketAddr,
    pub destination: Option<IpAddr>,
    pub destination_owner: Option<Arc<NamespacedResourceId>>,
    pub listener_generation: u64,
}

impl PartialEq for UdpSessionKey {
    fn eq(&self, other: &Self) -> bool {
        self.client == other.client
            && self.destination == other.destination
            && self.listener_generation == other.listener_generation
            && match (
                self.destination_owner.as_deref(),
                other.destination_owner.as_deref(),
            ) {
                (None, None) => true,
                (Some(left), Some(right)) => left == right,
                _ => false,
            }
    }
}

impl Eq for UdpSessionKey {}

impl Hash for UdpSessionKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.client.hash(state);
        self.destination.hash(state);
        self.listener_generation.hash(state);
        match self.destination_owner.as_deref() {
            Some(owner) => {
                true.hash(state);
                owner.hash(state);
            }
            None => false.hash(state),
        }
    }
}

impl UdpSessionKey {
    /// Key for a listener that performs no destination routing.
    #[inline]
    pub fn undestined(client: SocketAddr, listener_generation: u64) -> Self {
        Self {
            client,
            destination: None,
            destination_owner: None,
            listener_generation,
        }
    }

    /// Key for a datagram that selected an exact destination route.
    ///
    /// Clones the precomputed owner `Arc` from the immutable route; does not
    /// rebuild a runtime-key String or clone namespace/id Strings.
    #[inline]
    pub fn for_route(
        client: SocketAddr,
        route: &crate::proxy::node_waypoint_udp_destination::NodeWaypointUdpDestinationRoute,
        listener_generation: u64,
    ) -> Self {
        Self {
            client,
            destination: Some(route.destination),
            destination_owner: Some(route.owner_arc()),
            listener_generation,
        }
    }
}

/// UDP session map using ahash (AES-NI accelerated) for faster per-datagram lookups.
/// Key components are kernel-provided (not attacker-controlled), so cryptographic
/// hashing is unnecessary — speed wins here.
type SessionMap = Arc<DashMap<UdpSessionKey, Arc<UdpSession>, ahash::RandomState>>;
type BackendDtlsConfigCache = Arc<BackendDtlsConfigCacheState>;

/// Listener-local cache of built backend DTLS params keyed by the owning
/// `(namespace, proxy_id)` and the inputs that affect the resulting config.
/// The key is path/options-based, so it cannot
/// observe in-place cert/key/CA rotation — backend TLS live reload bumps the
/// shared `reload_epoch` (via
/// `StreamListenerManager::bump_backend_tls_reload_epoch`, called from
/// `reload_backend_tls_material`), the epoch is part of every key (stale
/// entries become unreachable immediately), and a detected bump clears the
/// map so retired entries don't accumulate.
struct BackendDtlsConfigCacheState {
    entries: DashMap<BackendDtlsConfigCacheKey, Arc<crate::dtls::BackendDtlsParams>>,
    /// Epoch the cached entries were last validated against; lags
    /// `reload_epoch` until the next session creation observes the bump.
    built_under_epoch: AtomicU64,
    /// Shared backend TLS reload epoch owned by the stream listener manager.
    reload_epoch: Arc<AtomicU64>,
    /// Gateway TLS policy applied to every backend DTLS config built through
    /// this cache (issue #4507). Carried here rather than threaded through the
    /// datagram setup path: it is listener-scoped, immutable for the life of
    /// the listener, and read only when a cache miss builds a config.
    tls_policy: Option<Arc<crate::tls::TlsPolicy>>,
}

impl BackendDtlsConfigCacheState {
    fn new(reload_epoch: Arc<AtomicU64>, tls_policy: Option<Arc<crate::tls::TlsPolicy>>) -> Self {
        Self {
            entries: DashMap::new(),
            built_under_epoch: AtomicU64::new(reload_epoch.load(Ordering::Acquire)),
            reload_epoch,
            tls_policy,
        }
    }
}

/// Pending-session gates plus an exact gate count.
///
/// The pending-gate cap is checked once per datagram from a source with no
/// session, which is exactly the spoofed-flood case the cap exists for, and
/// `DashMap::len()` read-locks every shard. The count therefore lives beside the
/// map (issue #7167). Membership changes only through [`Self::remove`],
/// [`try_insert_pending_session_gate`] and [`take_pending_datagrams`], which
/// adjust `len` while holding the entry's shard lock (increment before the
/// insert becomes visible, decrement after the removal), so the count never
/// under-reports a live gate.
struct PendingSessionTable {
    map: DashMap<UdpSessionKey, PendingDatagramQueue, ahash::RandomState>,
    len: AtomicUsize,
}

impl PendingSessionTable {
    fn with_shard_amount(shard_amount: usize) -> Self {
        Self {
            map: DashMap::with_hasher_and_shard_amount(ahash::RandomState::default(), shard_amount),
            len: AtomicUsize::new(0),
        }
    }

    fn len(&self) -> usize {
        self.len.load(Ordering::Relaxed)
    }

    /// Fast empty check using `Acquire` ordering paired with `AcqRel`
    /// increments before insert and decrements after removal. When `true`,
    /// no pending gate exists and the hot path can skip hashing and acquiring
    /// a DashMap write lock on `pending_sessions`.
    #[inline]
    fn is_empty(&self) -> bool {
        self.len.load(Ordering::Acquire) == 0
    }

    fn get_mut(
        &self,
        key: &UdpSessionKey,
    ) -> Option<dashmap::mapref::one::RefMut<'_, UdpSessionKey, PendingDatagramQueue>> {
        self.map.get_mut(key)
    }

    fn remove(&self, key: &UdpSessionKey) -> Option<(UdpSessionKey, PendingDatagramQueue)> {
        let removed = self.map.remove(key);
        if removed.is_some() {
            self.len.fetch_sub(1, Ordering::AcqRel);
        }
        removed
    }
}

type PendingSessionMap = Arc<PendingSessionTable>;

/// Maximum number of follow-up datagrams queued per pending (setup-in-progress)
/// session. Sized for real opening flights — a QUIC Initial + 0-RTT coalesced
/// flight or a multi-record DTLS ClientHello is well under this — while keeping
/// the per-source memory bound tight.
const PENDING_SESSION_MAX_QUEUED_DATAGRAMS: usize = 16;

/// Maximum total bytes queued per pending session. Together with
/// `FERRUM_UDP_MAX_SESSIONS` (also used to cap pending gates) this bounds
/// worst-case pending-queue memory to
/// `max_sessions * PENDING_SESSION_MAX_QUEUED_BYTES`, so a spoofed-source
/// flood cannot grow memory past the same flood bound that limits sessions.
const PENDING_SESSION_MAX_QUEUED_BYTES: usize = 16 * 1024;

/// Per-session `on_udp_datagram` ingress channel depth (established sessions).
/// The shared listener recv loop enqueues here and returns immediately; a
/// dedicated per-session worker drains in arrival order, runs hooks, then
/// forwards. Sized for a brief Redis/I/O stall without spawning one task per
/// datagram. Paired with [`SESSION_HOOK_INGRESS_MAX_QUEUED_BYTES`].
const SESSION_HOOK_INGRESS_MAX_DATAGRAMS: usize = 256;

/// Maximum total bytes queued per established session awaiting
/// `on_udp_datagram` + backend forward. The listener-wide cap below prevents
/// this per-session allowance from scaling retained memory with session count.
/// Over-cap datagrams are dropped (fail closed — never forwarded without hooks).
const SESSION_HOOK_INGRESS_MAX_QUEUED_BYTES: usize = 256 * 1024;

/// Maximum payload retained by established-session hook queues across one
/// listener. This keeps the aggregate bound independent of the session cap.
const LISTENER_HOOK_INGRESS_MAX_QUEUED_BYTES: usize = 16 * 1024 * 1024;

/// Per-session client→backend egress writer depth: datagrams queued in the
/// channel PLUS the one whose send is in flight (issue #5045). The shared
/// listener only reaches this queue when the connected backend socket answered
/// `WouldBlock`, or when the backend leg is DTLS, so it is sized for a
/// transient local socket-buffer stall rather than for steady traffic.
const SESSION_EGRESS_MAX_QUEUED_DATAGRAMS: usize = 64;

/// Maximum payload bytes one session may retain in its egress writer (queue
/// plus the in-flight datagram). Paired with the item budget above so a
/// small-datagram burst and a jumbo-datagram burst are both bounded.
const SESSION_EGRESS_MAX_QUEUED_BYTES: usize = 256 * 1024;

/// Maximum payload retained by egress writers across one listener, so the
/// per-session allowance above cannot scale retained memory with session count.
const LISTENER_EGRESS_MAX_QUEUED_BYTES: usize = 16 * 1024 * 1024;

/// Emit a rate-limited warning for hook-ingress drops (first drop, then every
/// 100th). Omits client addresses so labels/log fields stay bounded.
fn record_hook_ingress_drop(metrics: &UdpProxyMetrics, proxy_id: &str, listen_port: u16) {
    let n = metrics.hook_ingress_drops.fetch_add(1, Ordering::Relaxed) + 1;
    if n == 1 || n.is_multiple_of(100) {
        warn!(
            proxy_id = %proxy_id,
            listen_port,
            drops = n,
            "UDP datagram hook ingress queue full or closed; dropping datagram (fail closed)"
        );
    }
}

/// Enqueue one client→backend datagram onto a session's hook-ingress channel.
///
/// Returns `true` when admitted. Returns `false` (and increments
/// [`UdpProxyMetrics::hook_ingress_drops`]) when the datagram or byte cap
/// would be exceeded, or when the worker has stopped — never blocks the
/// shared recv loop and never bypasses required hooks.
fn enqueue_session_hook_datagram(
    session: &UdpSession,
    data: &[u8],
    metrics: &UdpProxyMetrics,
) -> bool {
    // Authorization-lifetime gate for the hook-ingress direction (issue
    // #3816). An expired session must not queue a payload, run a datagram
    // hook, or retain bytes against the ingress budget. This is a policy
    // refusal, not a queue-overload drop, so it deliberately does NOT move
    // `hook_ingress_drops` — that counter measures gateway backpressure.
    if session.refuse_if_authorization_expired().is_some() {
        return false;
    }

    let tx = {
        let guard = session
            .hook_ingress_tx
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match guard.as_ref() {
            Some(tx) => tx.clone(),
            None => {
                record_hook_ingress_drop(metrics, &session.proxy_id, session.listen_port);
                return false;
            }
        }
    };

    let listener_queued = &metrics.hook_ingress_queued_bytes;
    let listener_prev = listener_queued.fetch_add(data.len(), Ordering::Relaxed);
    if listener_prev.saturating_add(data.len()) > LISTENER_HOOK_INGRESS_MAX_QUEUED_BYTES {
        listener_queued.fetch_sub(data.len(), Ordering::Relaxed);
        record_hook_ingress_drop(metrics, &session.proxy_id, session.listen_port);
        return false;
    }

    let queued = &session.hook_ingress_queued_bytes;
    let prev = queued.fetch_add(data.len(), Ordering::Relaxed);
    if prev.saturating_add(data.len()) > SESSION_HOOK_INGRESS_MAX_QUEUED_BYTES {
        queued.fetch_sub(data.len(), Ordering::Relaxed);
        listener_queued.fetch_sub(data.len(), Ordering::Relaxed);
        record_hook_ingress_drop(metrics, &session.proxy_id, session.listen_port);
        return false;
    }

    if tx.try_send(Bytes::copy_from_slice(data)).is_err() {
        queued.fetch_sub(data.len(), Ordering::Relaxed);
        listener_queued.fetch_sub(data.len(), Ordering::Relaxed);
        record_hook_ingress_drop(metrics, &session.proxy_id, session.listen_port);
        return false;
    }
    true
}

fn release_hook_ingress_retained_bytes(
    session: &UdpSession,
    metrics: &UdpProxyMetrics,
    len: usize,
) {
    session
        .hook_ingress_queued_bytes
        .fetch_sub(len, Ordering::Relaxed);
    metrics
        .hook_ingress_queued_bytes
        .fetch_sub(len, Ordering::Relaxed);
}

/// Keeps one admitted payload charged until it is no longer retained by either
/// the queue or an in-flight hook/forward future. Drop-based release covers
/// every early-exit and hook-cancellation path without duplicated decrements.
struct HookIngressRetainedBytesGuard<'a> {
    session: &'a UdpSession,
    metrics: &'a UdpProxyMetrics,
    len: usize,
}

impl Drop for HookIngressRetainedBytesGuard<'_> {
    fn drop(&mut self) {
        release_hook_ingress_retained_bytes(self.session, self.metrics, self.len);
    }
}

/// Per-session worker: drain hook-ingress FIFO, enforce `on_udp_datagram`, then
/// forward. One task per session (not per datagram). Idle wake / cancellation
/// is the bounded channel's sender drop ([`UdpSession::close_hook_ingress`]),
/// not [`UdpSession::stop_notify`] — that Notify's `notify_one` permit is
/// reserved for the backend reply task. Exit when the sender is dropped or
/// stop/expired flags are observed. A dedicated notification cancels an
/// in-flight hook await so cleanup cannot leave detached session resources.
fn spawn_session_hook_ingress_worker(
    session: Arc<UdpSession>,
    mut rx: mpsc::Receiver<Bytes>,
    metrics: Arc<UdpProxyMetrics>,
    client_addr: SocketAddr,
) {
    tokio::spawn(async move {
        loop {
            if session
                .stop_reply_task
                .load(std::sync::atomic::Ordering::Acquire)
                || session.expired.load(std::sync::atomic::Ordering::Acquire)
            {
                break;
            }

            let data = match rx.recv().await {
                Some(d) => d,
                None => break,
            };

            let len = data.len();
            let _retained_bytes = HookIngressRetainedBytesGuard {
                session: session.as_ref(),
                metrics: metrics.as_ref(),
                len,
            };

            // Cleanup/expiry may have raced the receive; do not run hooks for a
            // stopped session (residuals are drained below without hooks).
            if session
                .stop_reply_task
                .load(std::sync::atomic::Ordering::Acquire)
                || session.expired.load(std::sync::atomic::Ordering::Acquire)
            {
                break;
            }

            // Route membership republishes without restarting the shared
            // listener. Do not run plugin side effects for a destination whose
            // exact namespaced owner has already been removed or replaced.
            if session.revalidate_destination().is_err() {
                break;
            }

            // The datagram may have waited in this bounded worker queue after
            // the listener's first check. Revalidate before invoking plugins
            // so their own side effects cannot run under stale workload scope.
            if let Some(source) = session.node_waypoint_source.as_ref()
                && let Err(refusal) = source.revalidate(source.ingress_ifindex, client_addr.ip())
            {
                source.scoping.index.warn_refusal(
                    session.proxy_id.as_str(),
                    session.datagram_client_ip.as_ref(),
                    refusal,
                );
                session.expired.store(true, Ordering::Release);
                signal_udp_reply_task_stop(&session.stop_reply_task, session.stop_notify.as_ref());
                session.close_hook_ingress();
                break;
            }

            let allowed = tokio::select! {
                allowed = udp_datagram_allowed(
                &session.datagram_plugins,
                Arc::clone(&session.datagram_client_ip),
                session.datagram_client_addr,
                Arc::clone(&session.datagram_proxy_id),
                session.datagram_proxy_name.clone(),
                session.listen_port,
                &data,
                session.datagram_payload_kind,
                UdpDatagramDirection::ClientToBackend,
                Some(UdpMetadataSink::new(&session.metadata)),
                false,
                ) => allowed,
                _ = session.hook_ingress_stop_notify.notified() => break,
            };
            if !allowed {
                continue;
            }

            // Re-check after the hook await: expiry during a slow plugin must
            // not produce a late backend side effect.
            if session
                .stop_reply_task
                .load(std::sync::atomic::Ordering::Acquire)
                || session.expired.load(std::sync::atomic::Ordering::Acquire)
            {
                break;
            }

            // A datagram may spend an arbitrary interval in an async plugin.
            // Revalidate again after that await so a registry/slice change in
            // the meantime cannot produce a late backend side effect under the
            // old workload identity.
            if let Some(source) = session.node_waypoint_source.as_ref()
                && let Err(refusal) = source.revalidate(source.ingress_ifindex, client_addr.ip())
            {
                source.scoping.index.warn_refusal(
                    session.proxy_id.as_str(),
                    session.datagram_client_ip.as_ref(),
                    refusal,
                );
                session.expired.store(true, Ordering::Release);
                signal_udp_reply_task_stop(&session.stop_reply_task, session.stop_notify.as_ref());
                session.close_hook_ingress();
                break;
            }

            if let Err(e) = forward_client_datagram_to_backend(&session, &data).await {
                debug!(
                    proxy_id = %session.datagram_proxy_id,
                    client = %udp_client_log_addr(client_addr),
                    listen_port = session.listen_port,
                    error = %e,
                    "UDP hook-ingress forward error"
                );
                continue;
            }
            metrics.record_datagrams_out(1, len as u64);
        }

        // Drain any residual so queued-byte accounting cannot leak if the
        // worker exits while the channel still holds payloads (sender may
        // already be closed). Never run hooks or forward after stop.
        while let Ok(data) = rx.try_recv() {
            release_hook_ingress_retained_bytes(&session, &metrics, data.len());
        }
    });
}

/// One client→backend datagram owned by a session's bounded egress writer.
struct UdpEgressDatagram {
    data: Bytes,
    /// `true` when a fast-path attempt already accrued this datagram's
    /// amplification response budget before the connected socket answered
    /// `WouldBlock`. The writer must not accrue it a second time — one client
    /// datagram earns exactly one response budget.
    budget_published: bool,
}

/// Outcome of admitting one client→backend datagram without blocking the
/// shared listener receive loop.
enum UdpEgressAdmission {
    /// The connected backend socket accepted the datagram immediately, from the
    /// borrowed receive buffer: one `sendto(2)`, no allocation, no task handoff.
    Sent,
    /// Handed to this session's bounded writer. NOT a wire commit — the writer
    /// accounts `datagrams_out` / `bytes_out` only after the send settles, so a
    /// DTLS enqueue is never reported as delivered ciphertext.
    Queued,
    /// Refused by the writer's item or byte budget, or by a session already
    /// being retired. Gateway backpressure, never a policy refusal.
    Dropped,
    /// A terminal per-datagram error for the receive loop to log.
    Failed(anyhow::Error),
}

/// Emit a rate-limited warning for egress-writer drops (first drop, then every
/// 100th). Omits client addresses so labels/log fields stay bounded.
fn record_egress_queue_drop(metrics: &UdpProxyMetrics, proxy_id: &str, listen_port: u16) {
    udp_count!(EgressDropped, 1);
    let n = metrics.egress_queue_drops.fetch_add(1, Ordering::Relaxed) + 1;
    if n == 1 || n.is_multiple_of(100) {
        warn!(
            proxy_id = %proxy_id,
            listen_port,
            drops = n,
            "UDP backend-send queue full or closed; dropping client datagram"
        );
    }
}

fn release_egress_retained_bytes(session: &UdpSession, metrics: &UdpProxyMetrics, len: usize) {
    session
        .egress_queued_bytes
        .fetch_sub(len, Ordering::Relaxed);
    metrics
        .egress_queued_bytes
        .fetch_sub(len, Ordering::Relaxed);
}

/// Undo whatever an admission attempt charged before it was refused. The item
/// slot is always charged first, so it is always released here.
fn rollback_egress_charge(
    session: &UdpSession,
    metrics: &UdpProxyMetrics,
    len: usize,
    session_bytes_charged: bool,
    listener_bytes_charged: bool,
) {
    if listener_bytes_charged {
        metrics
            .egress_queued_bytes
            .fetch_sub(len, Ordering::Relaxed);
    }
    if session_bytes_charged {
        session
            .egress_queued_bytes
            .fetch_sub(len, Ordering::Relaxed);
    }
    session.egress_inflight.fetch_sub(1, Ordering::AcqRel);
}

/// Keeps one admitted datagram charged against the item AND byte budgets until
/// its send has settled.
///
/// Releasing the ITEM only after the send settles is what keeps the FIFO fence
/// closed over the in-flight datagram, so a later fast-path packet cannot
/// overtake it. Drop-based release covers every exit — commit, refusal, worker
/// stop, task drop — without duplicated decrements.
struct EgressRetainedGuard<'a> {
    session: &'a UdpSession,
    metrics: &'a UdpProxyMetrics,
    len: usize,
}

impl Drop for EgressRetainedGuard<'_> {
    fn drop(&mut self) {
        release_egress_retained_bytes(self.session, self.metrics, self.len);
        self.session.egress_inflight.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Admit one client→backend datagram onto a session's bounded egress writer,
/// spawning that per-session worker on first use.
///
/// The item slot is reserved BEFORE the payload reaches the channel so the FIFO
/// fence ([`UdpSession::egress_writer_engaged`]) closes before any producer can
/// observe an empty queue and take the immediate path past it. Over-budget
/// datagrams are tail-dropped and counted; nothing blocks.
///
/// The only production producer is the listener's own receive task, through
/// [`forward_client_datagram_without_blocking`]. Sessions that run
/// `on_udp_datagram` hooks never reach here (they are already isolated by their
/// per-session ingress worker), and the setup task's pending drain completes
/// every forward before it releases the pending gate, so the listener cannot be
/// forwarding for the same session at the same time.
fn enqueue_egress_datagram(
    session: &Arc<UdpSession>,
    data: &[u8],
    budget_published: bool,
    metrics: &Arc<UdpProxyMetrics>,
    client_addr: SocketAddr,
) -> UdpEgressAdmission {
    let len = data.len();
    udp_count!(EgressInflightAdds, 1);
    let inflight_prev = session.egress_inflight.fetch_add(1, Ordering::AcqRel);
    if inflight_prev >= SESSION_EGRESS_MAX_QUEUED_DATAGRAMS {
        session.egress_inflight.fetch_sub(1, Ordering::AcqRel);
        record_egress_queue_drop(metrics, &session.proxy_id, session.listen_port);
        return UdpEgressAdmission::Dropped;
    }

    let session_queued = &session.egress_queued_bytes;
    udp_count!(EgressSessionByteAdds, 1);
    let session_prev = session_queued.fetch_add(len, Ordering::Relaxed);
    if session_prev.saturating_add(len) > SESSION_EGRESS_MAX_QUEUED_BYTES {
        rollback_egress_charge(session, metrics, len, true, false);
        record_egress_queue_drop(metrics, &session.proxy_id, session.listen_port);
        return UdpEgressAdmission::Dropped;
    }

    let listener_queued = &metrics.egress_queued_bytes;
    udp_count!(EgressListenerByteAdds, 1);
    let listener_prev = listener_queued.fetch_add(len, Ordering::Relaxed);
    if listener_prev.saturating_add(len) > LISTENER_EGRESS_MAX_QUEUED_BYTES {
        rollback_egress_charge(session, metrics, len, true, true);
        record_egress_queue_drop(metrics, &session.proxy_id, session.listen_port);
        return UdpEgressAdmission::Dropped;
    }

    let queued = UdpEgressDatagram {
        data: Bytes::copy_from_slice(data),
        budget_published,
    };
    let admitted = match ensure_egress_writer(session, metrics, client_addr) {
        Some(tx) => tx.try_send(queued).is_ok(),
        None => false,
    };
    if !admitted {
        rollback_egress_charge(session, metrics, len, true, true);
        record_egress_queue_drop(metrics, &session.proxy_id, session.listen_port);
        return UdpEgressAdmission::Dropped;
    }

    udp_count!(EgressQueued, 1);
    udp_count!(EgressQueuedBytes, len);
    metrics.egress_handoffs.fetch_add(1, Ordering::Relaxed);
    UdpEgressAdmission::Queued
}

/// Resolve this session's egress writer, spawning the ONE per-session worker on
/// first use (never one task per datagram).
///
/// Returns `None` for a session whose writer teardown has already run or whose
/// generation is retired, so a late datagram cannot resurrect a worker — and
/// therefore a backend side effect — for a dead session.
fn ensure_egress_writer(
    session: &Arc<UdpSession>,
    metrics: &Arc<UdpProxyMetrics>,
    client_addr: SocketAddr,
) -> Option<mpsc::Sender<UdpEgressDatagram>> {
    let mut guard = session
        .egress_tx
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(tx) = guard.as_ref() {
        return Some(tx.clone());
    }
    if session.egress_closed.load(Ordering::Acquire)
        || session.expired.load(Ordering::Acquire)
        || session.stop_reply_task.load(Ordering::Acquire)
    {
        return None;
    }
    let (tx, rx) = mpsc::channel(SESSION_EGRESS_MAX_QUEUED_DATAGRAMS);
    *guard = Some(tx.clone());
    drop(guard);
    spawn_session_egress_writer(
        Arc::clone(session),
        rx,
        Arc::clone(metrics),
        client_addr,
        session_backend_send,
    );
    Some(tx)
}

/// The production client→backend send for one queued datagram: the DTLS tunnel
/// when the backend leg terminates DTLS, otherwise the connected UDP socket.
///
/// Owned arguments keep the writer's future `'static`. `Send` is not restated
/// on the return type: [`spawn_session_egress_writer`] requires `Fut: Send +
/// 'static` at the call site, so an accidentally non-`Send` body still fails to
/// compile there.
async fn session_backend_send(
    session: Arc<UdpSession>,
    data: Bytes,
) -> Result<usize, std::io::Error> {
    if let Some(dtls) = session.dtls_conn.as_ref() {
        dtls.send(&data)
            .await
            .map(|()| data.len())
            .map_err(|e| std::io::Error::other(e.to_string()))
    } else if let Some(socket) = session.backend_socket.as_ref() {
        socket.send(&data).await
    } else {
        Err(std::io::Error::other("no backend socket available"))
    }
}

/// Per-session client→backend writer: drain the bounded egress FIFO in arrival
/// order and commit each datagram through the SAME authorization-aware commit
/// the inline path uses. One task per session, spawned only once a session
/// actually needs it, so a parked backend send is scoped to its own client
/// instead of to every client on the shared listener.
///
/// `send` is the backend-send factory. Production passes
/// [`session_backend_send`]; the external coverage substitutes a parked future
/// so "a blocked session does not stall a healthy one" is decided by the
/// scheduler rather than by a sleep.
fn spawn_session_egress_writer<F, Fut>(
    session: Arc<UdpSession>,
    mut rx: mpsc::Receiver<UdpEgressDatagram>,
    metrics: Arc<UdpProxyMetrics>,
    client_addr: SocketAddr,
    send: F,
) where
    F: Fn(Arc<UdpSession>, Bytes) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<usize, std::io::Error>> + Send + 'static,
{
    tokio::spawn(async move {
        while let Some(queued) = udp_poll!(false, rx.recv()).await {
            udp_count!(EgressDequeued, 1);
            let len = queued.data.len();
            // Charged at admission; released when this datagram leaves the
            // writer, whatever ends it.
            let _retained = EgressRetainedGuard {
                session: session.as_ref(),
                metrics: metrics.as_ref(),
                len,
            };

            // Cleanup/expiry may have raced the receive: never produce a
            // backend datagram for a session that is already being retired.
            if session
                .stop_reply_task
                .load(std::sync::atomic::Ordering::Acquire)
                || session.expired.load(std::sync::atomic::Ordering::Acquire)
            {
                break;
            }

            // This datagram waited in a bounded queue after the listener's own
            // checks, so destination ownership and source attribution are
            // revalidated at the ACTUAL commit. A route republication or a
            // recycled interface in the meantime must not produce a late
            // backend side effect under evidence that is no longer vouched for.
            if session.revalidate_destination().is_err() {
                break;
            }
            if let Some(source) = session.node_waypoint_source.as_ref()
                && let Err(refusal) = source.revalidate(source.ingress_ifindex, client_addr.ip())
            {
                source.scoping.index.warn_refusal(
                    session.proxy_id.as_str(),
                    session.datagram_client_ip.as_ref(),
                    refusal,
                );
                session.expired.store(true, Ordering::Release);
                signal_udp_reply_task_stop(&session.stop_reply_task, session.stop_notify.as_ref());
                session.close_hook_ingress();
                break;
            }

            // A fast-path attempt that hit `WouldBlock` already accrued this
            // datagram's response budget; the commit below must not do it twice.
            let publish = !queued.budget_published;
            let data = queued.data;
            let backend = send(Arc::clone(&session), data.clone());
            let sent = udp_poll!(
                false,
                forward_client_datagram_commit(&session, &data, backend, publish)
            )
            .await;
            match sent {
                Ok(()) => {
                    udp_count!(EgressSent, 1);
                    udp_count!(EgressSentBytes, len);
                    metrics.record_datagrams_out(1, len as u64);
                }
                Err(e) => {
                    udp_count!(EgressSendError, 1);
                    metrics.egress_send_errors.fetch_add(1, Ordering::Relaxed);
                    debug!(
                        proxy_id = %session.datagram_proxy_id,
                        client = %udp_client_log_addr(client_addr),
                        listen_port = session.listen_port,
                        error = %e,
                        "UDP backend-send queue forward error"
                    );
                }
            }
        }

        // Fence off any respawn, then drain residuals so the item and byte
        // budgets cannot leak when the worker exits with payloads still queued.
        // Nothing is sent after stop.
        session.close_egress_writer();
        while let Ok(queued) = rx.try_recv() {
            release_egress_retained_bytes(&session, &metrics, queued.data.len());
            session.egress_inflight.fetch_sub(1, Ordering::AcqRel);
        }
    });
}

/// Bounded FIFO of datagrams that arrived for a source while its session
/// setup (DNS, `on_stream_connect` plugins, backend DTLS handshake) is still
/// running in the background task. The previous synchronous setup path left
/// these packets in the kernel socket buffer and forwarded them after setup;
/// this queue preserves that behavior without blocking the recv loop.
#[derive(Default)]
struct PendingDatagramQueue {
    datagrams: Vec<PendingDatagram>,
    queued_bytes: usize,
    /// Forwarded client the in-flight setup was started for, when the listener
    /// runs the datagram client-address gate. A follow-up datagram asserting a
    /// different client is dropped instead of being queued behind an identity
    /// it does not belong to. Always `None` when the gate is disabled.
    forwarded_client: Option<SocketAddr>,
}

/// One datagram retained while its source tuple's session is being admitted.
/// The ingress interface is authorization evidence, not optional routing
/// metadata: dropping it would let a same-tuple datagram arriving on another
/// interface inherit the opening datagram's NodeWaypoint workload identity.
#[derive(Debug, PartialEq, Eq)]
struct PendingDatagram {
    data: Vec<u8>,
    ingress_ifindex: Option<u32>,
}

impl PendingDatagramQueue {
    /// Append a follow-up datagram, tail-dropping once either cap is hit.
    /// Returns `false` when the datagram was dropped. Zero-length datagrams
    /// are valid UDP and are queued like any other.
    fn push_bounded(&mut self, data: &[u8], ingress_ifindex: Option<u32>) -> bool {
        if self.datagrams.len() >= PENDING_SESSION_MAX_QUEUED_DATAGRAMS
            || self.queued_bytes.saturating_add(data.len()) > PENDING_SESSION_MAX_QUEUED_BYTES
        {
            udp_count!(PendingTailDrop, 1);
            return false;
        }
        udp_count!(PendingQueued, 1);
        udp_count!(PendingQueuedBytes, data.len());
        self.queued_bytes += data.len();
        self.datagrams.push(PendingDatagram {
            data: data.to_vec(),
            ingress_ifindex,
        });
        true
    }
}

/// Removes the pending-session gate (dropping any still-queued datagrams) when
/// the setup task exits without completing the queue handoff — setup error,
/// plugin block, mesh deny, or mid-drain forward failure. The success path
/// removes the gate atomically via [`take_pending_datagrams`] and disarms.
struct PendingSessionGate {
    pending_sessions: PendingSessionMap,
    session_key: UdpSessionKey,
    armed: bool,
}

impl PendingSessionGate {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PendingSessionGate {
    fn drop(&mut self) {
        if self.armed {
            udp_count!(PendingAborted, 1);
            let removed = self.pending_sessions.remove(&self.session_key);
            #[cfg(feature = "bench-udp-profile")]
            if let Some((_, queue)) = removed.as_ref() {
                udp_count!(PendingAbortedDatagrams, queue.datagrams.len());
                udp_count!(PendingAbortedBytes, queue.queued_bytes);
            }
            drop(removed);
        }
    }
}

#[derive(Clone, Eq, PartialEq)]
struct BackendDtlsConfigCacheKey {
    /// Required for shared SNI listeners, which can serve same-ID proxies from
    /// different namespaces through one listener-local cache.
    proxy_namespace: String,
    proxy_id: String,
    backend_host: String,
    client_cert_path: Option<String>,
    client_key_path: Option<String>,
    server_ca_cert_path: Option<String>,
    verify_server_cert: bool,
    /// A refused destination carries no material, so without this field its
    /// key would equal an unconfigured destination's and reuse params built
    /// before the refusal.
    tls_refused: bool,
    tls_no_verify: bool,
    global_ca_bundle_path: Option<String>,
    san_allow_list: Vec<String>,
    connect_timeout_ms: u64,
    crls_ptr: usize,
    /// Backend TLS reload epoch the entry was built under. In-place cert/key/
    /// CA rotation changes no path, so the epoch is the only key field that
    /// distinguishes pre- from post-rotation material.
    reload_epoch: u64,
}

impl Hash for BackendDtlsConfigCacheKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.proxy_namespace.hash(state);
        self.proxy_id.hash(state);
        self.backend_host.hash(state);
        self.client_cert_path.hash(state);
        self.client_key_path.hash(state);
        self.server_ca_cert_path.hash(state);
        self.verify_server_cert.hash(state);
        self.tls_refused.hash(state);
        self.tls_no_verify.hash(state);
        self.global_ca_bundle_path.hash(state);
        self.san_allow_list.hash(state);
        self.connect_timeout_ms.hash(state);
        self.crls_ptr.hash(state);
        self.reload_epoch.hash(state);
    }
}

#[allow(clippy::too_many_arguments)]
fn backend_dtls_config_cache_key(
    proxy: &Proxy,
    backend_host: &str,
    tls_no_verify: bool,
    global_ca_bundle_path: Option<&str>,
    crls: &crate::tls::CrlList,
    reload_epoch: u64,
) -> BackendDtlsConfigCacheKey {
    BackendDtlsConfigCacheKey {
        proxy_namespace: proxy.namespace.clone(),
        proxy_id: proxy.id.clone(),
        backend_host: backend_host.to_string(),
        client_cert_path: proxy.resolved_tls.client_cert_path.clone(),
        client_key_path: proxy.resolved_tls.client_key_path.clone(),
        server_ca_cert_path: proxy.resolved_tls.server_ca_cert_path.clone(),
        verify_server_cert: proxy.resolved_tls.verify_server_cert,
        tls_refused: proxy.resolved_tls.tls_refused,
        tls_no_verify,
        global_ca_bundle_path: global_ca_bundle_path.map(str::to_string),
        san_allow_list: proxy.resolved_tls.san_allow_list.clone(),
        connect_timeout_ms: proxy.backend_connect_timeout_ms,
        crls_ptr: Arc::as_ptr(crls) as usize,
        reload_epoch,
    }
}

fn cached_backend_dtls_config(
    cache: &BackendDtlsConfigCache,
    proxy: &Proxy,
    backend_host: &str,
    tls_no_verify: bool,
    crls: &crate::tls::CrlList,
    global_ca_bundle_path: Option<&str>,
) -> Result<crate::dtls::BackendDtlsParams, anyhow::Error> {
    let epoch = cache.reload_epoch.load(Ordering::Acquire);
    if cache.built_under_epoch.swap(epoch, Ordering::AcqRel) != epoch {
        // Backend TLS material was reloaded in place: entries built from the
        // old bytes are already unreachable (epoch is in the key); clearing
        // just garbage-collects them.
        cache.entries.clear();
    }

    let key = backend_dtls_config_cache_key(
        proxy,
        backend_host,
        tls_no_verify,
        global_ca_bundle_path,
        crls,
        epoch,
    );
    if let Some(entry) = cache.entries.get(&key) {
        return Ok(entry.value().as_ref().clone());
    }

    let params = crate::dtls::build_backend_dtls_config(
        proxy,
        backend_host,
        tls_no_verify,
        crls,
        global_ca_bundle_path,
        cache.tls_policy.as_deref(),
    )?;
    let cached = Arc::new(params);
    let entry = cache.entries.entry(key).or_insert_with(|| cached.clone());
    Ok(entry.value().as_ref().clone())
}

enum ConnectedUdpBackend {
    Plain(UdpSocket),
    Dtls(crate::dtls::DtlsConnection),
}

enum UdpBackendCandidateError {
    Io(std::io::Error),
    Dtls(anyhow::Error),
}

impl From<std::io::Error> for UdpBackendCandidateError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

/// Bind, connect, and (when requested) complete DTLS using the shared rotated
/// DNS order. The DTLS parameters retain the original hostname for SNI and
/// certificate verification; only the UDP peer address changes per attempt.
async fn connect_udp_backend_candidates(
    candidates: &crate::dns::ResolvedAddresses,
    port: u16,
    connect_timeout: Duration,
    dtls_params: Option<crate::dtls::BackendDtlsParams>,
    socket_mark: Option<u32>,
) -> Result<(ConnectedUdpBackend, SocketAddr), anyhow::Error> {
    crate::dns::connect_candidates(candidates, port, connect_timeout, |addr| {
        let dtls_params = dtls_params.clone();
        async move {
            let bind_addr = if addr.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            let socket = UdpSocket::bind(bind_addr).await?;
            // NodeWaypoint UDP relay (issue #3286): the backend is an enrolled
            // pod, and the pod-veth tc guard drops UDP to an enrolled pod IP
            // unless the datagram carries the NodeWaypoint inbound auth mark —
            // the same proof the TCP inbound relay dial uses. Fail the
            // candidate rather than dialing unmarked into a guaranteed drop.
            if let Some(mark) = socket_mark.filter(|mark| *mark != 0) {
                #[cfg(unix)]
                {
                    use std::os::fd::AsRawFd;
                    crate::socket_opts::set_socket_mark(socket.as_raw_fd(), mark)?;
                }
                // Socket marks are a Linux concept; NodeWaypoint scoping never
                // runs on a non-unix target, so there is nothing to apply.
                #[cfg(not(unix))]
                let _ = mark;
            }
            socket.connect(addr).await?;
            match dtls_params {
                Some(params) => crate::dtls::DtlsConnection::connect(socket, params)
                    .await
                    .map(ConnectedUdpBackend::Dtls)
                    .map_err(UdpBackendCandidateError::Dtls),
                None => Ok(ConnectedUdpBackend::Plain(socket)),
            }
        }
    })
    .await
    .map_err(|error| match error {
        crate::dns::CandidateConnectError::TimedOut { last_addr } => anyhow::anyhow!(
            "UDP/DTLS connect budget exhausted after {}ms (last={})",
            connect_timeout.as_millis(),
            last_addr
        ),
        crate::dns::CandidateConnectError::Failed {
            last_addr,
            source: UdpBackendCandidateError::Io(source),
        } => anyhow::anyhow!(
            "All UDP DNS candidates failed (last={}): {}",
            last_addr,
            source
        ),
        crate::dns::CandidateConnectError::Failed {
            source: UdpBackendCandidateError::Dtls(source),
            ..
        } => StreamSetupError::with_colon_detail(
            StreamSetupKind::BackendDtlsHandshake,
            format!("{source:#}"),
        )
        .into(),
    })
}

/// Insert a pending-session gate for a new source without consuming an active
/// session slot. The active slot is reserved only after first-datagram plugin
/// checks and mesh destination enforcement admit the flow.
fn try_insert_pending_session_gate(
    pending_sessions: &PendingSessionMap,
    session_key: &UdpSessionKey,
    max_sessions: usize,
    forwarded_client: Option<SocketAddr>,
) -> Result<bool, anyhow::Error> {
    if pending_sessions.len() >= max_sessions {
        #[cfg(feature = "bench-udp-profile")]
        crate::udp_profile::operation_error(crate::udp_profile::Operation::PendingRaceGate);
        return Err(anyhow::anyhow!(
            "UDP pending session limit reached ({}), dropping datagram",
            max_sessions
        ));
    }
    match pending_sessions.map.entry(session_key.clone()) {
        dashmap::mapref::entry::Entry::Occupied(_) => {
            #[cfg(feature = "bench-udp-profile")]
            crate::udp_profile::lookup_outcome(
                crate::udp_profile::Operation::PendingRaceGate,
                true,
            );
            Ok(false)
        }
        dashmap::mapref::entry::Entry::Vacant(vacant) => {
            #[cfg(feature = "bench-udp-profile")]
            crate::udp_profile::lookup_outcome(
                crate::udp_profile::Operation::PendingRaceGate,
                false,
            );
            // Counted while the vacant entry still holds the shard lock, so a
            // concurrent removal can never decrement before this increment.
            pending_sessions.len.fetch_add(1, Ordering::AcqRel);
            vacant.insert(PendingDatagramQueue {
                forwarded_client,
                ..Default::default()
            });
            Ok(true)
        }
    }
}

/// Non-consuming check of the active-session cap. Returns `true` when the
/// listener already holds `FERRUM_UDP_MAX_SESSIONS` active sessions, so a
/// datagram from a new source can be dropped cheaply — before a pending gate is
/// created, a setup task is spawned, or first-datagram policy runs — without
/// reserving a slot. The real reservation still happens post-admission in
/// `process_new_session_datagram` for flows that pass plugin + mesh checks.
///
/// This restores the active-session cap's role as a cheap flood shield for a
/// maxed-out listener: once the slot reservation moved past admission, a
/// spoofed-source flood against a full listener could otherwise spawn setup
/// tasks and execute policy hooks for traffic the post-admission reservation is
/// certain to reject.
fn udp_active_session_cap_reached(metrics: &UdpProxyMetrics, max_sessions: usize) -> bool {
    metrics.active_sessions.load(Ordering::Relaxed) >= max_sessions as u64
}

/// Whether a datagram from a source with no established session must be
/// dropped.
///
/// Two independent process-level reasons, both a single relaxed atomic load and
/// neither allocating or locking:
///
/// * critical overload shedding, and
/// * the bounded last-known-good configuration fence (issue #3726) — a data
///   plane whose applied CP snapshot aged past
///   `FERRUM_DP_CONFIG_MAX_STALE_SECONDS` with no authoritative CP can no longer
///   be told that this listener, its backends, or its policy were revoked.
///
/// UDP has no handshake, but it does have a real new-session boundary: the
/// caller pairs this with `!sessions.contains_key(..)`, so established sessions
/// keep draining while no new source can start one under revoked policy. The
/// same predicate gates the DTLS pre-allocation and post-accept admission
/// checks, so no association path admits new work behind a stale configuration.
#[inline]
fn refuse_new_udp_source(overload: &crate::overload::OverloadState) -> bool {
    overload.reject_new_connections.load(Ordering::Relaxed)
        || crate::dp_config_freshness::new_traffic_blocked()
}

/// Atomically either remove the pending gate (when its queue is observed
/// empty) or take the queued datagrams for draining. Both the empty-check +
/// removal and the take happen under the same DashMap shard lock the recv
/// loop's append path uses, so a datagram appended concurrently is either
/// returned by a later call here or forwarded directly by the recv loop once
/// the gate is gone — never lost in between, never reordered relative to
/// backend sends.
fn take_pending_datagrams(
    pending_sessions: &PendingSessionMap,
    session_key: &UdpSessionKey,
) -> Option<Vec<PendingDatagram>> {
    match pending_sessions.map.entry(session_key.clone()) {
        dashmap::mapref::entry::Entry::Occupied(mut occupied) => {
            if occupied.get().datagrams.is_empty() {
                udp_count!(PendingEmptyRemove, 1);
                occupied.remove();
                pending_sessions.len.fetch_sub(1, Ordering::AcqRel);
                None
            } else {
                let queue = occupied.get_mut();
                udp_count!(PendingDrainDatagrams, queue.datagrams.len());
                udp_count!(PendingDrainBytes, queue.queued_bytes);
                queue.queued_bytes = 0;
                Some(std::mem::take(&mut queue.datagrams))
            }
        }
        dashmap::mapref::entry::Entry::Vacant(_) => None,
    }
}

#[derive(Debug)]
struct UdpDtlsIdleTimeout;

impl std::fmt::Display for UdpDtlsIdleTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UDP DTLS idle timeout")
    }
}

impl std::error::Error for UdpDtlsIdleTimeout {}

fn is_udp_dtls_idle_timeout(error: &anyhow::Error) -> bool {
    error.downcast_ref::<UdpDtlsIdleTimeout>().is_some()
}

/// The backend leg of a DTLS-terminating frontend session failed (a backend
/// UDP receive error, or the backend DTLS association ended) while the client
/// was still being served (issue #7186). Attributed `BackendError` /
/// `BackendToClient` like the plain-UDP reply task's backend receive error; the
/// class comes from the wrapped cause, classified post-wire.
#[derive(Debug)]
pub(crate) struct DtlsBackendRelayFailure(pub(crate) anyhow::Error);

impl std::fmt::Display for DtlsBackendRelayFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DTLS backend receive failed: {}", self.0)
    }
}

impl std::error::Error for DtlsBackendRelayFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        let cause: &(dyn std::error::Error + 'static) = self.0.as_ref();
        Some(cause)
    }
}

fn is_dtls_backend_relay_failure(error: &anyhow::Error) -> bool {
    error.downcast_ref::<DtlsBackendRelayFailure>().is_some()
}

struct UdpSessionSlotReservation {
    metrics: Arc<UdpProxyMetrics>,
    active: bool,
    /// Per-effective-source-IP slot taken by the SAME admission call that took
    /// the listener-wide slot (issue #4544). `None` when the dimension is
    /// disabled. Handed to the created session through
    /// [`Self::take_per_ip_guard`] so the counter follows the session's
    /// exactly-once release discipline; if the session is never created it
    /// drops here with the reservation.
    per_ip: Option<crate::proxy::PerIpConnectionGuard>,
}

impl UdpSessionSlotReservation {
    fn disarm(&mut self) {
        self.active = false;
    }

    /// Transfer the per-source slot to the session that is about to be built.
    fn take_per_ip_guard(&mut self) -> Option<crate::proxy::PerIpConnectionGuard> {
        self.per_ip.take()
    }
}

impl Drop for UdpSessionSlotReservation {
    fn drop(&mut self) {
        if self.active {
            self.metrics.active_sessions.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// Typed refusal returned by [`reserve_udp_session_slot`] when a session
/// admission bound (listener-wide or per-source) is full.
///
/// Client/policy noise: the sender controls its rate (and, over UDP, can spoof
/// its source), so [`is_client_or_policy_udp_setup_drop`] keeps it at `debug!`.
/// The per-source refusal is already reported through the rate-limited,
/// fixed-cardinality [`record_udp_per_ip_rejection`].
#[derive(Debug)]
struct UdpSessionAdmissionRefused {
    per_source: bool,
    limit: u64,
}

impl std::fmt::Display for UdpSessionAdmissionRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.per_source {
            write!(
                f,
                "UDP per-source session limit reached ({}), dropping datagram",
                self.limit
            )
        } else {
            write!(
                f,
                "UDP session limit reached ({}), dropping datagram",
                self.limit
            )
        }
    }
}

impl std::error::Error for UdpSessionAdmissionRefused {}

/// The listener stopped while a session was still being set up.
#[derive(Debug)]
struct UdpSetupListenerStopped;

impl std::fmt::Display for UdpSetupListenerStopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UDP listener stopped during session setup")
    }
}

impl std::error::Error for UdpSetupListenerStopped {}

/// Reserve one session slot against BOTH the listener-wide
/// `FERRUM_UDP_MAX_SESSIONS` bound and the per-effective-source-IP
/// `FERRUM_UDP_MAX_SESSIONS_PER_IP` bound (issue #4544).
///
/// One admission point and one release path for the two dimensions, so neither
/// can be taken without the other: the listener slot is claimed first, and a
/// per-source refusal releases it before returning. `client_ip` is the
/// EFFECTIVE source — the authenticated forwarded client when a datagram
/// client-address envelope was accepted, the socket peer otherwise.
fn reserve_udp_session_slot(
    metrics: &Arc<UdpProxyMetrics>,
    max_sessions: usize,
    client_ip: &str,
    proxy_id: &str,
    listen_port: u16,
) -> Result<UdpSessionSlotReservation, anyhow::Error> {
    let prev = metrics.active_sessions.fetch_add(1, Ordering::Relaxed);
    if prev >= max_sessions as u64 {
        metrics.active_sessions.fetch_sub(1, Ordering::Relaxed);
        return Err(anyhow::Error::new(UdpSessionAdmissionRefused {
            per_source: false,
            limit: max_sessions as u64,
        }));
    }
    let mut reservation = UdpSessionSlotReservation {
        metrics: Arc::clone(metrics),
        active: true,
        per_ip: None,
    };
    match metrics.per_ip_admission.try_acquire(client_ip) {
        Ok(guard) => reservation.per_ip = guard,
        Err(crate::proxy::PerIpLimitExceeded) => {
            record_udp_per_ip_rejection(metrics, proxy_id, listen_port);
            // `reservation` releases the listener-wide slot on drop.
            return Err(anyhow::Error::new(UdpSessionAdmissionRefused {
                per_source: true,
                limit: metrics.per_ip_admission.max,
            }));
        }
    }

    Ok(reservation)
}

fn udp_session_shard_amount(override_value: usize) -> usize {
    crate::util::sharding::pool_shard_amount(override_value)
}

/// Per-session view of the pinned epoch. `proxy` borrows from that epoch
/// (which the setup task holds for the whole setup) instead of cloning the
/// whole `Proxy` per new session (issue #7167).
struct UdpSessionEpochView<'e> {
    proxy: &'e Proxy,
    plugins: Arc<Vec<Arc<dyn Plugin>>>,
    datagram_plugins: Arc<[Arc<dyn Plugin>]>,
    consumer_index: Arc<ConsumerIndex>,
    sni_hostname: Option<String>,
}

fn resolve_udp_session_epoch_view<'e>(
    listener_proxy_id: &str,
    listener_proxy_namespace: &str,
    epoch: &'e RequestEpoch,
    initial_data: &[u8],
    sni_proxy_ids: Option<&[NamespacedResourceId]>,
    listen_port: u16,
) -> Result<UdpSessionEpochView<'e>, anyhow::Error> {
    // The proxy that names a shared listener is one candidate among several, and
    // an edit can take it out of the group while the listener still runs. Ask
    // every candidate, as the TCP listener does: a datagram whose SNI is not
    // read goes to the port's catch-all proxy, whichever host it names.
    let routes_by_sni = match sni_proxy_ids {
        Some(candidates) => candidates.iter().any(|candidate| {
            epoch
                .proxy_by_namespaced_id(&candidate.namespace, &candidate.id)
                .is_some_and(|proxy| proxy.passthrough)
        }),
        None => {
            epoch
                .proxy_by_namespaced_id(listener_proxy_namespace, listener_proxy_id)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "Proxy {listener_proxy_namespace}/{listener_proxy_id} not found"
                    )
                })?
                .passthrough
        }
    };

    let sni_hostname = if routes_by_sni {
        match super::sni::extract_sni_from_dtls_client_hello(initial_data) {
            super::sni::DtlsSniResult::Hostname(host) => Some(host),
            super::sni::DtlsSniResult::NoSni => None,
            super::sni::DtlsSniResult::InvalidFragment => {
                // A DTLS continuation fragment (fragment_offset != 0) as the first
                // datagram for this client tuple carries no parseable ClientHello
                // start. Drop it instead of letting `None` (no-SNI) bind it to the
                // empty-host catch-all proxy and create a bogus session.
                return Err(anyhow::anyhow!(
                    "Dropping DTLS continuation fragment (no ClientHello start) on port {}",
                    listen_port
                ));
            }
            super::sni::DtlsSniResult::Malformed => {
                return Err(anyhow::anyhow!(
                    "Dropping malformed DTLS ClientHello on port {}",
                    listen_port
                ));
            }
        }
    } else {
        None
    };

    // Shared passthrough ports can host same-ID proxies owned by different
    // namespaces, so SNI selects a full `(namespace, id)` identity.
    let (resolved_namespace, resolved_proxy_id) = if let Some(sni_ids) = sni_proxy_ids {
        let matched =
            super::sni::resolve_proxy_by_sni_in_epoch(sni_hostname.as_deref(), sni_ids, epoch)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "No matching passthrough proxy for SNI {:?} on port {}",
                        sni_hostname,
                        listen_port
                    )
                })?;
        let proxy_of =
            |id: &NamespacedResourceId| epoch.proxy_by_namespaced_id(&id.namespace, &id.id);
        let serves_port = |proxy: &Proxy| {
            proxy.effective_scheme().is_udp() && proxy.listen_port == Some(listen_port)
        };
        let matched = if proxy_of(matched).is_some_and(serves_port) {
            matched
        } else {
            // This candidate left the port, and its new `hosts` say nothing
            // about the port. Prefer a remaining candidate that names the host.
            // The catch-all proxy does not inherit it before the listener
            // restarts without the candidate.
            super::sni::resolve_serving_proxy_by_sni_in_epoch(
                sni_hostname.as_deref(),
                sni_ids,
                epoch,
                serves_port,
            )
            .filter(|id| proxy_of(id).is_some_and(|proxy| !proxy.hosts.is_empty()))
            .unwrap_or(matched)
        };
        (matched.namespace.as_str(), matched.id.as_str())
    } else {
        (listener_proxy_namespace, listener_proxy_id)
    };

    let proxy = epoch
        .proxy_by_namespaced_id(resolved_namespace, resolved_proxy_id)
        .ok_or_else(|| {
            anyhow::anyhow!("Proxy {resolved_namespace}/{resolved_proxy_id} not found")
        })?;
    // An edit can turn this proxy into an HTTP or TCP proxy while the listener
    // still runs; open no session to the backend of the new proxy.
    if !proxy.effective_scheme().is_udp() {
        return Err(anyhow::anyhow!(
            "Proxy {resolved_namespace}/{resolved_proxy_id} is no longer a UDP proxy"
        ));
    }
    let plugins =
        epoch
            .plugin_cache
            .plugins_for_protocol(&proxy.namespace, &proxy.id, ProxyProtocol::Udp);
    let datagram_plugins: Arc<[Arc<dyn Plugin>]> = plugins
        .iter()
        .filter(|p| p.requires_udp_datagram_hooks())
        .cloned()
        .collect();
    let consumer_index = Arc::new(ConsumerIndex::from_inner(Arc::clone(&epoch.consumer_index)));

    Ok(UdpSessionEpochView {
        proxy,
        plugins,
        datagram_plugins,
        consumer_index,
        sni_hostname,
    })
}

#[allow(clippy::too_many_arguments)]
async fn udp_datagram_allowed(
    datagram_plugins: &[Arc<dyn Plugin>],
    client_ip: Arc<str>,
    client_ip_addr: IpAddr,
    proxy_id: Arc<str>,
    proxy_name: Option<Arc<str>>,
    listen_port: u16,
    payload: &[u8],
    payload_kind: StreamBytesKind,
    direction: UdpDatagramDirection,
    metadata_sink: Option<UdpMetadataSink<'_>>,
    admission_datagram: bool,
) -> bool {
    if datagram_plugins.is_empty() {
        return true;
    }

    let ctx = UdpDatagramContext {
        client_ip,
        client_ip_addr,
        proxy_id,
        proxy_name,
        listen_port,
        datagram_size: payload.len(),
        direction,
        payload,
        payload_kind,
        metadata_sink,
        admission_datagram,
    };
    for plugin in datagram_plugins {
        if matches!(plugin.on_udp_datagram(&ctx).await, UdpDatagramVerdict::Drop) {
            return false;
        }
    }
    true
}

struct UdpDisconnectContext<'a> {
    namespace: &'a str,
    proxy_id: &'a str,
    proxy_name: Option<&'a str>,
    session: &'a UdpSession,
    backend_scheme: BackendScheme,
    listen_port: u16,
    /// Process-monotonic disconnect instant (same clock as `created_at`).
    disconnected_ms: u64,
    /// Civil/UTC disconnect time for `timestamp_disconnected` rendering only.
    disconnected_wall_at: crate::time_compat::UtcTimestamp,
    connection_error: Option<String>,
    error_class: Option<crate::retry::ErrorClass>,
    disconnect_direction: Option<crate::plugins::Direction>,
    disconnect_cause: Option<crate::plugins::DisconnectCause>,
}

/// Elapsed session/idle duration from monotonic endpoints. Wall clocks are
/// never consulted — a backward civil-clock step must not clamp duration to
/// zero, and a forward step must not inflate it.
#[inline]
fn stream_duration_ms_from_mono(start_ms: u64, end_ms: u64) -> f64 {
    end_ms.saturating_sub(start_ms) as f64
}

/// Idle-expiry predicate on the shared coarse monotonic clock.
#[inline]
pub(crate) fn udp_idle_expired(
    now_mono_ms: u64,
    last_activity_ms: u64,
    idle_timeout_ms: u64,
) -> bool {
    now_mono_ms.saturating_sub(last_activity_ms) > idle_timeout_ms
}

/// Whether a UDP/DTLS application-datagram outcome should refresh the shared
/// idle watermark used by session cleanup / `dtls_shared_idle_watchdog`.
///
/// Policy-rejected receives (for example `udp_rate_limiting` Drop) and failed
/// forwards must not extend session lifetime. Handshake/control traffic is
/// handled by the DTLS stack before the application relay and is not gated by
/// this predicate; admitted client→backend and successfully delivered
/// backend→client application datagrams must refresh.
#[inline]
pub(crate) fn udp_idle_activity_should_refresh(
    policy_admitted: bool,
    forward_or_deliver_succeeded: bool,
) -> bool {
    policy_admitted && forward_or_deliver_succeeded
}

/// Advance the shared idle watermark to `now_ms` when
/// [`udp_idle_activity_should_refresh`] is true.
#[inline]
pub(crate) fn maybe_touch_udp_idle_activity(
    activity_ms: &AtomicU64,
    now_ms: u64,
    policy_admitted: bool,
    forward_or_deliver_succeeded: bool,
) {
    if udp_idle_activity_should_refresh(policy_admitted, forward_or_deliver_succeeded) {
        activity_ms.store(now_ms, Ordering::Relaxed);
    }
}

/// Restore private correlation ownership after every plugin-writable metadata
/// merge and immediately before the disconnect summary becomes observable.
pub(crate) fn finalize_stream_summary_metadata(
    mut metadata: crate::plugins::MetadataMap,
    correlation_ids: &CorrelationIdState,
) -> crate::plugins::MetadataMap {
    correlation_ids.project_correlation_ids(&mut metadata);
    metadata
}

fn build_udp_stream_summary(context: UdpDisconnectContext<'_>) -> StreamTransactionSummary {
    let created_ms = context.session.created_at.load(Ordering::Relaxed);
    let writable_metadata = context
        .session
        .metadata
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let metadata =
        finalize_stream_summary_metadata(writable_metadata, &context.session.correlation_ids);

    StreamTransactionSummary {
        namespace: context.namespace.to_string(),
        proxy_id: context.proxy_id.to_string(),
        proxy_lifecycle_generation: context.session.proxy_lifecycle_generation,
        // Carry the connect-time execution-trigger outcomes so a skipped
        // instance stays skipped at disconnect.
        plugin_trigger_decisions: context.session.plugin_trigger_decisions.clone(),
        proxy_name: context.proxy_name.map(|name| name.to_string()),
        // Resolved client identity captured at admission (the authenticated
        // forwarded client when datagram metadata supplied one, else the socket
        // peer), so connect and disconnect records agree.
        client_ip: context.session.datagram_client_ip.to_string(),
        consumer_username: context.session.consumer_username.clone(),
        principal_origin: context.session.principal_origin,
        auth_method: context.session.auth_method,
        backend_target: context.session.backend_target.clone(),
        backend_resolved_ip: Some(context.session.backend_resolved_ip.clone()),
        protocol: context.backend_scheme.to_string(),
        listen_port: context.listen_port,
        duration_ms: stream_duration_ms_from_mono(created_ms, context.disconnected_ms),
        bytes_sent: context.session.bytes_sent.load(Ordering::Relaxed),
        bytes_received: context.session.bytes_received.load(Ordering::Relaxed),
        connection_error: context.connection_error,
        error_class: context.error_class,
        disconnect_direction: context.disconnect_direction,
        disconnect_cause: context.disconnect_cause,
        timestamp_connected: context.session.connected_wall_at.to_rfc3339(),
        timestamp_disconnected: context.disconnected_wall_at.to_rfc3339(),
        sni_hostname: context.session.sni_hostname.clone(),
        metadata,
    }
}

async fn emit_udp_stream_disconnect(
    plugins: &[Arc<dyn Plugin>],
    context: UdpDisconnectContext<'_>,
) {
    if plugins.is_empty() && context.error_class.is_none() {
        return;
    }

    let summary = build_udp_stream_summary(context);
    crate::runtime_metrics::global_ref().record_stream_transaction(&summary);
    if plugins.is_empty() {
        return;
    }
    for plugin in plugins {
        plugin.on_stream_disconnect(&summary).await;
    }
}

/// Race-free ownership + attribution state for one UDP session setup attempt.
///
/// Exactly one side may emit a stream summary for a setup attempt:
///
/// * **setup** owns failures observed *before* `sessions.insert`;
/// * **the published session** owns everything after that insert, including
///   the error the spawned setup task later observes.
///
/// Reading the session map back after the fact cannot answer that question.
/// A published session can already have been removed — idle expiry, listener
/// shutdown, reload, or an explicit close — by the time the spawned task
/// inspects the map, so a `contains_key` probe reports "never published" for a
/// session that already emitted its own disconnect summary and produces a
/// duplicate. Publication is therefore recorded by the operation that performs
/// it, and never re-derived.
///
/// The same value carries the exact epoch the attempt was admitted under, so a
/// setup-failure summary can never be attributed to a *later* configuration
/// generation than the one that admitted it.
#[derive(Default)]
pub(crate) struct UdpSetupProgress {
    /// Set by [`Self::mark_published`] at the `sessions.insert` that publishes
    /// the session. Once set, setup owns nothing.
    published: bool,
    /// `(namespace, id)` of the proxy the datagram selected, once known.
    proxy: Option<(String, String)>,
    /// Present once stream admission ran against a resolved epoch view.
    attribution: Option<UdpSetupAttribution>,
    /// The backend target actually selected for this session (load balancer,
    /// mesh preselection, or the proxy's configured host/port), recorded the
    /// moment selection settles rather than reconstructed after the failure.
    backend_target: Option<String>,
    /// The resolved backend IP, once DNS/connect settled on one.
    backend_resolved_ip: Option<String>,
}

/// The admitted epoch's attribution for a setup attempt, captured at the
/// `on_stream_connect` chain's exit and never re-read from the current epoch.
struct UdpSetupAttribution {
    /// The exact stream plugin slice this attempt was admitted against. It
    /// outlives the setup's epoch, so it releases through the same guard.
    plugins: crate::proxy::relay_shards::DropArcOnMainRuntime<Vec<Arc<dyn Plugin>>>,
    proxy_name: Option<String>,
    protocol: String,
    proxy_lifecycle_generation: Option<u64>,
    /// Connect-time per-instance execution-trigger decisions, so a skipped
    /// instance stays skipped on the setup-failure summary exactly as it does
    /// on a session-owned disconnect summary.
    plugin_trigger_decisions: crate::plugins::StreamTriggerDecisions,
    consumer_username: Option<String>,
    principal_origin: Option<crate::plugins::utils::principal::PrincipalOrigin>,
    auth_method: Option<&'static str>,
    sni_hostname: Option<String>,
    metadata: crate::plugins::MetadataMap,
    /// The proxy's configured host/port, used only when the attempt failed
    /// before any target selection settled.
    configured_backend_target: String,
}

impl UdpSetupProgress {
    /// The proxy this attempt belongs to. A listener that several proxies share
    /// starts every attempt under the proxy that names it.
    pub(crate) fn record_proxy(&mut self, namespace: &str, proxy_id: &str) {
        self.proxy = Some((namespace.to_string(), proxy_id.to_string()));
    }

    /// `(namespace, id)` of the proxy to report a failure for.
    fn proxy_or<'a>(&'a self, namespace: &'a str, proxy_id: &'a str) -> (&'a str, &'a str) {
        self.proxy
            .as_ref()
            .map_or((namespace, proxy_id), |(namespace, proxy_id)| {
                (namespace.as_str(), proxy_id.as_str())
            })
    }

    /// Record the epoch/plugin/identity facts of the admission chain that just
    /// ran. Called on the admission chain's single exit point so a rejected,
    /// revalidation-failed, and admitted attempt all carry the same generation.
    pub(crate) fn record_stream_admission(
        &mut self,
        plugins: Arc<Vec<Arc<dyn Plugin>>>,
        proxy_name: Option<&str>,
        backend_scheme: BackendScheme,
        configured_backend_target: String,
        stream_ctx: &StreamConnectionContext,
    ) {
        self.attribution = Some(UdpSetupAttribution {
            plugins: crate::proxy::relay_shards::DropArcOnMainRuntime::new(plugins),
            proxy_name: proxy_name.map(str::to_string),
            protocol: backend_scheme.to_string(),
            proxy_lifecycle_generation: stream_ctx.proxy_lifecycle_generation,
            plugin_trigger_decisions: stream_ctx.plugin_trigger_decisions(),
            consumer_username: stream_ctx.effective_identity().map(str::to_owned),
            principal_origin: stream_ctx.principal_origin(),
            auth_method: stream_ctx.auth_method,
            sni_hostname: stream_ctx.sni_hostname.clone(),
            metadata: stream_ctx.snapshot_summary_metadata(),
            configured_backend_target,
        });
    }

    /// The backend this attempt actually selected. Write-once: mesh
    /// preselection settles the target before admission, and `create_session`
    /// reuses that same pair, so the first recorded selection is the real one.
    pub(crate) fn record_backend_selection(&mut self, host: &str, port: u16) {
        if self.backend_target.is_none() {
            self.backend_target = Some(format!("{host}:{port}"));
        }
    }

    /// The address the selected target resolved to, once connect settled.
    pub(crate) fn record_backend_resolved_ip(&mut self, ip: std::net::IpAddr) {
        self.backend_resolved_ip = Some(ip.to_string());
    }

    /// The session is now in the session map and owns its own disconnect
    /// summary.
    pub(crate) fn mark_published(&mut self) {
        self.published = true;
    }

    /// Whether setup — rather than a published session — owns this failure.
    pub(crate) fn owns_setup_failure(&self) -> bool {
        !self.published
    }

    /// Whether stream admission ran, i.e. whether there is an admitted epoch to
    /// attribute a failure to.
    pub(crate) fn has_admitted_attribution(&self) -> bool {
        self.attribution.is_some()
    }

    /// Emit the setup-failure summary when, and only when, setup owns it.
    ///
    /// Returns whether a summary was emitted, so callers and tests can assert
    /// exactly-once emission without inspecting the session map.
    pub(crate) async fn emit_setup_failure_if_owner(
        &self,
        context: UdpSetupFailureContext<'_>,
    ) -> bool {
        if !self.owns_setup_failure() {
            return false;
        }
        self.emit_setup_failure(context).await;
        true
    }

    async fn emit_setup_failure(&self, context: UdpSetupFailureContext<'_>) {
        let class = dtls_error_class(context.error);
        let disconnect_cause = Some(dtls_disconnect_cause(context.error, &class));
        let disconnect_direction = Some(dtls_disconnect_direction(context.error, &class));
        // Bounded, redacted exactly like every other stream summary: the
        // `connection_error` string is the same `Display` a session-owned
        // summary carries, and `metadata` is serialized through the shared
        // redacting serializer on `StreamTransactionSummary`.
        let connection_error = Some(context.error.to_string());
        let selected_backend_target = self.backend_target.clone();
        let (namespace, proxy_id) = self.proxy_or(context.namespace, context.proxy_id);
        let summary = match self.attribution.as_ref() {
            Some(attribution) => StreamTransactionSummary {
                namespace: namespace.to_string(),
                proxy_id: proxy_id.to_string(),
                proxy_lifecycle_generation: attribution.proxy_lifecycle_generation,
                plugin_trigger_decisions: attribution.plugin_trigger_decisions.clone(),
                proxy_name: attribution.proxy_name.clone(),
                client_ip: context.client_ip.to_string(),
                consumer_username: attribution.consumer_username.clone(),
                principal_origin: attribution.principal_origin,
                auth_method: attribution.auth_method,
                backend_target: selected_backend_target
                    .unwrap_or_else(|| attribution.configured_backend_target.clone()),
                backend_resolved_ip: self.backend_resolved_ip.clone(),
                protocol: attribution.protocol.clone(),
                listen_port: context.listen_port,
                duration_ms: context.duration_ms,
                bytes_sent: 0,
                bytes_received: 0,
                connection_error,
                error_class: Some(class),
                disconnect_direction,
                disconnect_cause,
                timestamp_connected: context.connected_wall_at.to_rfc3339(),
                timestamp_disconnected: crate::time_compat::UtcTimestamp::now().to_rfc3339(),
                sni_hostname: attribution.sni_hostname.clone(),
                metadata: attribution.metadata.clone(),
            },
            // Explicit bounded fallback: the attempt failed before any epoch
            // view resolved, so there is no admitted plugin slice and no
            // admitted proxy generation. Record the transaction so operators
            // still see the failure, but attribute nothing: no generation, no
            // trigger decisions, no proxy name, no backend target, and — below
            // — no plugin notification. Invoking the *current* generation's
            // plugins here would attribute a failure to a configuration that
            // never admitted it.
            None => StreamTransactionSummary {
                namespace: namespace.to_string(),
                proxy_id: proxy_id.to_string(),
                proxy_lifecycle_generation: None,
                plugin_trigger_decisions: Default::default(),
                proxy_name: None,
                client_ip: context.client_ip.to_string(),
                consumer_username: None,
                principal_origin: None,
                auth_method: None,
                backend_target: String::new(),
                backend_resolved_ip: None,
                // The listener's own frontend transport, which is a static
                // listener fact rather than a config lookup.
                protocol: BackendScheme::Udp.to_string(),
                listen_port: context.listen_port,
                duration_ms: context.duration_ms,
                bytes_sent: 0,
                bytes_received: 0,
                connection_error,
                error_class: Some(class),
                disconnect_direction,
                disconnect_cause,
                timestamp_connected: context.connected_wall_at.to_rfc3339(),
                timestamp_disconnected: crate::time_compat::UtcTimestamp::now().to_rfc3339(),
                sni_hostname: None,
                metadata: Default::default(),
            },
        };
        crate::runtime_metrics::global_ref().record_stream_transaction(&summary);
        let Some(attribution) = self.attribution.as_ref() else {
            return;
        };
        // Same carrier contract as a session-owned disconnect: notify every
        // instance of the admitted slice and let each one consult the
        // connect-time decision carried on the summary.
        for plugin in attribution.plugins.iter() {
            plugin.on_stream_disconnect(&summary).await;
        }
    }
}

/// Setup-phase UDP/DTLS failure that never published a session: DNS, plugin
/// reject, empty pool, connect, and similar.
pub(crate) struct UdpSetupFailureContext<'a> {
    pub(crate) namespace: &'a str,
    pub(crate) proxy_id: &'a str,
    pub(crate) client_ip: &'a str,
    pub(crate) listen_port: u16,
    pub(crate) connected_wall_at: crate::time_compat::UtcTimestamp,
    pub(crate) duration_ms: f64,
    pub(crate) error: &'a anyhow::Error,
}

/// Snapshot the attribution of a frontend-DTLS connection the
/// `on_stream_connect` chain rejected, taken at the chain's exit exactly like
/// plain UDP's `UdpSetupProgress::record_stream_admission`.
///
/// Synchronous on purpose: the context is borrowed only here, never across an
/// await.
pub(crate) fn dtls_plugin_rejection_progress(
    plugins: Arc<Vec<Arc<dyn Plugin>>>,
    proxy_name: Option<&str>,
    backend_scheme: BackendScheme,
    configured_backend_target: String,
    stream_ctx: &StreamConnectionContext,
) -> UdpSetupProgress {
    let mut progress = UdpSetupProgress::default();
    progress.record_stream_admission(
        plugins,
        proxy_name,
        backend_scheme,
        configured_backend_target,
        stream_ctx,
    );
    progress
}

/// Terminal facts of a plugin-rejected frontend-DTLS connection.
pub(crate) struct DtlsPluginRejection<'a> {
    pub(crate) namespace: &'a str,
    pub(crate) proxy_id: &'a str,
    pub(crate) client_ip: &'a str,
    pub(crate) listen_port: u16,
    pub(crate) connected_wall_at: crate::time_compat::UtcTimestamp,
    pub(crate) duration_ms: f64,
}

/// Emit the one terminal summary for a plugin-rejected frontend-DTLS
/// connection through the same setup-failure path a plain-UDP plugin reject
/// uses.
///
/// The summary is zero-byte, classified as a client-side
/// `StreamSetupKind::RejectedByPlugin`, attributed to the admitting plugin
/// slice, generation, and trigger decisions recorded in `progress`, and
/// carries the metadata the chain wrote (for example `ip_restriction.reason`).
/// The admitting slice's `on_stream_disconnect` observers receive it. Returns
/// whether a summary was emitted.
pub(crate) async fn emit_dtls_plugin_rejection_summary(
    progress: UdpSetupProgress,
    rejection: DtlsPluginRejection<'_>,
) -> bool {
    let error: anyhow::Error = StreamSetupError::new(
        StreamSetupKind::RejectedByPlugin,
        DTLS_SESSION_SETUP_CONTEXT,
    )
    .into();
    progress
        .emit_setup_failure_if_owner(UdpSetupFailureContext {
            namespace: rejection.namespace,
            proxy_id: rejection.proxy_id,
            client_ip: rejection.client_ip,
            listen_port: rejection.listen_port,
            connected_wall_at: rejection.connected_wall_at,
            duration_ms: rejection.duration_ms,
            error: &error,
        })
        .await
}

struct DtlsDisconnectContext<'a> {
    namespace: &'a str,
    proxy_id: &'a str,
    proxy_name: Option<&'a str>,
    proxy_lifecycle_generation: Option<u64>,
    /// Resolved client endpoint: the authenticated forwarded client when the
    /// datagram client-address gate supplied one, else the socket peer. This is
    /// the summary's `client_ip`, matching what `on_stream_connect` saw.
    resolved_client: SocketAddr,
    consumer_username: Option<String>,
    principal_origin: Option<crate::plugins::utils::principal::PrincipalOrigin>,
    auth_method: Option<&'static str>,
    backend_target: &'a str,
    backend_resolved_ip: Option<&'a str>,
    backend_scheme: BackendScheme,
    listen_port: u16,
    /// Civil/UTC connect time for human-readable rendering only.
    connected_at: crate::time_compat::UtcTimestamp,
    /// Civil/UTC disconnect time for human-readable rendering only.
    disconnected_at: crate::time_compat::UtcTimestamp,
    /// Elapsed session duration from `Instant` (monotonic), never wall delta.
    duration_ms: f64,
    bytes_sent: u64,
    bytes_received: u64,
    connection_error: Option<String>,
    error_class: Option<crate::retry::ErrorClass>,
    disconnect_direction: Option<crate::plugins::Direction>,
    disconnect_cause: Option<crate::plugins::DisconnectCause>,
    /// Frontend DTLS ClientHello SNI captured at accept and exposed on
    /// `StreamConnectionContext` during `on_stream_connect`. Carried into the
    /// disconnect summary so logging sinks keep connect/disconnect parity.
    sni_hostname: Option<String>,
    metadata: &'a crate::plugins::MetadataMap,
    correlation_ids: &'a CorrelationIdState,
    /// Per-instance execution-trigger decisions captured from the accepted
    /// connection's `StreamConnectionContext`, so `on_stream_disconnect` agrees
    /// with `on_stream_connect`.
    plugin_trigger_decisions: crate::plugins::StreamTriggerDecisions,
}

fn build_dtls_stream_summary(context: DtlsDisconnectContext<'_>) -> StreamTransactionSummary {
    let metadata =
        finalize_stream_summary_metadata(context.metadata.clone(), context.correlation_ids);

    StreamTransactionSummary {
        namespace: context.namespace.to_string(),
        proxy_id: context.proxy_id.to_string(),
        proxy_lifecycle_generation: context.proxy_lifecycle_generation,
        plugin_trigger_decisions: context.plugin_trigger_decisions,
        proxy_name: context.proxy_name.map(|name| name.to_string()),
        client_ip: crate::util::client_identity::canonical_ip_string(context.resolved_client.ip()),
        consumer_username: context.consumer_username,
        principal_origin: context.principal_origin,
        auth_method: context.auth_method,
        backend_target: context.backend_target.to_string(),
        backend_resolved_ip: context.backend_resolved_ip.map(str::to_string),
        protocol: context.backend_scheme.to_string(),
        listen_port: context.listen_port,
        duration_ms: context.duration_ms,
        bytes_sent: context.bytes_sent,
        bytes_received: context.bytes_received,
        connection_error: context.connection_error,
        error_class: context.error_class,
        disconnect_direction: context.disconnect_direction,
        disconnect_cause: context.disconnect_cause,
        timestamp_connected: context.connected_at.to_rfc3339(),
        timestamp_disconnected: context.disconnected_at.to_rfc3339(),
        sni_hostname: context.sni_hostname,
        metadata,
    }
}

/// Flush a GSO batch buffer to the client via the frontend socket.
///
/// When `local` is `Some`, an IP(v6)_PKTINFO cmsg is attached so the kernel
/// uses it as the reply source (skipping the routing lookup). The address
/// family must match `client_addr` — mismatched families fall through to the
/// legacy GSO path without pktinfo. The captured `ifindex` is carried through
/// so scoped IPv6 (link-local) replies egress the correct interface zone.
#[cfg(target_os = "linux")]
fn flush_gso_batch(
    gso_batch: &mut super::udp_batch::GsoBatchBuf,
    frontend: &UdpSocket,
    client_addr: SocketAddr,
    local: Option<crate::socket_opts::PktinfoLocal>,
) -> std::io::Result<usize> {
    use std::os::unix::io::AsRawFd;
    let (dest, dest_len) = super::udp_batch::std_to_sockaddr_storage(client_addr);
    let effective_local = match (local.map(|l| l.ip), client_addr) {
        (Some(IpAddr::V4(_)), SocketAddr::V4(_)) | (Some(IpAddr::V6(_)), SocketAddr::V6(_)) => {
            local
        }
        _ => None,
    };
    gso_batch.flush_to(frontend.as_raw_fd(), &dest, dest_len, effective_local)
}

/// Send a single datagram directly to the client, honoring the captured
/// IP(v6)_PKTINFO reply-source address when present.
///
/// Escape hatch for datagrams the GSO batch cannot represent — zero-length
/// keepalives (`GsoBatchBuf::push` rejects empty payloads because a UDP GSO
/// segment cannot be zero-sized) and oversize post-flush refusals. Plain
/// `UdpSocket::send_to` here would bypass pktinfo and let the kernel pick the
/// source IP, so replies from a wildcard-bound listener could leave with the
/// wrong source address and be discarded by the client.
///
/// Every asynchronous wait (`send_to`, `writable`) is owned by the admitted
/// absolute authorization plan. After `writable()` reports readiness the plan
/// is re-read immediately before the pktinfo syscall so expiry wins over send
/// readiness at that boundary too.
/// Termination reason surfaced by a reply-side commit boundary check.
///
/// Enforced before every mid-burst flush, fallback direct send, and post-wait
/// retry so buffered or suspended replies can never cross session stop,
/// shutdown, NodeWaypoint source/destination revocation, or credential expiry.
#[cfg(target_os = "linux")]
enum UdpReplyCommitStop {
    Stopped,
    AuthorizationExpired(crate::proxy::auth_lifetime::StreamAuthTermination),
    PolicyRejected(String),
}

/// Lock-free check for whether a shutdown `watch::Receiver<bool>` has fired.
///
/// Uses `has_changed()` (a single atomic state load in Tokio, acquiring no
/// `RwLock`) on the common unchanged (`false`) path, falling back to
/// `borrow()` only after the sender actually publishes a new value. Treating
/// a closed channel (`Err`) as triggered matches `udp_reply_shutdown_cancel`.
#[inline]
fn shutdown_watch_triggered(rx: &watch::Receiver<bool>) -> bool {
    match rx.has_changed() {
        Ok(false) => false,
        Ok(true) => *rx.borrow(),
        Err(_) => true,
    }
}

/// Shared commit-boundary & cancellation guard passed into Linux reply batching
/// and direct-send fallback helpers.
///
/// Reuses the caller's single pinned `stop_notified` future so `notify_one()`
/// on `UdpSession::stop_notify` can never be diverted to a second waiter.
#[cfg(target_os = "linux")]
struct UdpReplyCommitGuard<'a, 'b> {
    session: &'a UdpSession,
    metrics: &'a UdpProxyMetrics,
    client_addr: SocketAddr,
    proxy_id: &'a str,
    authorization: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
    stop_notified: std::pin::Pin<&'a mut tokio::sync::futures::Notified<'b>>,
    listener_shutdown: &'a mut watch::Receiver<bool>,
    global_shutdown: &'a mut Option<watch::Receiver<bool>>,
}

#[cfg(target_os = "linux")]
impl UdpReplyCommitGuard<'_, '_> {
    #[inline]
    fn check_policy(&self) -> Option<UdpReplyCommitStop> {
        if self.session.stop_reply_task.load(Ordering::Acquire)
            || shutdown_watch_triggered(self.listener_shutdown)
            || self
                .global_shutdown
                .as_ref()
                .is_some_and(shutdown_watch_triggered)
        {
            return Some(UdpReplyCommitStop::Stopped);
        }
        if let Some(source) = self.session.node_waypoint_source.as_ref()
            && let Err(refusal) = source.revalidate(source.ingress_ifindex, self.client_addr.ip())
        {
            source.scoping.index.warn_refusal(
                self.proxy_id,
                &udp_session_client_ip(self.client_addr),
                refusal,
            );
            self.session.expired.store(true, Ordering::Release);
            return Some(UdpReplyCommitStop::PolicyRejected(format!(
                "NodeWaypoint UDP source attribution no longer valid ({})",
                refusal.as_str()
            )));
        }
        if let Err(error) = self.session.revalidate_destination() {
            return Some(UdpReplyCommitStop::PolicyRejected(error.to_string()));
        }
        None
    }

    #[inline]
    fn check_commit(&self) -> Option<UdpReplyCommitStop> {
        if let Some(stop) = self.check_policy() {
            return Some(stop);
        }
        if let Some(termination) = udp_reply_expired_at_commit(self.authorization) {
            return Some(UdpReplyCommitStop::AuthorizationExpired(termination));
        }
        None
    }
}

#[cfg(target_os = "linux")]
enum UdpDirectSendOutcome {
    Sent(std::io::Result<usize>),
    Stop(UdpReplyCommitStop),
}

#[cfg(target_os = "linux")]
async fn direct_send_to_client(
    frontend: &UdpSocket,
    data: &[u8],
    client_addr: SocketAddr,
    local: Option<crate::socket_opts::PktinfoLocal>,
    commit_guard: &mut UdpReplyCommitGuard<'_, '_>,
) -> UdpDirectSendOutcome {
    use std::os::unix::io::AsRawFd;
    let authorization = commit_guard.authorization;
    // Only honor the local source when its address family matches the
    // destination — mirrors `flush_gso_batch` / `SendMmsgBatch::push_with_local`.
    let effective_local = match (local.map(|l| l.ip), client_addr) {
        (Some(IpAddr::V4(_)), SocketAddr::V4(_)) | (Some(IpAddr::V6(_)), SocketAddr::V6(_)) => {
            local
        }
        _ => None,
    };
    let Some(local) = effective_local else {
        loop {
            if let Some(stop) = commit_guard.check_policy() {
                return UdpDirectSendOutcome::Stop(stop);
            }
            if let Some(termination) = udp_reply_expired_at_commit(authorization) {
                return UdpDirectSendOutcome::Stop(UdpReplyCommitStop::AuthorizationExpired(
                    termination,
                ));
            }
            let result = frontend.try_send_to(data, client_addr);
            #[cfg(feature = "bench-udp-profile")]
            {
                crate::udp_profile::batch_count(
                    crate::udp_profile::Direction::Reply,
                    BatchField::DirectCalls,
                    1,
                );
                crate::udp_profile::direct_outcome(&result);
            }
            match result {
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    let shutdown_cancel = udp_reply_shutdown_cancel(
                        commit_guard.listener_shutdown,
                        commit_guard.global_shutdown,
                    );
                    tokio::pin!(shutdown_cancel);
                    let outcome = tokio::select! {
                        biased;
                        () = commit_guard.stop_notified.as_mut() => {
                            return UdpDirectSendOutcome::Stop(UdpReplyCommitStop::Stopped);
                        }
                        () = &mut shutdown_cancel => {
                            return UdpDirectSendOutcome::Stop(UdpReplyCommitStop::Stopped);
                        }
                        outcome = udp_frontend_writable_until_expiry(
                            authorization,
                            frontend.writable(),
                        ) => outcome,
                    };
                    match outcome {
                        UdpFrontendSendOutcome::AuthorizationExpired(termination) => {
                            return UdpDirectSendOutcome::Stop(
                                UdpReplyCommitStop::AuthorizationExpired(termination),
                            );
                        }
                        UdpFrontendSendOutcome::Sent(Err(e)) => {
                            return UdpDirectSendOutcome::Sent(Err(e));
                        }
                        UdpFrontendSendOutcome::Sent(Ok(())) => {}
                    }
                }
                other => return UdpDirectSendOutcome::Sent(other),
            }
        }
    };
    let (dest, dest_len) = super::udp_batch::std_to_sockaddr_storage(client_addr);
    loop {
        if let Some(stop) = commit_guard.check_policy() {
            return UdpDirectSendOutcome::Stop(stop);
        }
        if let Some(termination) = udp_reply_expired_at_commit(authorization) {
            return UdpDirectSendOutcome::Stop(UdpReplyCommitStop::AuthorizationExpired(
                termination,
            ));
        }
        let result = frontend.try_io(tokio::io::Interest::WRITABLE, || {
            crate::socket_opts::send_with_pktinfo(
                frontend.as_raw_fd(),
                data,
                local,
                &dest,
                dest_len,
                None,
            )
        });
        #[cfg(feature = "bench-udp-profile")]
        {
            crate::udp_profile::batch_count(
                crate::udp_profile::Direction::Reply,
                BatchField::DirectCalls,
                1,
            );
            crate::udp_profile::direct_outcome(&result);
        }
        match result {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                let shutdown_cancel = udp_reply_shutdown_cancel(
                    commit_guard.listener_shutdown,
                    commit_guard.global_shutdown,
                );
                tokio::pin!(shutdown_cancel);
                let outcome = tokio::select! {
                    biased;
                    () = commit_guard.stop_notified.as_mut() => {
                        return UdpDirectSendOutcome::Stop(UdpReplyCommitStop::Stopped);
                    }
                    () = &mut shutdown_cancel => {
                        return UdpDirectSendOutcome::Stop(UdpReplyCommitStop::Stopped);
                    }
                    outcome = udp_frontend_writable_until_expiry(authorization, frontend.writable()) => outcome,
                };
                match outcome {
                    UdpFrontendSendOutcome::AuthorizationExpired(termination) => {
                        return UdpDirectSendOutcome::Stop(
                            UdpReplyCommitStop::AuthorizationExpired(termination),
                        );
                    }
                    UdpFrontendSendOutcome::Sent(Err(e)) => {
                        return UdpDirectSendOutcome::Sent(Err(e));
                    }
                    UdpFrontendSendOutcome::Sent(Ok(())) => {}
                }
            }
            other => return UdpDirectSendOutcome::Sent(other),
        }
    }
}

#[cfg(target_os = "linux")]
#[derive(Default)]
struct UdpReplySendDrops {
    datagrams: u64,
    bytes: u64,
}

#[cfg(target_os = "linux")]
impl UdpReplySendDrops {
    fn record_stats(&mut self, stats: super::udp_batch::SendMmsgFlush) {
        self.datagrams = self.datagrams.saturating_add(stats.datagrams as u64);
        self.bytes = self.bytes.saturating_add(stats.bytes as u64);
    }

    fn record_datagram(&mut self, len: usize) {
        self.datagrams = self.datagrams.saturating_add(1);
        self.bytes = self.bytes.saturating_add(len as u64);
    }
}

#[cfg(target_os = "linux")]
fn flush_sendmmsg_best_effort(
    send_batch: &mut super::udp_batch::SendMmsgBatch,
    fd: std::os::fd::RawFd,
    drops: &mut UdpReplySendDrops,
) -> std::io::Result<super::udp_batch::SendMmsgFlush> {
    let pending = send_batch.pending_stats();
    match send_batch.flush(fd) {
        Ok(flushed) => Ok(flushed),
        Err(e) => {
            drops.record_stats(pending);
            Err(e)
        }
    }
}

/// Direct-send a reply datagram that the batched paths cannot represent
/// (GSO-incompatible, sendmmsg-oversized, or post-flush refusal).
///
/// Enforces stop, shutdown, NodeWaypoint source/destination revalidation, and
/// the admitted absolute authorization plan immediately before the client send
/// and across any writability wait.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
async fn direct_send_reply_or_drop(
    frontend: &UdpSocket,
    data: &[u8],
    client_addr: SocketAddr,
    local_ip: Option<crate::socket_opts::PktinfoLocal>,
    proxy_id: &str,
    reason: &str,
    send_drops: &mut UdpReplySendDrops,
    commit_guard: &mut UdpReplyCommitGuard<'_, '_>,
) -> Option<UdpReplyCommitStop> {
    if let Some(stop) = commit_guard.check_commit() {
        return Some(stop);
    }
    debug!(
        proxy_id = %proxy_id,
        client = %udp_client_log_addr(client_addr),
        size = data.len(),
        reason,
        "UDP reply using direct-send escape hatch"
    );
    match direct_send_to_client(frontend, data, client_addr, local_ip, commit_guard).await {
        UdpDirectSendOutcome::Stop(stop) => Some(stop),
        UdpDirectSendOutcome::Sent(Err(e)) => {
            send_drops.record_datagram(data.len());
            if let Some(due) = commit_guard.metrics.warnings.reply_send.on_event() {
                warn!(
                    proxy_id = %proxy_id,
                    client = %udp_client_log_addr(client_addr),
                    size = data.len(),
                    error = %e,
                    drops = due.total,
                    suppressed = due.suppressed,
                    "UDP fallback direct-send failed; datagram lost"
                );
            }
            None
        }
        UdpDirectSendOutcome::Sent(Ok(_)) => None,
    }
}

/// Queue into `send_batch`, flushing once on `Full` and direct-sending on
/// `Oversized` (datagram larger than the lazy sendmmsg slot) or a stubborn
/// post-flush `Full`.
///
/// Enforces stop, NodeWaypoint source/destination ownership, and authorization
/// deadline immediately before every flush or fallback send.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
async fn enqueue_sendmmsg_or_direct(
    send_batch: &mut super::udp_batch::SendMmsgBatch,
    frontend: &UdpSocket,
    client_addr: SocketAddr,
    data: &[u8],
    local_ip: Option<crate::socket_opts::PktinfoLocal>,
    proxy_id: &str,
    send_drops: &mut UdpReplySendDrops,
    commit_guard: &mut UdpReplyCommitGuard<'_, '_>,
) -> Option<UdpReplyCommitStop> {
    use super::udp_batch::SendMmsgPushResult;
    use std::os::unix::io::AsRawFd;

    // Pure in-memory buffering (`Queued`) requires no commit check here: the
    // caller already validated policy/expiry before queuing, and the eventual
    // flush validates right before the syscall. Every actual flush or direct
    // send path below checks `commit_guard.check_commit()` immediately prior.
    match send_batch.push_with_local(data, client_addr, local_ip) {
        SendMmsgPushResult::Queued => None,
        SendMmsgPushResult::Oversized => {
            // Preserve backend reply order: an oversized direct send must not
            // overtake ordinary datagrams already queued in sendmmsg.
            while !send_batch.is_empty() {
                if let Some(stop) = commit_guard.check_commit() {
                    return Some(stop);
                }
                if flush_sendmmsg_best_effort(send_batch, frontend.as_raw_fd(), send_drops).is_err()
                {
                    break;
                }
            }
            direct_send_reply_or_drop(
                frontend,
                data,
                client_addr,
                local_ip,
                proxy_id,
                "sendmmsg_oversized",
                send_drops,
                commit_guard,
            )
            .await
        }
        SendMmsgPushResult::Full => {
            if let Some(stop) = commit_guard.check_commit() {
                return Some(stop);
            }
            let _ = flush_sendmmsg_best_effort(send_batch, frontend.as_raw_fd(), send_drops);
            match send_batch.push_with_local(data, client_addr, local_ip) {
                SendMmsgPushResult::Queued => None,
                SendMmsgPushResult::Oversized => {
                    direct_send_reply_or_drop(
                        frontend,
                        data,
                        client_addr,
                        local_ip,
                        proxy_id,
                        "sendmmsg_oversized",
                        send_drops,
                        commit_guard,
                    )
                    .await
                }
                SendMmsgPushResult::Full => {
                    // Still full after flush (socket likely congested / flush
                    // dropped the queue). Best-effort UDP: direct-send once.
                    direct_send_reply_or_drop(
                        frontend,
                        data,
                        client_addr,
                        local_ip,
                        proxy_id,
                        "sendmmsg_post_flush_full",
                        send_drops,
                        commit_guard,
                    )
                    .await
                }
            }
        }
    }
}

/// Drain a GSO buffer into sendmmsg, flushing when the batch fills and
/// direct-sending when a segment exceeds the sendmmsg slot size.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
async fn drain_gso_to_sendmmsg_or_direct(
    gso_batch: &mut super::udp_batch::GsoBatchBuf,
    send_batch: &mut super::udp_batch::SendMmsgBatch,
    frontend: &UdpSocket,
    client_addr: SocketAddr,
    local_ip: Option<crate::socket_opts::PktinfoLocal>,
    proxy_id: &str,
    send_drops: &mut UdpReplySendDrops,
    commit_guard: &mut UdpReplyCommitGuard<'_, '_>,
) -> Option<UdpReplyCommitStop> {
    use std::os::unix::io::AsRawFd;

    loop {
        if let Some(stop) = commit_guard.check_commit() {
            return Some(stop);
        }
        gso_batch.drain_to_sendmmsg(send_batch, client_addr, local_ip);
        if gso_batch.is_empty() {
            return None;
        }
        if send_batch.is_empty() {
            // Stuck on an oversized front segment — escape via direct-send.
            let dgram = gso_batch.take_front_datagram()?;
            if let Some(stop) = direct_send_reply_or_drop(
                frontend,
                &dgram,
                client_addr,
                local_ip,
                proxy_id,
                "gso_drain_sendmmsg_oversized",
                send_drops,
                commit_guard,
            )
            .await
            {
                // This segment was popped from `gso_batch` before cancellation;
                // account for it in `send_drops` so settlement does not count
                // an unsent canceled datagram as transmitted.
                send_drops.record_datagram(dgram.len());
                return Some(stop);
            }
            continue;
        }
        if let Some(stop) = commit_guard.check_commit() {
            return Some(stop);
        }
        let _ = flush_sendmmsg_best_effort(send_batch, frontend.as_raw_fd(), send_drops);
    }
}

/// Try to enqueue a datagram into the GSO batch; on batch-full or size-mismatch,
/// flush and retry, and on GSO socket failure drain the buffered datagrams
/// through the sendmmsg fallback.
///
/// Enforces stop, NodeWaypoint source/destination ownership, and authorization
/// deadline immediately before every flush or fallback send.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
async fn try_gso_send_or_fallback(
    gso_batch: &mut super::udp_batch::GsoBatchBuf,
    send_batch: &mut super::udp_batch::SendMmsgBatch,
    frontend: &UdpSocket,
    client_addr: SocketAddr,
    data: &[u8],
    gso_failed: &mut bool,
    proxy_id: &str,
    local_ip: Option<crate::socket_opts::PktinfoLocal>,
    send_drops: &mut UdpReplySendDrops,
    commit_guard: &mut UdpReplyCommitGuard<'_, '_>,
) -> Option<UdpReplyCommitStop> {
    // Pure in-memory buffering (`gso_batch.push`) requires no commit check here:
    // the caller validated policy/expiry before queuing, and every actual flush
    // or fallback send below enforces `commit_guard.check_commit()`.
    if gso_batch.push(data) {
        return None;
    }
    // Batch full or size-mismatch — flush current batch and try once more.
    if let Some(stop) = commit_guard.check_commit() {
        return Some(stop);
    }
    match flush_gso_batch(gso_batch, frontend, client_addr, local_ip) {
        Ok(_) => {
            if !gso_batch.push(data) {
                // Post-flush push still refused (zero-length or oversize /
                // >max_bytes — GSO cannot represent either). Send it directly
                // as a single datagram through the pktinfo-aware path so the
                // reply still leaves with the captured source address.
                return direct_send_reply_or_drop(
                    frontend,
                    data,
                    client_addr,
                    local_ip,
                    proxy_id,
                    "gso_post_flush_refused",
                    send_drops,
                    commit_guard,
                )
                .await;
            }
            None
        }
        Err(e) => {
            // GSO sendmsg itself failed — abandon GSO for this session.
            debug!(
                proxy_id = %proxy_id,
                client = %udp_client_log_addr(client_addr),
                "GSO send failed ({}), falling back to sendmmsg",
                e
            );
            *gso_failed = true;
            if let Some(stop) = drain_gso_to_sendmmsg_or_direct(
                gso_batch,
                send_batch,
                frontend,
                client_addr,
                local_ip,
                proxy_id,
                send_drops,
                commit_guard,
            )
            .await
            {
                return Some(stop);
            }
            // Now push the current datagram (or direct-send if oversized/full).
            enqueue_sendmmsg_or_direct(
                send_batch,
                frontend,
                client_addr,
                data,
                local_ip,
                proxy_id,
                send_drops,
                commit_guard,
            )
            .await
        }
    }
}

/// Configuration for starting a UDP proxy listener.
pub struct UdpListenerConfig {
    pub port: u16,
    pub bind_addr: IpAddr,
    pub proxy_id: String,
    /// Namespace owning `proxy_id`. Runtime state keyed by proxy identity —
    /// notably the adaptive batch-limit EWMA — must be qualified by this so a
    /// same-id proxy in another namespace never shares or prunes it.
    pub proxy_namespace: String,
    pub dns_cache: DnsCache,
    pub request_epoch: Arc<RequestEpochStore>,
    pub health_checker: Arc<HealthChecker>,
    pub shutdown: watch::Receiver<bool>,
    /// Optional gateway-wide shutdown receiver (SIGTERM/SIGINT). When `Some`,
    /// the receive loop exits as soon as either this OR the per-listener
    /// `shutdown` channel fires. Injected by [`crate::proxy::stream_listener::StreamListenerManager`]
    /// from the watch channel created in `main.rs`.
    pub global_shutdown: Option<watch::Receiver<bool>>,
    pub metrics: Arc<UdpProxyMetrics>,
    /// DTLS server config for frontend termination. When `Some`, the listener
    /// accepts DTLS connections from clients instead of plain UDP.
    pub frontend_dtls_config: Option<crate::dtls::FrontendDtlsConfig>,
    /// Optional sender that receives the `Arc<DtlsServer>` once the DTLS
    /// listener has bound and constructed its server instance. Used by
    /// [`crate::proxy::stream_listener::StreamListenerManager`] so the matching
    /// owner's generation (ordinary `FERRUM_DTLS_*` or owner-scoped
    /// NodeWaypoint) can call
    /// [`crate::dtls::DtlsServer::swap_frontend_config`] on the same instance
    /// the recv loop is using. `None` for plain UDP listeners (no DTLS server
    /// is built).
    pub dtls_server_tx: Option<tokio::sync::oneshot::Sender<Arc<crate::dtls::DtlsServer>>>,
    pub tls_no_verify: bool,
    /// Global CA bundle path for outbound TLS verification (fallback when proxy has no per-proxy CA).
    pub tls_ca_bundle_path: Option<String>,
    /// Maximum concurrent sessions per proxy (from `FERRUM_UDP_MAX_SESSIONS`, default 10000).
    pub max_sessions: usize,
    /// Frontend TLS/DTLS handshake timeout in seconds. 0 disables the deadline.
    pub frontend_tls_handshake_timeout_seconds: u64,
    /// Session cleanup interval in seconds (from `FERRUM_UDP_CLEANUP_INTERVAL_SECONDS`, default 10).
    pub cleanup_interval_seconds: u64,
    /// Circuit breaker cache shared with HTTP proxies.
    pub circuit_breaker_cache: Arc<CircuitBreakerCache>,
    /// Certificate Revocation Lists for backend DTLS verification.
    pub crls: crate::tls::CrlList,
    /// Shared backend TLS reload epoch from the stream listener manager.
    /// `reload_backend_tls_material` bumps it after backend cert/key/CA bytes
    /// change in place so the listener-local backend DTLS config cache drops
    /// entries built from the pre-rotation material.
    pub backend_tls_reload_epoch: Arc<AtomicU64>,
    /// Gateway TLS hardening policy (`FERRUM_TLS_MIN_VERSION` /
    /// `FERRUM_TLS_MAX_VERSION` / `FERRUM_TLS_CIPHER_SUITES` /
    /// `FERRUM_TLS_KEY_EXCHANGE_GROUPS`) applied to backend DTLS configs built by this
    /// listener (issue #4507). `None` keeps the DTLS stack's own defaults;
    /// every serving mode supplies `Some`.
    pub tls_policy: Option<Arc<crate::tls::TlsPolicy>>,
    /// Flipped once the listener successfully binds and can accept traffic.
    pub started: Arc<AtomicBool>,
    /// When set, this listener serves multiple passthrough proxies sharing the port.
    /// SNI from the DTLS ClientHello selects which proxy to route to.
    ///
    /// Candidates are namespace-qualified: one shared port may host same-ID
    /// passthrough proxies owned by different namespaces.
    pub sni_proxy_ids: Option<Vec<NamespacedResourceId>>,
    /// Adaptive buffer tracker for dynamic batch limit sizing.
    pub adaptive_buffer: Arc<crate::adaptive_buffer::AdaptiveBufferTracker>,
    /// Number of datagrams per `recvmmsg` syscall on Linux (default: 64).
    /// Ignored on non-Linux platforms.
    pub recvmmsg_batch_size: usize,
    /// DashMap shard count for the per-client UDP session map.
    pub session_shard_amount: usize,
    /// Shared overload state for session accounting and load shedding.
    pub overload: Arc<crate::overload::OverloadState>,
    /// SO_BUSY_POLL duration in microseconds for low-latency receive.
    pub so_busy_poll_us: u32,
    /// Enable UDP GSO for batched sending.
    pub udp_gso_enabled: bool,
    /// Enable IP(v6)_PKTINFO on the frontend socket (Linux only). When enabled
    /// the recv path captures the per-datagram local destination address and
    /// the reply path attaches it to sendmsg ancillary data, saving one kernel
    /// routing-table lookup per send.
    pub udp_pktinfo_enabled: bool,
    /// Mesh `outboundTrafficPolicy: REGISTRY_ONLY` enforcement slot. `None`
    /// (Option<Arc<...>> stored inside the ArcSwap) outside mesh mode or
    /// when policy is `AllowAny`. When `Some`, the first datagram of each
    /// new session is checked against the admitted registry; unadmitted
    /// destinations are silently dropped (UDP has no RST analogue).
    pub mesh_outbound_enforcement:
        crate::modes::mesh::outbound_enforcement::SharedMeshOutboundEnforcement,
    /// NodeWaypoint UDP/DTLS per-datagram source-workload attribution (issue
    /// #3286). `None` outside NodeWaypoint topology and for non-mesh UDP
    /// proxies, which keeps their behaviour byte-for-byte unchanged. When
    /// `Some`, every session resolves its source pod from the kernel-provided
    /// ingress interface plus the node-agent-published source address and
    /// stamps that pod's `PolicyScopeCache`, so `mesh_authz` enforces
    /// namespace/selector-scoped policy per source workload. An unattributable
    /// datagram leaves the scope absent and `mesh_authz` denies the session —
    /// never a mesh-wide fallback while scoped enforcement applies.
    pub node_waypoint_udp_source_scoping:
        Option<crate::proxy::node_waypoint_udp_identity::NodeWaypointUdpSourceScoping>,
    /// This listener is a Ferrum-generated NodeWaypoint Service listener
    /// (issue #3858 owner split).
    ///
    /// Decided by `StreamListenerManager` from the accepted listener identity —
    /// the same bit that picks its `DtlsListenerOwner`. It is carried here for
    /// exactly one decision: which client-trust retirement domain a terminating
    /// DTLS session joins.
    ///
    /// Deliberately NOT derived from `node_waypoint_udp_source_scoping`. That
    /// field is built once from the manager-wide NodeWaypoint source index and
    /// identity resolver and handed to EVERY UDP listener spawn, so it is
    /// `Some` for operator listeners too whenever the topology is active.
    /// Keying trust ownership on it would drop an operator `FERRUM_DTLS_*`
    /// listener out of its own domain in exactly the deployment the split is
    /// about — mesh NodeWaypoint plus a configured operator DTLS listener — and
    /// an operator CRL publication would then retire nothing.
    pub node_waypoint_udp_owner: bool,
    /// Exact NodeWaypoint UDP destination routing for a shared same-port
    /// listener (issue #3861). `None` for every ordinary UDP listener and for a
    /// single-claimant NodeWaypoint listener, which keeps the documented
    /// direct-node-address boundary.
    ///
    /// When `Some`, EVERY received datagram selects exactly one Service route
    /// from the kernel-reported local destination address before pending- or
    /// established-session lookup, plugin hooks, `on_stream_connect`,
    /// `on_udp_datagram`, backend selection or accounting. A datagram whose
    /// local destination is missing or is not an exact route is dropped before
    /// any session slot, pending gate or backend socket exists — there is no
    /// fallback to another route.
    pub node_waypoint_udp_destinations:
        Option<Arc<crate::proxy::node_waypoint_udp_destination::NodeWaypointUdpDestinationRouter>>,
    /// Datagram client-address metadata gate (issues #3289, #3856, #3862).
    /// `Some` only when the proxy sets `stream_proxy_protocol: true`; then EVERY
    /// datagram must carry a trusted, well-formed (and, when a secret is
    /// configured, listener-bound, authenticated, and fresh) PROXY v2 DGRAM
    /// envelope or it is dropped. The gate owns this listener's replay window,
    /// so it is per-listener and rebuilt on reload. `None` keeps ordinary
    /// UDP/DTLS behavior with the socket peer as the only identity.
    pub datagram_client_address: Option<Arc<DatagramClientAddressGate>>,
}

/// Monotonic per-process spawn generation for bound UDP listeners.
static UDP_LISTENER_GENERATION: AtomicU64 = AtomicU64::new(0);

/// Next spawn generation for a bound UDP listener socket.
#[inline]
fn next_udp_listener_generation() -> u64 {
    UDP_LISTENER_GENERATION
        .fetch_add(1, Ordering::Relaxed)
        .saturating_add(1)
}

/// Overload / stale-configuration admission helper: whether this datagram
/// belongs to an ALREADY-ESTABLISHED session.
///
/// On a destination-routed listener the client tuple alone is not a session
/// identity, so the route is resolved here too. A datagram that cannot be
/// attributed to an exact route has no established session by definition and is
/// refused — the fail-closed direction, and consistent with
/// [`process_datagram`], which drops it outright.
#[inline]
fn udp_source_has_established_session(
    sessions: &SessionMap,
    destinations: Option<
        &Arc<crate::proxy::node_waypoint_udp_destination::NodeWaypointUdpDestinationRouter>,
    >,
    client_addr: SocketAddr,
    local_addr: Option<crate::socket_opts::PktinfoLocal>,
    listener_generation: u64,
) -> bool {
    let Some(router) = destinations else {
        return sessions.contains_key(&UdpSessionKey::undestined(client_addr, listener_generation));
    };
    match router.resolve(local_addr.map(|local| local.ip)) {
        Ok((route, _)) => sessions.contains_key(&UdpSessionKey::for_route(
            client_addr,
            route.as_ref(),
            listener_generation,
        )),
        Err(_) => false,
    }
}

/// Select the exact destination route for one received datagram and build its
/// session key.
///
/// Returns `None` when a destination-routed listener cannot attribute the
/// datagram: the caller must drop it before allocating anything. On a listener
/// with no router every datagram keeps the historical client-tuple identity.
#[inline]
fn resolve_udp_session_route(
    destinations: Option<
        &Arc<crate::proxy::node_waypoint_udp_destination::NodeWaypointUdpDestinationRouter>,
    >,
    proxy_id: &str,
    client_addr: SocketAddr,
    local_addr: Option<crate::socket_opts::PktinfoLocal>,
    listener_generation: u64,
) -> Option<(
    UdpSessionKey,
    Option<Arc<crate::proxy::node_waypoint_udp_destination::NodeWaypointUdpDestinationRoute>>,
)> {
    let Some(router) = destinations else {
        return Some((
            UdpSessionKey::undestined(client_addr, listener_generation),
            None,
        ));
    };
    match router.resolve(local_addr.map(|local| local.ip)) {
        Ok((route, _generation)) => Some((
            UdpSessionKey::for_route(client_addr, route.as_ref(), listener_generation),
            Some(route),
        )),
        Err((refusal, _generation)) => {
            router.warn_refusal(proxy_id, refusal);
            None
        }
    }
}

/// A plain-UDP listener's frontend socket together with the listener's claim
/// on its port in the in-process UDP port ledger (issue #5843).
///
/// Session reply tasks keep clones of the frontend `Arc` after the listener's
/// receive loop returns, until they observe the shutdown. Keeping the claim
/// inside the shared socket releases it exactly when the last clone closes the
/// socket, so the Gateway listener manager keeps treating a collision on the
/// port as a pending handoff for as long as a reply task still holds it open.
struct FrontendUdpSocket {
    // Declared first: fields drop in order, so the socket closes before the
    // claim is released.
    socket: UdpSocket,
    _port_hold: Option<UdpPortHold>,
}

impl FrontendUdpSocket {
    /// Wrap a freshly bound socket, arming `port_hold` now that the bind has
    /// succeeded.
    fn new(socket: UdpSocket, port_hold: Option<UdpPortHold>) -> Self {
        if let Some(hold) = &port_hold {
            hold.arm();
        }
        Self {
            socket,
            _port_hold: port_hold,
        }
    }
}

impl std::ops::Deref for FrontendUdpSocket {
    type Target = UdpSocket;

    fn deref(&self) -> &UdpSocket {
        &self.socket
    }
}

#[cfg(unix)]
impl std::os::fd::AsRawFd for FrontendUdpSocket {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        std::os::fd::AsRawFd::as_raw_fd(&self.socket)
    }
}

/// Bind a UDP/DTLS listener's frontend socket on `addr`.
///
/// A listener that holds a claim in the in-process UDP port ledger rides out a
/// handoff of its port with a budget of its own ([`UdpPortHold::bind`], issue
/// #5851). Its manager's reconcile pass only probed the port and dropped the
/// probe socket before spawning this task, so a Gateway QUIC half can take the
/// port in between; this bind then runs after the pass published its failures
/// and checked the release log, and a failure here would otherwise wait for
/// the 30-second supervisor tick. The wait is raced against the listener's
/// shutdown signals, so a listener retired meanwhile returns `Ok(None)` at
/// once and its manager's reconcile never waits on this budget.
///
/// Without a hold (standalone listeners and tests) this is a plain bind.
async fn bind_frontend_udp_socket(
    addr: SocketAddr,
    udp_port_hold: Option<&UdpPortHold>,
    shutdown: &watch::Receiver<bool>,
    global_shutdown: Option<&watch::Receiver<bool>>,
) -> std::io::Result<Option<UdpSocket>> {
    let Some(hold) = udp_port_hold else {
        return UdpSocket::bind(addr).await.map(Some);
    };
    // Clones, so waiting here consumes nothing the accept loop later watches.
    let mut shutdown = shutdown.clone();
    let mut global_shutdown = global_shutdown.cloned();
    let stopped = udp_listener_stopped(&mut shutdown, &mut global_shutdown);
    tokio::select! {
        biased;
        _ = stopped => Ok(None),
        socket = hold.bind(addr) => socket.map(Some),
    }
}

/// Start a UDP proxy listener on the given port.
///
/// For each incoming datagram from a new client address, a session is created
/// with a dedicated backend socket. Datagrams are forwarded bidirectionally.
/// Idle sessions are cleaned up periodically.
///
/// When `frontend_dtls_config` is `Some`, the listener accepts DTLS-encrypted
/// connections from clients (frontend DTLS termination). Otherwise, plain UDP.
pub async fn start_udp_listener(cfg: UdpListenerConfig) -> Result<(), anyhow::Error> {
    start_udp_listener_holding_port(cfg, None).await
}

/// [`start_udp_listener`] for a listener whose port is claimed in the
/// in-process UDP port ledger (issue #5843). `udp_port_hold` is armed right
/// after the frontend socket binds and then travels with that socket (the
/// plain-UDP frontend socket, or the DTLS server and its session drivers), so
/// it is released when the socket closes rather than when this function
/// returns. A bind that fails never arms it.
///
/// When the process has relay shards, a plain-UDP listener runs on one of them
/// and its sessions are spread over all of them (see [`spawn_new_session_datagram`]). On
/// the shared `multi_thread` runtime every datagram crosses two tasks that
/// share one I/O driver, so workers keep parking and waking each other. A DTLS
/// listener stays on the main runtime.
pub async fn start_udp_listener_holding_port(
    cfg: UdpListenerConfig,
    udp_port_hold: Option<UdpPortHold>,
) -> Result<(), anyhow::Error> {
    let shard = if cfg.frontend_dtls_config.is_none() {
        crate::proxy::relay_shards::next_handle()
    } else {
        None
    };
    let Some(shard) = shard else {
        return run_udp_listener(cfg, udp_port_hold).await;
    };
    // A `JoinSet` rather than a bare handle: dropping this future still stops
    // the listener.
    let mut listener = tokio::task::JoinSet::new();
    listener.spawn_on(run_udp_listener(cfg, udp_port_hold), &shard);
    match listener.join_next().await {
        Some(Ok(result)) => result,
        Some(Err(error)) => match error.try_into_panic() {
            Ok(panic) => std::panic::resume_unwind(panic),
            // The shard shut down, which ends every task it runs.
            Err(_) => Ok(()),
        },
        None => Ok(()),
    }
}

async fn run_udp_listener(
    cfg: UdpListenerConfig,
    udp_port_hold: Option<UdpPortHold>,
) -> Result<(), anyhow::Error> {
    let UdpListenerConfig {
        port,
        bind_addr,
        proxy_id,
        proxy_namespace,
        dns_cache,
        request_epoch,
        health_checker,
        shutdown,
        global_shutdown,
        metrics,
        frontend_dtls_config,
        dtls_server_tx,
        tls_no_verify,
        tls_ca_bundle_path,
        max_sessions,
        frontend_tls_handshake_timeout_seconds,
        cleanup_interval_seconds,
        circuit_breaker_cache,
        crls,
        backend_tls_reload_epoch,
        tls_policy,
        started,
        sni_proxy_ids,
        adaptive_buffer,
        recvmmsg_batch_size,
        session_shard_amount,
        overload,
        so_busy_poll_us,
        udp_gso_enabled,
        udp_pktinfo_enabled,
        mesh_outbound_enforcement,
        node_waypoint_udp_source_scoping,
        node_waypoint_udp_owner,
        node_waypoint_udp_destinations,
        datagram_client_address,
    } = cfg;
    // Shared so handing the candidates to a new session's setup task is a
    // refcount bump, not a copy of every candidate id.
    let sni_proxy_ids: Option<Arc<[NamespacedResourceId]>> = sni_proxy_ids.map(Arc::from);
    // NodeWaypoint source attribution is anchored on the kernel-reported
    // ingress interface, which only IP(v6)_PKTINFO surfaces. Force the option
    // on for a scoped listener rather than letting
    // `FERRUM_UDP_PKTINFO_ENABLED=false` silently turn every attributable
    // session into a fail-closed denial.
    // Exact same-port destination routing (issue #3861) reads the SAME cmsg:
    // without it every datagram on a shared listener is unattributable and
    // refused, so a routed listener forces the option on for the same reason a
    // scoped one does.
    let udp_pktinfo_enabled = udp_pktinfo_enabled
        || node_waypoint_udp_source_scoping.is_some()
        || node_waypoint_udp_destinations.is_some();
    // An enabled gate with an empty trust set can never admit a datagram. Say
    // so once here rather than dropping every datagram with only a rate-limited
    // per-datagram record to explain it.
    if let Some(gate) = datagram_client_address.as_ref() {
        if !gate.has_trusted_peers() {
            warn!(
                proxy_id = %proxy_id,
                listen_port = port,
                "stream_proxy_protocol is enabled on this udp/dtls listener but \
                 FERRUM_TRUSTED_PROXIES is empty — every datagram will be dropped until a \
                 trusted datagram load balancer is configured"
            );
        } else if !gate.requires_authentication() {
            warn!(
                proxy_id = %proxy_id,
                listen_port = port,
                "stream_proxy_protocol is enabled on this udp/dtls listener without \
                 FERRUM_DATAGRAM_PROXY_PROTOCOL_SECRET — forwarded client addresses are trusted \
                 on the strength of the source address alone, which is spoofable unless the \
                 network path to the load balancer is protected"
            );
        }
    }
    // The explicit `0` sentinel turns the response-amplification guard off for
    // this listener. Say so once at bind rather than leaving the only signal a
    // process-wide `record_policy_unlimited()` counter: UDP has no handshake,
    // so an unbounded reply budget makes this listener a spoofed-source
    // reflector for any large-response backend. A `None` factor is an
    // un-normalized internal proxy, not an operator choice, so it is silent —
    // `Proxy::normalize_fields()` gives every configured UDP/DTLS proxy a
    // finite default.
    let startup_amplification_factor = request_epoch
        .load()
        .proxy_by_namespaced_id(&proxy_namespace, &proxy_id)
        .and_then(|proxy| proxy.udp_max_response_amplification_factor);
    if startup_amplification_factor.is_some_and(|factor| factor == 0.0) {
        warn!(
            proxy_id = %proxy_id,
            listen_port = port,
            "udp_max_response_amplification_factor is 0 on this udp/dtls listener — the response \
             amplification guard is disabled, so a spoofed-source datagram can reflect an \
             unbounded backend reply at the victim; set a finite factor unless this listener is \
             unreachable from untrusted networks"
        );
    }
    let session_shard_amount = udp_session_shard_amount(session_shard_amount);
    // so_busy_poll_us and udp_pktinfo_enabled are used in #[cfg(target_os = "linux")] blocks below.
    #[cfg(not(target_os = "linux"))]
    let _ = (so_busy_poll_us, udp_pktinfo_enabled);

    if let Some(dtls_config) = frontend_dtls_config {
        return start_dtls_frontend_listener(
            port,
            bind_addr,
            proxy_id,
            proxy_namespace,
            dns_cache,
            request_epoch,
            health_checker,
            shutdown,
            global_shutdown,
            metrics,
            dtls_config,
            dtls_server_tx,
            tls_no_verify,
            tls_ca_bundle_path,
            max_sessions,
            frontend_tls_handshake_timeout_seconds,
            circuit_breaker_cache,
            crls,
            started,
            overload,
            Arc::new(BackendDtlsConfigCacheState::new(
                backend_tls_reload_epoch,
                tls_policy.clone(),
            )),
            node_waypoint_udp_source_scoping,
            node_waypoint_udp_owner,
            datagram_client_address,
            mesh_outbound_enforcement,
            cleanup_interval_seconds,
            udp_port_hold,
        )
        .await;
    }
    // Destination routing is a plain-UDP shared-listener contract. A terminating
    // DTLS port is refused at materialization when more than one Service claims
    // it (a `DtlsServer` owns its socket and carries exactly one frontend
    // config), so a DTLS listener never carries a router and the branch above
    // returns without consulting it.
    // Plain-UDP listeners have no DTLS server to publish; if a sender was
    // supplied we drop it here, which makes any waiting receiver see
    // `oneshot` closure semantics rather than blocking forever.
    let _ = dtls_server_tx;
    // NodeWaypoint per-datagram source attribution for this listener (issue
    // #3286); `None` everywhere else.
    let node_waypoint_udp_source = node_waypoint_udp_source_scoping;

    let addr = SocketAddr::new(bind_addr, port);
    let Some(frontend_socket) = bind_frontend_udp_socket(
        addr,
        udp_port_hold.as_ref(),
        &shutdown,
        global_shutdown.as_ref(),
    )
    .await?
    else {
        return Ok(());
    };
    let frontend_socket = Arc::new(FrontendUdpSocket::new(frontend_socket, udp_port_hold));

    // NodeWaypoint UDP relay (issue #3286): replies leave THIS socket toward
    // the enrolled source pod, and the pod-veth tc guard drops UDP to an
    // enrolled pod IP unless it carries the NodeWaypoint inbound auth mark.
    // Marking the frontend socket is therefore a startup precondition for a
    // scoped listener, not an optimization — without it every admitted session
    // would relay to the backend and have its reply silently dropped. Ordinary
    // (non-scoped) UDP listeners are untouched.
    if node_waypoint_udp_source.is_some() {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            crate::socket_opts::set_socket_mark(
                frontend_socket.as_raw_fd(),
                crate::ebpf::NODE_WAYPOINT_INBOUND_AUTH_MARK,
            )
            .map_err(|error| {
                std::io::Error::other(format!(
                    "NodeWaypoint scoped UDP listener on port {port} could not set the inbound \
                     auth socket mark, so every reply to an enrolled source pod would be dropped \
                     by the pod-veth guard: {error}"
                ))
            })?;
        }

        // Transparent socket (issue #3286 Service path). A steered datagram is
        // delivered with its ORIGINAL destination — the Service ClusterIP — in
        // the IP header, and the session sources its replies from exactly that
        // address (pinned per session from the `IP_PKTINFO` / `IPV6_PKTINFO`
        // cmsg). A ClusterIP is not configured on this host, so the kernel
        // refuses that source unless the socket carries `FLOWI_FLAG_ANYSRC`.
        // Without it every steered session would be one-way: the workload's
        // datagram reaches the backend and the reply is dropped at the sender,
        // or arrives from the wrong address and is discarded by the workload's
        // connected socket. Fail the listener rather than serve that — including
        // off Linux, where `set_scoped_reply_transparent` reports Unsupported.
        {
            #[cfg(unix)]
            let fd = {
                use std::os::fd::AsRawFd;
                frontend_socket.as_raw_fd()
            };
            #[cfg(not(unix))]
            let fd = 0;
            let local = frontend_socket.local_addr().unwrap_or(addr);
            let ipv6 = local.is_ipv6();
            if let Err(error) = crate::socket_opts::set_scoped_reply_transparent(fd, ipv6) {
                return Err(anyhow::anyhow!(
                    "NodeWaypoint scoped UDP listener on port {port} could not become a \
                     transparent socket, so it could not source replies from the Service address \
                     a steered workload addressed. NET_ADMIN (or NET_RAW on newer kernels) is \
                     required: {error}"
                ));
            }
        }
    }

    // A NodeWaypoint scoped listener has no datapath at all without the
    // kernel's ingress-interface cmsg: every session would resolve to "no
    // attribution" and `mesh_authz` would deny it. Enabling the option for the
    // family this socket actually serves is therefore a startup precondition,
    // not an optimization — reporting the listener as started while it can only
    // fail closed is a black hole that looks healthy. Ordinary (non-scoped) UDP
    // listeners are untouched and keep the best-effort behaviour below.
    // Apply Linux socket optimizations on the frontend UDP socket.
    // Track whether IP(v6)_PKTINFO was activated via EITHER mandatory
    // NodeWaypoint ingress capture OR optional `udp_pktinfo_enabled` so
    // disabling the optional flag never disables NodeWaypoint's required
    // cmsg receive path.
    #[cfg(target_os = "linux")]
    let mut pktinfo_active = false;

    if node_waypoint_udp_source.is_some() || node_waypoint_udp_destinations.is_some() {
        let local = frontend_socket.local_addr().unwrap_or(addr);
        #[cfg(target_os = "linux")]
        let fd = {
            use std::os::unix::io::AsRawFd;
            frontend_socket.as_raw_fd()
        };
        #[cfg(not(target_os = "linux"))]
        let fd = 0;
        match crate::socket_opts::enable_ingress_pktinfo(fd, local) {
            Ok(families) => {
                #[cfg(target_os = "linux")]
                {
                    pktinfo_active = true;
                }
                info!(
                    proxy_id = %proxy_id,
                    port = port,
                    families = ?families,
                    "NodeWaypoint scoped UDP listener armed ingress-interface capture for every family \
                     it serves"
                );
            }
            Err(error) => {
                error!(
                    proxy_id = %proxy_id,
                    port = port,
                    "NodeWaypoint scoped UDP listener cannot enable ingress-interface capture; \
                     refusing to start a listener that could only deny every scoped session: {}",
                    error
                );
                return Err(anyhow::Error::new(error).context(format!(
                    "NodeWaypoint scoped UDP listener {proxy_id} on {local} cannot capture the \
                     datagram ingress interface required for source-workload authorization"
                )));
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        let fd = frontend_socket.as_raw_fd();
        // SO_BUSY_POLL: spin in kernel for low-latency recv (Linux 3.11+).
        if so_busy_poll_us > 0 {
            if let Err(e) = crate::socket_opts::set_so_busy_poll(fd, so_busy_poll_us) {
                warn!(
                    proxy_id = %proxy_id,
                    listen_port = port,
                    so_busy_poll_us,
                    "Failed to enable SO_BUSY_POLL on UDP listener: {}",
                    e
                );
            }
            if let Err(e) = crate::socket_opts::set_so_prefer_busy_poll(fd, true) {
                warn!(
                    proxy_id = %proxy_id,
                    listen_port = port,
                    "Failed to enable SO_PREFER_BUSY_POLL on UDP listener: {}",
                    e
                );
            }
        }
        // IP(v6)_PKTINFO: capture the per-datagram local destination address on
        // recv and reuse it as the reply source on send (skips the kernel
        // routing lookup). Request both v4 and v6 variants so a dual-stack
        // listener captures pktinfo regardless of the client's family. Logged
        // as warn on failure but never fatal — replies fall back to routing.
        if udp_pktinfo_enabled {
            // Try both v4 and v6 variants — one will succeed for v4 sockets,
            // the other (or both, for dual-stack `::` binds) for v6. A v4
            // socket returns ENOPROTOOPT for IPV6_RECVPKTINFO which is fine.
            let v4_ok = crate::socket_opts::set_ip_pktinfo(fd).is_ok();
            let v6_ok = crate::socket_opts::set_ipv6_recvpktinfo(fd).is_ok();
            let optional_ok = v4_ok || v6_ok;
            pktinfo_active |= optional_ok;
            if optional_ok {
                info!(
                    proxy_id = %proxy_id,
                    port = port,
                    v4 = v4_ok,
                    v6 = v6_ok,
                    "IP_PKTINFO active on UDP listener; reply path will set source via cmsg (routing lookup skipped) and recv path uses readable()+recvmmsg"
                );
            } else {
                warn!(
                    proxy_id = %proxy_id,
                    port = port,
                    "IP_PKTINFO setsockopt failed on both v4 and v6; reply path will use routing lookup and recv path remains on recv_from"
                );
            }
        } else {
            debug!(
                proxy_id = %proxy_id,
                port = port,
                "IP_PKTINFO disabled (FERRUM_UDP_PKTINFO_ENABLED=false or auto-probe failed at startup); reply path uses routing lookup"
            );
        }
        // UDP_GRO is never enabled on the frontend socket. The pktinfo-active
        // receive branch reads cmsg metadata through readable() + recvmmsg,
        // but the pktinfo-inactive fallback uses tokio's recv_from(), which
        // does not expose cmsg; GRO-coalesced buffers there would be forwarded
        // as single oversized datagrams, breaking UDP message boundaries.
    }

    // GSO is applied at send time in the reply handler — the flag is threaded through
    // to create_session so the reply handler can use send_with_gso() for batched sending
    // of same-size datagrams to the client.
    #[cfg(not(target_os = "linux"))]
    let _ = udp_gso_enabled;

    ensure_coarse_timer_started();
    started.store(true, Ordering::Release);
    info!(proxy_id = %proxy_id, "UDP proxy listener started on {}", addr);

    let backend_dtls_config_cache: BackendDtlsConfigCache = Arc::new(
        BackendDtlsConfigCacheState::new(backend_tls_reload_epoch, tls_policy.clone()),
    );
    // Both maps are consulted on every received datagram, so shard sizing
    // goes through the shared hot-path contract instead of DashMap's
    // `4 * num_cpus` default.
    let sessions: SessionMap = Arc::new(DashMap::with_hasher_and_shard_amount(
        ahash::RandomState::default(),
        session_shard_amount,
    ));
    let pending_sessions: PendingSessionMap =
        Arc::new(PendingSessionTable::with_shard_amount(session_shard_amount));

    // Spawn session cleanup task
    spawn_session_cleanup(
        sessions.clone(),
        metrics.clone(),
        proxy_id.clone(),
        Arc::clone(&request_epoch),
        shutdown.clone(),
        cleanup_interval_seconds,
    );

    let mut buf = vec![0u8; MAX_UDP_DATAGRAM_SIZE];
    let shutdown_rx = shutdown;
    // Optional gateway-wide shutdown — fires on SIGTERM/SIGINT regardless of
    // per-listener config-driven removal. We watch BOTH so the recv loop
    // exits promptly during graceful drain.
    let global_shutdown_rx = global_shutdown;

    // Register listener & global shutdown futures ONCE outside the main recv
    // loop so every wakeup avoids re-registering/dropping `watch::Changed`
    // waiters on the shared shutdown channels.
    let mut loop_shutdown_rx = shutdown_rx.clone();
    let mut loop_global_shutdown_rx = global_shutdown_rx.clone();
    if *loop_shutdown_rx.borrow()
        || loop_global_shutdown_rx
            .as_ref()
            .is_some_and(|rx| *rx.borrow())
    {
        info!(proxy_id = %proxy_id, "UDP proxy listener shutting down on port {}", port);
        return Ok(());
    }
    let listener_shutdown_fut = loop_shutdown_rx.changed();
    tokio::pin!(listener_shutdown_fut);
    let global_shutdown_fut = async {
        match loop_global_shutdown_rx.as_mut() {
            Some(rx) => {
                let _ = rx.changed().await;
            }
            None => std::future::pending::<()>().await,
        }
    };
    tokio::pin!(global_shutdown_fut);

    // Pre-allocate recvmmsg batch buffers (Linux only). On non-Linux, this is a no-op stub.
    // `false`: plain UDP proxy listeners never enable `IP_RECVORIGDSTADDR`, so
    // skip the per-datagram orig-dst cmsg scan (it would always yield `None`).
    #[cfg(target_os = "linux")]
    let mut recv_batch = super::udp_batch::RecvMmsgBatch::new(recvmmsg_batch_size, false);
    #[cfg(all(target_os = "linux", feature = "bench-udp-profile"))]
    {
        recv_batch.profile_direction = crate::udp_profile::Direction::Ingress;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = recvmmsg_batch_size; // suppress unused variable warning

    // Hot-path listener-local session cache (256 sets × 2 ways = 512 entries):
    // skips DashMap shard locks and per-datagram Arc refcount atomics across
    // concurrent UDP clients. Expired entries are cleared on access, swept when
    // `metrics.session_eviction_epoch` advances on incoming traffic, and also
    // swept proactively on a quiet listener via `session_eviction_notify`.
    let mut session_cache = UdpSessionLocalCache::new();
    let eviction_notified = metrics.session_eviction_notify.notified();
    tokio::pin!(eviction_notified);
    eviction_notified.as_mut().enable();
    let mut local_eviction_epoch: u64 = metrics.session_eviction_epoch.load(Ordering::Acquire);
    let adaptive_handle = adaptive_buffer.proxy_handle(&proxy_namespace, &proxy_id);
    // Spawn generation of THIS bound socket. Folded into every session key so a
    // session can never outlive the listener that created it. Adding or removing
    // an unrelated same-port Service republishes the route table without
    // rebinding, so those sessions keep an equivalent owner key; a destination
    // that changes namespaced owner is a different session identity.
    let listener_generation = next_udp_listener_generation();
    let destinations = node_waypoint_udp_destinations.as_ref();

    // When pktinfo is active on Linux, drive the recv loop via `readable()` +
    // `recvmmsg` so the first datagram in each wakeup also surfaces its
    // IP(v6)_PKTINFO cmsg. tokio's `recv_from` wraps `recvfrom(2)` which does
    // not return cmsg — using it for the first packet loses the destination IP
    // for one-shot exchanges (e.g. DNS) where the drain loop never runs.
    #[cfg(target_os = "linux")]
    let pktinfo_primary = pktinfo_active;
    #[cfg(not(target_os = "linux"))]
    let pktinfo_primary = false;

    loop {
        tokio::select! {
            biased;
            _ = &mut listener_shutdown_fut => {
                info!(proxy_id = %proxy_id, "UDP proxy listener shutting down on port {}", port);
                return Ok(());
            }
            _ = &mut global_shutdown_fut => {
                info!(proxy_id = %proxy_id, "UDP proxy listener shutting down on port {} (global SIGTERM)", port);
                return Ok(());
            }
            ready = frontend_socket.readable(), if pktinfo_primary => {
                if let Err(e) = ready {
                    udp_count!(ReadinessError, 1);
                    if let Some(due) = metrics.warnings.frontend_receive.on_event() {
                        warn!(
                            proxy_id = %proxy_id,
                            errors = due.total,
                            suppressed = due.suppressed,
                            "UDP readable error: {}",
                            e
                        );
                    }
                    continue;
                }

                udp_count!(ReadinessReady, 1);
                #[cfg(target_os = "linux")]
                {
                    let eviction_epoch = metrics.session_eviction_epoch.load(Ordering::Acquire);
                    if eviction_epoch != local_eviction_epoch {
                        session_cache.sweep_expired();
                        local_eviction_epoch = eviction_epoch;
                    }
                    let mut batch_dgrams_in: u64 = 0;
                    let mut batch_dgrams_out: u64 = 0;
                    let mut batch_bytes_out: u64 = 0;
                    let now_ms = coarse_epoch_millis();
                    let batch_limit = adaptive_handle.get_batch_limit();
                    use std::os::fd::AsRawFd;
                    // One admission decision per batch: overload shedding and
                    // the #3726 stale-configuration fence are both process-level
                    // relaxed atomics, so reading them once here keeps the
                    // per-datagram cost at zero extra loads.
                    let refuse_new_udp_sources = refuse_new_udp_source(&overload);
                    let fd = frontend_socket.as_raw_fd();
                    let mut total_drained: usize = 0;
                    'drain: while total_drained < batch_limit {
                        let max_this_call =
                            (batch_limit - total_drained).min(recv_batch.capacity());
                        let mut received: usize = 0;
                        let mut drained_to_eagain = false;
                        match udp_drain!(false, {
                            let io_res =
                                frontend_socket.try_io(tokio::io::Interest::READABLE, || {
                                    match recv_batch.recv(fd, max_this_call) {
                                        Ok(1) if max_this_call > 1 => {
                                            received = 1;
                                            drained_to_eagain = true;
                                            Err(std::io::Error::from(
                                                std::io::ErrorKind::WouldBlock,
                                            ))
                                        }
                                        Ok(n) => {
                                            received = n;
                                            Ok(())
                                        }
                                        Err(e) => Err(e),
                                    }
                                });
                            if received > 0 {
                                Ok(received)
                            } else {
                                io_res.map(|()| 0)
                            }
                        }) {
                            Ok(n) if n > 0 => {
                                for i in 0..n {
                                    let (data, addr2) = recv_batch.datagram(i);

                                    // Reject datagrams from new clients under
                                    // critical overload, or while the DP's
                                    // applied CP configuration is stale beyond
                                    // its bound (issue #3726). Existing
                                    // sessions continue to be served, so
                                    // established flows drain while no new
                                    // source can start one under revoked
                                    // policy. `refuse_new_udp_sources` is
                                    // hoisted out of the batch: two relaxed
                                    // loads per batch, none per datagram.
                                    let local2 = recv_batch.local_addr(i);
                                    if refuse_new_udp_sources
                                        && !udp_source_has_established_session(
                                            &sessions,
                                            destinations,
                                            addr2,
                                            local2,
                                            listener_generation,
                                        )
                                    {
                                        continue;
                                    }

                                    // GRO splitting: if the kernel coalesced multiple same-size
                                    // datagrams into one buffer, split by segment size.
                                    if let Some(seg_size) = recv_batch.gro_segment_size(i) {
                                        let seg = seg_size as usize;
                                        if seg > 0 && data.len() > seg {
                                            let mut offset = 0;
                                            while offset < data.len() {
                                                let end = (offset + seg).min(data.len());
                                                let chunk = &data[offset..end];
                                                batch_dgrams_in += 1;

                                                let result = process_datagram(
                                                    chunk,
                                                    addr2,
                                                    &proxy_id,
                                                    &proxy_namespace,
                                                    &request_epoch,
                                                    &health_checker,
                                                    &dns_cache,
                                                    &frontend_socket,
                                                    &sessions,
                                                    &pending_sessions,
                                                    &metrics,
                                                    tls_no_verify,
                                                    tls_ca_bundle_path.as_deref(),
                                                    &backend_dtls_config_cache,
                                                    max_sessions,
                                                    &mut session_cache,
                                                    &mut batch_dgrams_out,
                                                    &mut batch_bytes_out,
                                                    port,
                                                    &circuit_breaker_cache,
                                                    &crls,
                                                    sni_proxy_ids.as_ref(),
                                                    &adaptive_buffer,
                                                    udp_gso_enabled,
                                                    local2,
                                                    &shutdown_rx,
                                                    global_shutdown_rx.as_ref(),
                                                    &overload,
                                                    &mesh_outbound_enforcement,
                                                    node_waypoint_udp_source.as_ref(),
                                                    destinations,
                                                    listener_generation,
                                                    datagram_client_address.as_ref(),
                                                    now_ms,
                                                );
                                                if let Err(e) = result {
                                                    debug!(proxy_id = %proxy_id, client = %udp_client_log_addr(addr2), "UDP forward error: {}", e);
                                                }
                                                offset = end;
                                            }
                                            continue; // already counted per-segment
                                        }
                                    }

                                    // Non-GRO path (single datagram).
                                    batch_dgrams_in += 1;

                                    let result = process_datagram(
                                        data,
                                        addr2,
                                        &proxy_id,
                                        &proxy_namespace,
                                        &request_epoch,
                                        &health_checker,
                                        &dns_cache,
                                        &frontend_socket,
                                        &sessions,
                                        &pending_sessions,
                                        &metrics,
                                        tls_no_verify,
                                        tls_ca_bundle_path.as_deref(),
                                        &backend_dtls_config_cache,
                                        max_sessions,
                                        &mut session_cache,
                                        &mut batch_dgrams_out,
                                        &mut batch_bytes_out,
                                        port,
                                        &circuit_breaker_cache,
                                        &crls,
                                        sni_proxy_ids.as_ref(),
                                        &adaptive_buffer,
                                        udp_gso_enabled,
                                        local2,
                                        &shutdown_rx,
                                        global_shutdown_rx.as_ref(),
                                        &overload,
                                        &mesh_outbound_enforcement,
                                        node_waypoint_udp_source.as_ref(),
                                        destinations,
                                        listener_generation,
                                        datagram_client_address.as_ref(),
                                        now_ms,
                                    );
                                    if let Err(e) = result {
                                        debug!(proxy_id = %proxy_id, client = %udp_client_log_addr(addr2), "UDP forward error: {}", e);
                                    }
                                }
                                total_drained += n;
                                if drained_to_eagain {
                                    break 'drain;
                                }
                            }
                            _ => break 'drain, // WouldBlock or error — socket drained
                        }
                    }

                    if batch_dgrams_in > 0 {
                        adaptive_handle.record_batch_cycle(batch_dgrams_in);
                        if batch_dgrams_out > 0 {
                            udp_count!(ListenerCounterUpdates, 2);
                            metrics.record_datagrams_out(batch_dgrams_out, batch_bytes_out);
                        }
                    }
                    // Charge Tokio cooperative budget on every receive cycle so
                    // continuous short or full batches cannot starve sibling
                    // reply tasks, timers, or shutdown.
                    tokio::task::coop::consume_budget().await;
                }
            }
            result = frontend_socket.recv_from(&mut buf), if !pktinfo_primary => {
                let (len, client_addr) = match result {
                    Ok(r) => r,
                    Err(e) => {
                        if let Some(due) = metrics.warnings.frontend_receive.on_event() {
                            warn!(
                                proxy_id = %proxy_id,
                                errors = due.total,
                                suppressed = due.suppressed,
                                "UDP recv error: {}",
                                e
                            );
                        }
                        continue;
                    }
                };

                let eviction_epoch = metrics.session_eviction_epoch.load(Ordering::Acquire);
                if eviction_epoch != local_eviction_epoch {
                    session_cache.sweep_expired();
                    local_eviction_epoch = eviction_epoch;
                }
                let now_ms = coarse_epoch_millis();

                // Reject datagrams from new clients under critical overload, or
                // while the DP's applied CP configuration is stale beyond its
                // bound (issue #3726). Existing sessions continue to be served
                // (UDP is sessionless at the wire level, so we only block
                // session creation, not in-flight traffic).
                if refuse_new_udp_source(&overload)
                    && !udp_source_has_established_session(
                        &sessions,
                        destinations,
                        client_addr,
                        None,
                        listener_generation,
                    )
                {
                    continue;
                }

                // Batch-local metric accumulators — flushed to atomics once per batch.
                let mut batch_dgrams_in: u64 = 1;
                let mut batch_dgrams_out: u64 = 0;
                let mut batch_bytes_out: u64 = 0;

                // Process first datagram then drain more with try_recv_from.
                // This arm is only used when pktinfo is inactive (non-Linux, or
                // pktinfo probe failed). `recv_from` uses `recvfrom(2)` which
                // does not surface cmsg, so `local_addr` is None. When pktinfo
                // is active on Linux the `readable()` arm above handles the
                // primary path via `recvmmsg` so the first datagram also carries
                // its IP(v6)_PKTINFO destination IP.
                let result = process_datagram(
                    &buf[..len],
                    client_addr,
                    &proxy_id,
                    &proxy_namespace,
                    &request_epoch,
                    &health_checker,
                    &dns_cache,
                    &frontend_socket,
                    &sessions,
                    &pending_sessions,
                    &metrics,
                    tls_no_verify,
                    tls_ca_bundle_path.as_deref(),
                    &backend_dtls_config_cache,
                    max_sessions,
                    &mut session_cache,
                    &mut batch_dgrams_out,
                    &mut batch_bytes_out,
                    port,
                    &circuit_breaker_cache,
                    &crls,
                    sni_proxy_ids.as_ref(),
                    &adaptive_buffer,
                    udp_gso_enabled,
                    None,
                    &shutdown_rx,
                    global_shutdown_rx.as_ref(),
                    &overload,
                    &mesh_outbound_enforcement,
                    node_waypoint_udp_source.as_ref(),
                    destinations,
                    listener_generation,
                    datagram_client_address.as_ref(),
                    now_ms,
                );
                if let Err(e) = result {
                    debug!(
                        proxy_id = %proxy_id,
                        client = %udp_client_log_addr(client_addr),
                        "UDP forward error: {}",
                        e
                    );
                }

                // Drain additional pending datagrams without yielding to the runtime.
                // On Linux, uses recvmmsg to batch multiple datagrams per syscall.
                // On other platforms, falls back to individual try_recv_from calls.
                let batch_limit = adaptive_handle.get_batch_limit();

                #[cfg(target_os = "linux")]
                {
                    use std::os::fd::AsRawFd;
                    // One admission decision per batch: overload shedding and
                    // the #3726 stale-configuration fence are both process-level
                    // relaxed atomics, so reading them once here keeps the
                    // per-datagram cost at zero extra loads.
                    let refuse_new_udp_sources = refuse_new_udp_source(&overload);
                    let fd = frontend_socket.as_raw_fd();
                    let mut total_drained: usize = 0;
                    'drain: while total_drained < batch_limit {
                        let max_this_call =
                            (batch_limit - total_drained).min(recv_batch.capacity());
                        match udp_drain!(
                            false,
                            frontend_socket.try_io(tokio::io::Interest::READABLE, || {
                                recv_batch.recv(fd, max_this_call)
                            })
                        ) {
                            Ok(n) if n > 0 => {
                                for i in 0..n {
                                    let (data, addr2) = recv_batch.datagram(i);
                                    // This arm runs only while PKTINFO is not the
                                    // primary receive path (`!pktinfo_primary`),
                                    // so no per-datagram local address exists.
                                    let local2: Option<crate::socket_opts::PktinfoLocal> = None;

                                    // Reject datagrams from new clients under
                                    // critical overload, or while the DP's
                                    // applied CP configuration is stale beyond
                                    // its bound (issue #3726). Existing
                                    // sessions continue to be served, so
                                    // established flows drain while no new
                                    // source can start one under revoked
                                    // policy. `refuse_new_udp_sources` is
                                    // hoisted out of the batch: two relaxed
                                    // loads per batch, none per datagram.
                                    if refuse_new_udp_sources
                                        && !udp_source_has_established_session(
                                            &sessions,
                                            destinations,
                                            addr2,
                                            local2,
                                            listener_generation,
                                        )
                                    {
                                        continue;
                                    }

                                    // GRO splitting: if the kernel coalesced multiple same-size
                                    // datagrams into one buffer, split by segment size.
                                    if let Some(seg_size) = recv_batch.gro_segment_size(i) {
                                        let seg = seg_size as usize;
                                        if seg > 0 && data.len() > seg {
                                            let mut offset = 0;
                                            while offset < data.len() {
                                                let end = (offset + seg).min(data.len());
                                                let chunk = &data[offset..end];
                                                batch_dgrams_in += 1;

                                                let result = process_datagram(
                                                    chunk,
                                                    addr2,
                                                    &proxy_id,
                                                    &proxy_namespace,
                                                    &request_epoch,
                                                    &health_checker,
                                                    &dns_cache,
                                                    &frontend_socket,
                                                    &sessions,
                                                    &pending_sessions,
                                                    &metrics,
                                                    tls_no_verify,
                                                    tls_ca_bundle_path.as_deref(),
                                                    &backend_dtls_config_cache,
                                                    max_sessions,
                                                    &mut session_cache,
                                                    &mut batch_dgrams_out,
                                                    &mut batch_bytes_out,
                                                    port,
                                                    &circuit_breaker_cache,
                                                    &crls,
                                                    sni_proxy_ids.as_ref(),
                                                    &adaptive_buffer,
                                                    udp_gso_enabled,
                                                    local2,
                                                    &shutdown_rx,
                                                    global_shutdown_rx.as_ref(),
                                                    &overload,
                                                    &mesh_outbound_enforcement,
                                                    node_waypoint_udp_source.as_ref(),
                                                    destinations,
                                                    listener_generation,
                                                    datagram_client_address.as_ref(),
                                                    now_ms,
                                                );
                                                if let Err(e) = result {
                                                    debug!(proxy_id = %proxy_id, client = %udp_client_log_addr(addr2), "UDP forward error: {}", e);
                                                }
                                                offset = end;
                                            }
                                            continue; // already counted per-segment
                                        }
                                    }

                                    // Non-GRO path (single datagram).
                                    batch_dgrams_in += 1;

                                    let result = process_datagram(
                                        data,
                                        addr2,
                                        &proxy_id,
                                        &proxy_namespace,
                                        &request_epoch,
                                        &health_checker,
                                        &dns_cache,
                                        &frontend_socket,
                                        &sessions,
                                        &pending_sessions,
                                        &metrics,
                                        tls_no_verify,
                                        tls_ca_bundle_path.as_deref(),
                                        &backend_dtls_config_cache,
                                        max_sessions,
                                        &mut session_cache,
                                        &mut batch_dgrams_out,
                                        &mut batch_bytes_out,
                                        port,
                                        &circuit_breaker_cache,
                                        &crls,
                                        sni_proxy_ids.as_ref(),
                                        &adaptive_buffer,
                                        udp_gso_enabled,
                                        local2,
                                        &shutdown_rx,
                                        global_shutdown_rx.as_ref(),
                                        &overload,
                                        &mesh_outbound_enforcement,
                                        node_waypoint_udp_source.as_ref(),
                                        destinations,
                                        listener_generation,
                                        datagram_client_address.as_ref(),
                                        now_ms,
                                    );
                                    if let Err(e) = result {
                                        debug!(proxy_id = %proxy_id, client = %udp_client_log_addr(addr2), "UDP forward error: {}", e);
                                    }
                                }
                                total_drained += n;
                            }
                            _ => break 'drain, // WouldBlock or error — socket drained
                        }
                    }
                }

                #[cfg(not(target_os = "linux"))]
                {
                    // One admission decision per batch: overload shedding and
                    // the #3726 stale-configuration fence are both process-level
                    // relaxed atomics, so reading them once here keeps the
                    // per-datagram cost at zero extra loads.
                    let refuse_new_udp_sources = refuse_new_udp_source(&overload);

                    for _ in 0..batch_limit {
                        match frontend_socket.try_recv_from(&mut buf) {
                            Ok((len2, addr2)) => {
                                // Reject datagrams from new clients under
                                // critical overload, or while the applied CP
                                // configuration is stale beyond its bound
                                // (issue #3726). Existing sessions drain.
                                if refuse_new_udp_sources
                                    && !udp_source_has_established_session(
                                        &sessions,
                                        destinations,
                                        addr2,
                                        None,
                                        listener_generation,
                                    )
                                {
                                    continue;
                                }

                                batch_dgrams_in += 1;

                                let result = process_datagram(
                                    &buf[..len2],
                                    addr2,
                                    &proxy_id,
                                    &proxy_namespace,
                                    &request_epoch,
                                    &health_checker,
                                    &dns_cache,
                                    &frontend_socket,
                                    &sessions,
                                    &pending_sessions,
                                    &metrics,
                                    tls_no_verify,
                                    tls_ca_bundle_path.as_deref(),
                                    &backend_dtls_config_cache,
                                    max_sessions,
                                    &mut session_cache,
                                    &mut batch_dgrams_out,
                                    &mut batch_bytes_out,
                                    port,
                                    &circuit_breaker_cache,
                                    &crls,
                                    sni_proxy_ids.as_ref(),
                                    &adaptive_buffer,
                                    udp_gso_enabled,
                                    None,
                                    &shutdown_rx,
                                    global_shutdown_rx.as_ref(),
                                    &overload,
                                    &mesh_outbound_enforcement,
                                    node_waypoint_udp_source.as_ref(),
                                    destinations,
                                    listener_generation,
                                    datagram_client_address.as_ref(),
                                    now_ms,
                                );
                                if let Err(e) = result {
                                    debug!(proxy_id = %proxy_id, client = %udp_client_log_addr(addr2), "UDP forward error: {}", e);
                                }
                            }
                            Err(_) => break, // WouldBlock — socket drained
                        }
                    }
                }

                // Record batch cycle for adaptive batch limit tuning.
                adaptive_handle.record_batch_cycle(batch_dgrams_in);

                // Flush batched metrics to atomics once.
                if batch_dgrams_out > 0 {
                    udp_count!(ListenerCounterUpdates, 2);
                    metrics.record_datagrams_out(batch_dgrams_out, batch_bytes_out);
                }
            }
            // Quiet-listener cache sweep: when sessions expire or tear down
            // while no frontend traffic is arriving, drop their cached
            // `Arc<UdpSession>` pins promptly so backend sockets close
            // immediately instead of waiting for the next incoming datagram.
            () = &mut eviction_notified => {
                let eviction_epoch = metrics.session_eviction_epoch.load(Ordering::Acquire);
                if eviction_epoch != local_eviction_epoch {
                    session_cache.sweep_expired();
                    local_eviction_epoch = eviction_epoch;
                }
                eviction_notified.set(metrics.session_eviction_notify.notified());
                eviction_notified.as_mut().enable();
                // Re-check after re-arming so an eviction racing the sweep
                // cannot leave a dead session pinned.
                let recheck_epoch = metrics.session_eviction_epoch.load(Ordering::Acquire);
                if recheck_epoch != local_eviction_epoch {
                    session_cache.sweep_expired();
                    local_eviction_epoch = recheck_epoch;
                }
            }
        }
    }
}

/// Process a single datagram: resolve session, forward to backend, update batch counters.
///
/// Synchronous (zero `.await` points) so the tight `recvmmsg` drain loop avoids
/// per-datagram Future state-machine overhead. Uses `session_cache` (a
/// listener-local 2-way set-associative cache) to avoid DashMap locks and
/// `Arc` refcount atomics across concurrent UDP clients.
#[allow(clippy::too_many_arguments)]
fn process_datagram(
    data: &[u8],
    client_addr: SocketAddr,
    proxy_id: &str,
    proxy_namespace: &str,
    request_epoch: &Arc<RequestEpochStore>,
    health_checker: &Arc<HealthChecker>,
    dns_cache: &DnsCache,
    frontend_socket: &Arc<FrontendUdpSocket>,
    sessions: &SessionMap,
    pending_sessions: &PendingSessionMap,
    metrics: &Arc<UdpProxyMetrics>,
    tls_no_verify: bool,
    tls_ca_bundle_path: Option<&str>,
    backend_dtls_config_cache: &BackendDtlsConfigCache,
    max_sessions: usize,
    session_cache: &mut UdpSessionLocalCache,
    batch_dgrams_out: &mut u64,
    batch_bytes_out: &mut u64,
    listen_port: u16,
    circuit_breaker_cache: &Arc<CircuitBreakerCache>,
    crls: &crate::tls::CrlList,
    sni_proxy_ids: Option<&Arc<[NamespacedResourceId]>>,
    adaptive_buffer: &Arc<crate::adaptive_buffer::AdaptiveBufferTracker>,
    udp_gso_enabled: bool,
    local_addr: Option<crate::socket_opts::PktinfoLocal>,
    listener_shutdown: &watch::Receiver<bool>,
    global_shutdown: Option<&watch::Receiver<bool>>,
    overload: &Arc<crate::overload::OverloadState>,
    mesh_outbound_enforcement:
        &crate::modes::mesh::outbound_enforcement::SharedMeshOutboundEnforcement,
    node_waypoint_udp_source: Option<
        &crate::proxy::node_waypoint_udp_identity::NodeWaypointUdpSourceScoping,
    >,
    destinations: Option<
        &Arc<crate::proxy::node_waypoint_udp_destination::NodeWaypointUdpDestinationRouter>,
    >,
    listener_generation: u64,
    datagram_client_address: Option<&Arc<DatagramClientAddressGate>>,
    now_ms: u64,
) -> Result<(), anyhow::Error> {
    // Client-address metadata boundary (issue #3289). When the listener runs
    // the gate, the envelope is stripped here — once, before any session
    // lookup, queueing, plugin hook, or backend forward — so no later stage can
    // observe a datagram that failed to authenticate, and no payload byte is
    // forwarded still wrapped. When the gate is off, `data` and the socket peer
    // pass through exactly as before.
    let (data, identity) = match datagram_client_address {
        None => (data, DatagramClientIdentity::direct(client_addr)),
        Some(gate) => match udp_timed!(MetadataDecode, gate.decode(data, &client_addr)) {
            Ok(decoded) => (
                decoded.payload,
                DatagramClientIdentity {
                    socket_peer: client_addr,
                    forwarded: decoded.forwarded,
                },
            ),
            Err(error) => {
                record_client_address_metadata_drop(
                    metrics,
                    proxy_id,
                    listen_port,
                    client_addr,
                    &error,
                );
                return Ok(());
            }
        },
    };

    // Exact destination route selection happens next — before pending-session
    // lookup, established-session lookup, `on_stream_connect`,
    // `on_udp_datagram`, backend selection, accounting, or any other
    // route-sensitive work (issue #3861). A datagram whose kernel-reported
    // local destination is missing or is not an exact route on this listener is
    // dropped here: nothing is allocated for it and it never falls back to
    // another Service's route.
    let Some((session_key, route)) = udp_lookup!(
        DestinationResolve,
        resolve_udp_session_route(
            destinations,
            proxy_id,
            client_addr,
            local_addr,
            listener_generation,
        )
    ) else {
        return Ok(());
    };
    // The selected route exclusively owns this datagram's proxy identity, and
    // with it the upstream, policy scope, plugin decisions, rate-limit /
    // accounting / access-log context, and transparent reply source. The
    // listener's own representative identity is only a fallback for listeners
    // that do no destination routing.
    let (proxy_namespace, proxy_id) = match route.as_ref() {
        Some(route) => (route.proxy.namespace.as_str(), route.proxy.id.as_str()),
        None => (proxy_namespace, proxy_id),
    };

    if let Some(mut pending) = udp_lookup!(
        PendingLookup,
        if pending_sessions.is_empty() {
            None
        } else {
            pending_sessions.get_mut(&session_key)
        }
    ) {
        // A follow-up datagram must belong to the same client the in-flight
        // setup was started for. Queueing a different forwarded client here
        // would hand its payload to a session admitted under another identity.
        if pending.forwarded_client != identity.forwarded {
            drop(pending);
            record_client_address_metadata_drop(
                metrics,
                proxy_id,
                listen_port,
                client_addr,
                &DatagramMetadataError::ForwardedClientChanged,
            );
            return Ok(());
        }
        // Session setup for this source is still in flight. Queue the
        // datagram (bounded) so opening flights spanning multiple datagrams
        // (QUIC Initial + 0-RTT, multi-record DTLS ClientHello) survive setup
        // instead of being dropped; the setup task drains the queue in
        // arrival order before releasing the gate. Beyond the caps we
        // tail-drop, preserving the pending gate's flood-resistance bound.
        let _ = pending.push_bounded(data, local_addr.map(|local| local.ifindex));
        return Ok(());
    }

    // Fast path: check listener-local 2-way session cache before hitting DashMap.
    // Clears the slot when the cached session has been flagged expired by idle
    // cleanup or reply-task teardown so stale sessions never outlive expiry.
    let cache_hit = udp_lookup!(LastClientLookup, session_cache.find_live(&session_key));
    let session: &Arc<UdpSession> = match cache_hit {
        Some((set_idx, way_idx)) => session_cache.get_slot(set_idx, way_idx),
        None => {
            let from_map = udp_lookup!(
                EstablishedLookup,
                sessions.get(&session_key).map(|entry| {
                    #[cfg(feature = "bench-udp-profile")]
                    if entry.expired.load(Ordering::Acquire) {
                        udp_count!(EstablishedExpired, 1);
                    }
                    entry.value().clone()
                })
            );
            let Some(found) = from_map else {
                // Recheck the overload / stale-CP admission fence on a map miss
                // so a datagram that raced established-session removal cannot
                // slip into new-session setup while new sources are refused.
                if refuse_new_udp_source(overload) {
                    return Ok(());
                }
                // Cheap flood shield: when the active-session cap is already full, drop a
                // new-source datagram before creating a pending gate, spawning setup, or
                // running first-datagram plugin + mesh checks — the post-admission
                // `reserve_udp_session_slot` would reject it anyway. This is a
                // non-consuming read (no slot reserved), so admitted flows still reserve
                // their slot after passing policy. Without it, a spoofed-source flood
                // against a maxed-out listener would spawn tasks and execute policy
                // hooks for traffic certain to be dropped.
                if udp_active_session_cap_reached(metrics, max_sessions) {
                    return Err(anyhow::anyhow!(
                        "UDP session limit reached ({}), dropping datagram",
                        max_sessions
                    ));
                }
                if !udp_timed!(
                    PendingRaceGate,
                    try_insert_pending_session_gate(
                        pending_sessions,
                        &session_key,
                        max_sessions,
                        identity.forwarded,
                    )
                )? {
                    // Defensive: a gate appeared after the check at the top of this
                    // function (not expected — the recv loop is a single task). Treat
                    // this datagram as a follow-up for the in-flight setup, subject to
                    // the same forwarded-client agreement as the ordinary queue path.
                    if let Some(mut pending) =
                        udp_lookup!(PendingRaceLookup, pending_sessions.get_mut(&session_key))
                    {
                        if pending.forwarded_client == identity.forwarded {
                            let _ =
                                pending.push_bounded(data, local_addr.map(|local| local.ifindex));
                        } else {
                            drop(pending);
                            record_client_address_metadata_drop(
                                metrics,
                                proxy_id,
                                listen_port,
                                client_addr,
                                &DatagramMetadataError::ForwardedClientChanged,
                            );
                        }
                    }
                    return Ok(());
                }
                spawn_new_session_datagram(
                    data.to_vec(),
                    identity,
                    proxy_id.to_string(),
                    proxy_namespace.to_string(),
                    Arc::clone(request_epoch),
                    Arc::clone(health_checker),
                    dns_cache.clone(),
                    Arc::clone(frontend_socket),
                    Arc::clone(sessions),
                    Arc::clone(pending_sessions),
                    Arc::clone(metrics),
                    tls_no_verify,
                    tls_ca_bundle_path.map(str::to_owned),
                    Arc::clone(backend_dtls_config_cache),
                    listen_port,
                    Arc::clone(circuit_breaker_cache),
                    Arc::clone(crls),
                    sni_proxy_ids.cloned(),
                    Arc::clone(adaptive_buffer),
                    udp_gso_enabled,
                    local_addr,
                    listener_shutdown.clone(),
                    global_shutdown.cloned(),
                    Arc::clone(overload),
                    Arc::clone(mesh_outbound_enforcement),
                    node_waypoint_udp_source.cloned(),
                    destinations.cloned(),
                    max_sessions,
                    session_key,
                );
                return Ok(());
            };
            session_cache.insert(session_key.clone(), found)
        }
    };

    // Re-authorize an established NodeWaypoint session on EVERY datagram
    // (issue #3286). The pinned binding must still be the current generation's
    // attribution for this ingress interface and source address; nothing that
    // fails here is ever forwarded. A recycled veth, a pod restarted under a new
    // UID at the same address, or a registry removal invalidate the SESSION's
    // own evidence and terminate it rather than letting it keep relaying under
    // evidence that is no longer vouched for; a datagram that merely names this
    // session's (forgeable) source tuple from a different ingress interface is
    // refused on its own and leaves the session running.
    if let Some(source) = session.node_waypoint_source.as_ref()
        && let Err(verdict) =
            source.revalidate_datagram(local_addr.map(|local| local.ifindex), client_addr.ip())
    {
        let refusal = verdict.refusal();
        source
            .scoping
            .index
            .warn_refusal(proxy_id, &udp_session_client_ip(client_addr), refusal);
        if !verdict.closes_session() {
            // This datagram entered on some other interface while the session's
            // own evidence still resolves, so it is somebody else's traffic
            // wearing a forged source tuple. Drop it — it is never forwarded —
            // and leave the session alone: letting a neighbouring pod or an
            // off-node sender tear down an established session by naming its
            // 4-tuple would be a cross-workload denial of service, and refusing
            // the datagram already gives the full security property. The
            // refusal is counted and the warn is rate-limited, so a flood
            // cannot become a log flood either.
            return Ok(());
        }
        session
            .expired
            .store(true, std::sync::atomic::Ordering::Release);
        // Wake the owning reply task and let that task perform the
        // identity-aware map removal, active-session decrement, overload-guard
        // release, and disconnect emission. Removing here would make its later
        // `remove_if` miss and leak all three lifecycle accounts.
        signal_udp_reply_task_stop(&session.stop_reply_task, session.stop_notify.as_ref());
        session.close_hook_ingress();
        session_cache.remove(&session_key);
        return Err(anyhow::anyhow!(
            "NodeWaypoint UDP source attribution no longer valid for this session ({}); \
             dropping datagram and closing the session",
            refusal.as_str()
        ));
    }

    // The established session was admitted under one authenticated client. A
    // datagram from the same socket peer asserting a different one is refused:
    // forwarding it would attribute another client's traffic to this session's
    // identity for authz, rate limits, and audit.
    if !identity.matches_session(session.forwarded_client) {
        record_client_address_metadata_drop(
            metrics,
            proxy_id,
            listen_port,
            client_addr,
            &DatagramMetadataError::ForwardedClientChanged,
        );
        return Ok(());
    }

    // Record the per-datagram local (destination) address on the session the
    // first time the kernel exposes one. `OnceLock::set` is a no-op if already
    // set, so this is cheap on subsequent datagrams.
    if let Some(la) = local_addr {
        let _ = session.local_addr.set(la);
    }

    if !session.datagram_plugins.is_empty() {
        // Decouple potentially I/O-bound `on_udp_datagram` hooks from the
        // shared listener recv/drain loop: enqueue onto this session's
        // bounded ingress worker (fail closed on overload). Per-session
        // FIFO preserves client ordering without one task per datagram.
        let _ = enqueue_session_hook_datagram(session, data, metrics);
        return Ok(());
    }

    // The shared receive/drain loop never awaits a backend send (issue #5045):
    // an uncongested plain-UDP datagram is written straight from the borrowed
    // receive buffer, and a stalled one is handed to this session's bounded
    // writer so the stall is scoped to its own client.
    match forward_client_datagram_without_blocking(session, data, metrics, client_addr, now_ms) {
        UdpEgressAdmission::Sent => {
            *batch_dgrams_out += 1;
            *batch_bytes_out += data.len() as u64;
            Ok(())
        }
        // A handoff is not a wire commit: the writer accounts the datagram when
        // its send settles. A budget/teardown drop is already counted as
        // gateway backpressure by `egress_queue_drops`.
        UdpEgressAdmission::Queued | UdpEgressAdmission::Dropped => Ok(()),
        UdpEgressAdmission::Failed(error) => Err(error),
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_new_session_datagram(
    data: Vec<u8>,
    // Socket peer plus the authenticated forwarded client, when the listener
    // runs the datagram client-address gate.
    identity: DatagramClientIdentity,
    proxy_id: String,
    proxy_namespace: String,
    request_epoch: Arc<RequestEpochStore>,
    health_checker: Arc<HealthChecker>,
    dns_cache: DnsCache,
    frontend_socket: Arc<FrontendUdpSocket>,
    sessions: SessionMap,
    pending_sessions: PendingSessionMap,
    metrics: Arc<UdpProxyMetrics>,
    tls_no_verify: bool,
    tls_ca_bundle_path: Option<String>,
    backend_dtls_config_cache: BackendDtlsConfigCache,
    listen_port: u16,
    circuit_breaker_cache: Arc<CircuitBreakerCache>,
    crls: crate::tls::CrlList,
    sni_proxy_ids: Option<Arc<[NamespacedResourceId]>>,
    adaptive_buffer: Arc<crate::adaptive_buffer::AdaptiveBufferTracker>,
    udp_gso_enabled: bool,
    local_addr: Option<crate::socket_opts::PktinfoLocal>,
    listener_shutdown: watch::Receiver<bool>,
    global_shutdown: Option<watch::Receiver<bool>>,
    overload: Arc<crate::overload::OverloadState>,
    mesh_outbound_enforcement:
        crate::modes::mesh::outbound_enforcement::SharedMeshOutboundEnforcement,
    node_waypoint_udp_source: Option<
        crate::proxy::node_waypoint_udp_identity::NodeWaypointUdpSourceScoping,
    >,
    node_waypoint_udp_destinations: Option<
        Arc<crate::proxy::node_waypoint_udp_destination::NodeWaypointUdpDestinationRouter>,
    >,
    max_sessions: usize,
    session_key: UdpSessionKey,
) {
    let client_addr = identity.socket_peer;
    let client_ip = udp_session_client_ip(identity.resolved());
    let setup_started = Instant::now();
    let connected_wall_at = crate::time_compat::UtcTimestamp::now();
    let setup = async move {
        // The gate removes the pending entry (dropping any queued follow-up
        // datagrams wholesale) on every path that doesn't complete the
        // queue-drain handoff; the success path removes the entry atomically
        // inside `take_pending_datagrams` and disarms the gate.
        let gate = PendingSessionGate {
            pending_sessions: Arc::clone(&pending_sessions),
            session_key: session_key.clone(),
            armed: true,
        };
        // Publication/attribution state is carried by the setup operation
        // itself. See `UdpSetupProgress`: probing the session map after the
        // fact races a concurrently removed session and double-emits.
        let mut progress = UdpSetupProgress::default();
        let mut listener_stop = UdpListenerStop::new(&listener_shutdown, global_shutdown.as_ref());
        let setup = process_new_session_datagram(
            data,
            identity,
            &proxy_id,
            &proxy_namespace,
            &request_epoch,
            &health_checker,
            &dns_cache,
            &frontend_socket,
            &sessions,
            &pending_sessions,
            &metrics,
            tls_no_verify,
            tls_ca_bundle_path.as_deref(),
            &backend_dtls_config_cache,
            listen_port,
            &circuit_breaker_cache,
            &crls,
            sni_proxy_ids.as_deref(),
            &adaptive_buffer,
            udp_gso_enabled,
            local_addr,
            &listener_shutdown,
            global_shutdown.as_ref(),
            &overload,
            &mesh_outbound_enforcement,
            node_waypoint_udp_source.as_ref(),
            node_waypoint_udp_destinations,
            max_sessions,
            session_key,
            gate,
            &mut progress,
        );
        // A stopped listener opens no session and forwards nothing more, also
        // when a hook, a lookup, or a handshake is still running. Dropping the
        // setup releases everything it holds.
        let result = tokio::select! {
            biased;
            () = listener_stop.stopped() => Err(UdpSetupListenerStopped.into()),
            result = setup => result,
        };
        // The hooks below must not keep the port bound.
        drop(frontend_socket);
        if let Err(e) = result {
            let (_, proxy_id) = progress.proxy_or(&proxy_namespace, &proxy_id);
            let client_or_policy_drop = is_client_or_policy_udp_setup_drop(&e);
            // An open breaker and a refused target are reported where they reject
            // the session, which is where the selected proxy is known. One
            // failure stays one record.
            let already_reported = find_stream_setup_error(&e).is_some_and(|setup| {
                matches!(
                    setup.kind,
                    StreamSetupKind::CircuitBreakerOpen | StreamSetupKind::TargetTransportRequired
                )
            });
            if client_or_policy_drop || already_reported {
                debug!(
                    proxy_id = %proxy_id,
                    client = %udp_client_log_addr(client_addr),
                    listen_port = listen_port,
                    error = %e,
                    "UDP session setup dropped client datagram"
                );
            } else if let Some(due) = metrics.warnings.session_setup.on_event() {
                warn!(
                    proxy_id = %proxy_id,
                    client = %udp_client_log_addr(client_addr),
                    listen_port = listen_port,
                    error = %e,
                    failures = due.total,
                    suppressed = due.suppressed,
                    "UDP session setup or initial forward failed"
                );
            }
            // A published session owns its own disconnect summary; setup owns
            // only failures observed before `sessions.insert`. The decision
            // comes from the operation's own recorded state, so a session that
            // was published and then concurrently removed cannot produce a
            // second, duplicate summary here.
            //
            // Per-datagram client/policy noise that never reached stream
            // admission — an unmatched passthrough SNI, a stray DTLS
            // continuation fragment — is the one thing that stays debug-only:
            // no proxy, plugin slice, or generation was admitted, so there is
            // nothing to attribute, and the volume is attacker-controlled. A
            // plugin reject DID reach admission and still emits.
            if progress.has_admitted_attribution() || !client_or_policy_drop {
                let failure = UdpSetupFailureContext {
                    namespace: &proxy_namespace,
                    proxy_id,
                    client_ip: client_ip.as_ref(),
                    listen_port,
                    connected_wall_at,
                    duration_ms: setup_started.elapsed().as_secs_f64() * 1000.0,
                    error: &e,
                };
                progress.emit_setup_failure_if_owner(failure).await;
            }
        }
    };
    // The whole session (setup, backend socket, reply task) lives where its
    // setup runs. The receiving shard takes its share: leaving it out measured
    // about 12% fewer requests per second, because a reply on that thread needs
    // no wakeup of another one.
    match crate::proxy::relay_shards::next_handle() {
        Some(shard) => {
            shard.spawn(setup);
        }
        None => {
            tokio::spawn(setup);
        }
    }
}

fn is_client_or_policy_udp_setup_drop(error: &anyhow::Error) -> bool {
    if let Some(setup_error) = find_stream_setup_error(error)
        && setup_error.kind.is_client_side()
    {
        return true;
    }

    if error.chain().any(|cause| {
        cause.is::<UdpSessionAdmissionRefused>() || cause.is::<UdpSetupListenerStopped>()
    }) {
        return true;
    }

    let message = error.to_string();
    message.starts_with("Dropping DTLS continuation fragment")
        || message.starts_with("No matching passthrough proxy for SNI")
}

#[allow(clippy::too_many_arguments)]
async fn process_new_session_datagram(
    data: Vec<u8>,
    identity: DatagramClientIdentity,
    proxy_id: &str,
    proxy_namespace: &str,
    request_epoch: &Arc<RequestEpochStore>,
    health_checker: &HealthChecker,
    dns_cache: &DnsCache,
    frontend_socket: &Arc<FrontendUdpSocket>,
    sessions: &SessionMap,
    pending_sessions: &PendingSessionMap,
    metrics: &Arc<UdpProxyMetrics>,
    tls_no_verify: bool,
    tls_ca_bundle_path: Option<&str>,
    backend_dtls_config_cache: &BackendDtlsConfigCache,
    listen_port: u16,
    circuit_breaker_cache: &CircuitBreakerCache,
    crls: &crate::tls::CrlList,
    sni_proxy_ids: Option<&[NamespacedResourceId]>,
    adaptive_buffer: &Arc<crate::adaptive_buffer::AdaptiveBufferTracker>,
    udp_gso_enabled: bool,
    local_addr: Option<crate::socket_opts::PktinfoLocal>,
    listener_shutdown: &watch::Receiver<bool>,
    global_shutdown: Option<&watch::Receiver<bool>>,
    overload: &Arc<crate::overload::OverloadState>,
    mesh_outbound_enforcement:
        &crate::modes::mesh::outbound_enforcement::SharedMeshOutboundEnforcement,
    node_waypoint_udp_source: Option<
        &crate::proxy::node_waypoint_udp_identity::NodeWaypointUdpSourceScoping,
    >,
    node_waypoint_udp_destinations: Option<
        Arc<crate::proxy::node_waypoint_udp_destination::NodeWaypointUdpDestinationRouter>,
    >,
    max_sessions: usize,
    session_key: UdpSessionKey,
    mut gate: PendingSessionGate,
    // Publication + admitted-epoch attribution for this attempt, written as
    // setup progresses so the caller never has to re-derive either.
    progress: &mut UdpSetupProgress,
) -> Result<(), anyhow::Error> {
    let client_addr = identity.socket_peer;
    if sessions.contains_key(&session_key) {
        return Ok(());
    }
    let node_waypoint_destination = match (
        node_waypoint_udp_destinations,
        session_key.destination,
        session_key.destination_owner.as_ref(),
    ) {
        (None, None, None) => None,
        (Some(router), Some(destination), Some(owner)) => Some(NodeWaypointUdpSessionDestination {
            router,
            destination,
            owner: Arc::clone(owner),
        }),
        _ => {
            return Err(anyhow::anyhow!(
                "invalid NodeWaypoint UDP destination ownership state"
            ));
        }
    };

    // Anchor the finite authenticated-stream fallback maximum ONCE, here: the
    // instant this source's first datagram entered session admission, before
    // the epoch resolve, the mesh egress decision, and the `on_stream_connect`
    // chain (issue #3816). Anchoring after that chain — the shape the DTLS
    // accept path uses, where the accept itself is the admission instant —
    // would let a deliberately slow stream-connect plugin buy the admitted
    // session extra authorized lifetime. The published maximum is read once on
    // the same seam so a mid-setup reload cannot move this session's bound.
    let auth_anchor = tokio::time::Instant::now();
    let auth_max_lifetime_seconds =
        crate::proxy::auth_lifetime::authenticated_stream_max_lifetime_seconds();

    // Declared before everything that borrows from it, so it drops last here and
    // a retired epoch is destroyed on the main runtime, not on a shard.
    let epoch = crate::proxy::relay_shards::DropArcOnMainRuntime::new(request_epoch.load());
    let view = resolve_udp_session_epoch_view(
        proxy_id,
        proxy_namespace,
        &epoch,
        &data,
        sni_proxy_ids,
        listen_port,
    )?;
    progress.record_proxy(&view.proxy.namespace, &view.proxy.id);
    let mesh_enforcement_snapshot = mesh_outbound_enforcement.load_full();
    let mut preselected_backend_target = None;
    if let Some(enforcement) = mesh_enforcement_snapshot.as_ref() {
        use crate::modes::mesh::outbound_enforcement::{Decision, PROTOCOL_UDP, PROTOCOL_UDP_DTLS};
        // Hash on the resolved client so backend stickiness follows the real
        // client rather than the load balancer's socket address, and include the
        // ClusterIP so one source socket addressing two same-port Services cannot
        // share a Round-Robin slot or consistent-hash bucket.
        let lb_hash_key =
            udp_session_lb_hash_key(identity.resolved().ip(), session_key.destination);
        let (backend_host, backend_port) = resolve_backend_target(
            view.proxy,
            &epoch.load_balancer,
            health_checker,
            &lb_hash_key,
            session_key.destination,
        )
        .inspect_err(|error| {
            metrics
                .warnings
                .target_transport
                .observe(view.proxy, listen_port, error);
        })?;
        preselected_backend_target = Some((backend_host.clone(), backend_port));
        progress.record_backend_selection(&backend_host, backend_port);
        let protocol_label = if matches!(view.proxy.effective_scheme(), BackendScheme::Dtls) {
            PROTOCOL_UDP_DTLS
        } else {
            PROTOCOL_UDP
        };
        match enforcement.check_destination(listen_port, &backend_host, backend_port) {
            Decision::Admit => {
                enforcement.record_stream_decision(protocol_label, Decision::Admit);
            }
            Decision::Deny => {
                enforcement.record_stream_decision(protocol_label, Decision::Deny);
                if let Some(due) = metrics.warnings.unregistered_destination.on_event() {
                    // Same canonical principal the session identity and rate-limit
                    // keys use, so a dropped datagram is attributable to the client
                    // those keys name (GHSA-vjwj-657f-5w9g).
                    let peer_ip =
                        crate::util::client_identity::canonical_ip(identity.resolved().ip());
                    warn!(
                        proxy_id = %view.proxy.id,
                        client = %peer_ip,
                        listen_port = listen_port,
                        backend_host = %backend_host,
                        backend_port = backend_port,
                        protocol = protocol_label,
                        drops = due.total,
                        suppressed = due.suppressed,
                        "Mesh REGISTRY_ONLY: dropping UDP datagram to unadmitted destination"
                    );
                }
                return Ok(());
            }
            Decision::Skip => {}
        }
    }

    // Admit the session before running datagram hooks. Some hooks (notably
    // fault injection) may deliberately retain work for an extended period;
    // unauthenticated clients must not be able to consume that bounded work
    // budget or remain in the pending-session map while stream policy will
    // ultimately reject them.
    let (stream_ctx, node_waypoint_session_source) = admit_plain_udp_stream(
        &epoch,
        &view,
        identity,
        listen_port,
        node_waypoint_udp_source,
        local_addr.map(|local| local.ifindex),
        progress,
    )
    .await?;

    // Stream admission may await external plugins. Do not run datagram hooks
    // for a Service route that was removed or reowned during that interval.
    if let Some(destination) = node_waypoint_destination.as_ref()
        && let Err(refusal) = destination.revalidate()
    {
        destination
            .router
            .warn_refusal(view.proxy.id.as_str(), refusal);
        return Err(anyhow::anyhow!(
            "NodeWaypoint UDP destination ownership changed during stream admission ({})",
            refusal.as_str()
        ));
    }

    // Effective authorization lifetime for the admitted plain-UDP session
    // (issue #3816). `on_stream_connect` runs once, at admission, and is never
    // repeated — an `on_stream_connect` plugin that identified a consumer or
    // an external identity (including a custom or future stream-auth plugin)
    // would otherwise create an indefinitely authorized UDP session. Earliest
    // of the accepted credential's own deadline and the finite
    // authenticated-stream maximum, anchored above and never refreshed by
    // relayed datagrams. `None` for an unauthenticated session, which this
    // contract does not bound and whose behavior is unchanged.
    let auth_deadline = crate::proxy::auth_lifetime::effective_stream_auth_deadline(
        stream_ctx.is_authenticated(),
        stream_ctx.credential_deadline_at(),
        auth_anchor,
        auth_max_lifetime_seconds,
    );
    // Once-only settlement shared by every phase below and by the established
    // session's two directions, so a session is counted and stamped exactly
    // once whichever phase observes the expiry first.
    let auth_latch = crate::proxy::auth_lifetime::StreamAuthTerminationLatch::default();

    // Bind the flow's datagram hooks to the decisions the admission chain just
    // memoized. Evaluated once here; every datagram of this session — starting
    // with this one — consumes the resulting list without re-evaluating a
    // predicate (issue #3734).
    let admitted_datagram_plugins = crate::plugins::admitted_datagram_plugins(
        &view.datagram_plugins,
        &stream_ctx.plugin_trigger_decisions(),
    );

    let first_datagram_metadata = std::sync::Mutex::new(crate::plugins::MetadataMap::default());
    // The first-datagram policy hooks are post-admission awaitable setup: a
    // deliberately slow `on_udp_datagram` hook must not carry this session past
    // the credential that admitted it. No circuit-breaker probe has been
    // claimed yet, so there is nothing to release on expiry.
    let first_datagram_allowed = stream_udp_setup_stage_under_authorization(
        auth_deadline,
        &auth_latch,
        &first_datagram_metadata,
        UDP_SESSION_SETUP_CONTEXT,
        || {},
        || {
            udp_datagram_allowed(
                &admitted_datagram_plugins,
                udp_session_client_ip(identity.resolved()),
                udp_session_client_addr(identity.resolved()),
                Arc::from(view.proxy.id.as_str()),
                view.proxy.name.as_deref().map(Arc::from),
                listen_port,
                &data,
                if view.proxy.passthrough {
                    StreamBytesKind::EncryptedWire
                } else {
                    StreamBytesKind::PlaintextWire
                },
                UdpDatagramDirection::ClientToBackend,
                Some(UdpMetadataSink::new(&first_datagram_metadata)),
                // This packet opened the session; the `on_stream_connect`
                // admission chain above already evaluated it.
                true,
            )
        },
    )
    .await?;
    if !first_datagram_allowed {
        return Ok(());
    }

    // The first-datagram hook above may await. Revalidate before reserving a
    // slot or beginning DNS/backend setup so stale source evidence cannot
    // authorize those side effects.
    if let Some(source) = node_waypoint_session_source.as_ref()
        && let Err(refusal) = source.revalidate(source.ingress_ifindex, client_addr.ip())
    {
        source.scoping.index.warn_refusal(
            view.proxy.id.as_str(),
            &udp_session_client_ip(client_addr),
            refusal,
        );
        return Err(anyhow::anyhow!(
            "NodeWaypoint UDP source attribution changed while first-datagram policy hooks ran \
             ({})",
            refusal.as_str()
        ));
    }
    if let Some(destination) = node_waypoint_destination.as_ref()
        && let Err(refusal) = destination.revalidate()
    {
        destination
            .router
            .warn_refusal(view.proxy.id.as_str(), refusal);
        return Err(anyhow::anyhow!(
            "NodeWaypoint UDP destination ownership changed while first-datagram policy hooks ran ({})",
            refusal.as_str()
        ));
    }

    // One admission point for BOTH the listener-wide `FERRUM_UDP_MAX_SESSIONS`
    // bound and the per-effective-source-IP `FERRUM_UDP_MAX_SESSIONS_PER_IP`
    // bound (issue #4544). `identity.resolved()` is the authenticated forwarded
    // client when a datagram client-address envelope was accepted upstream of
    // here, and the socket peer otherwise — no envelope is re-parsed.
    let admission_client_ip = udp_session_client_ip(identity.resolved());
    let mut reservation = reserve_udp_session_slot(
        metrics,
        max_sessions,
        &admission_client_ip,
        view.proxy.id.as_str(),
        listen_port,
    )?;
    let per_ip_guard = reservation.take_per_ip_guard();

    let session = create_session(
        request_epoch,
        &epoch,
        view,
        dns_cache,
        frontend_socket,
        identity,
        session_key.clone(),
        sessions,
        metrics,
        tls_no_verify,
        tls_ca_bundle_path,
        backend_dtls_config_cache,
        listen_port,
        circuit_breaker_cache,
        crls,
        adaptive_buffer,
        udp_gso_enabled,
        listener_shutdown,
        global_shutdown,
        overload,
        health_checker,
        preselected_backend_target,
        admitted_datagram_plugins,
        stream_ctx,
        node_waypoint_session_source,
        node_waypoint_destination,
        auth_deadline,
        &auth_latch,
        &first_datagram_metadata,
        progress,
        per_ip_guard,
    )
    .await?;
    reservation.disarm();

    let seed = first_datagram_metadata
        .into_inner()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if !seed.is_empty() {
        let mut session_meta = session
            .metadata
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for (key, value) in seed {
            session_meta.entry(key).or_insert(value);
        }
    }

    if let Some(la) = local_addr {
        let _ = session.local_addr.set(la);
    }

    // Session construction performs the same check before publication, but do
    // it again at the last await boundary before the retained first datagram is
    // sent. Shutdown/reconcile may retract the attribution while metadata is
    // transferred from the first-datagram hook.
    if let Some(source) = session.node_waypoint_source.as_ref()
        && let Err(refusal) =
            source.revalidate(local_addr.map(|local| local.ifindex), client_addr.ip())
    {
        source.scoping.index.warn_refusal(
            session.proxy_id.as_str(),
            session.datagram_client_ip.as_ref(),
            refusal,
        );
        session.expired.store(true, Ordering::Release);
        signal_udp_reply_task_stop(&session.stop_reply_task, session.stop_notify.as_ref());
        session.close_hook_ingress();
        return Err(anyhow::anyhow!(
            "NodeWaypoint UDP source attribution changed before the initial forward ({})",
            refusal.as_str()
        ));
    }

    // The session is published, so its target, its credential, or the gateway
    // can end it from now on. A retained datagram must not follow it to the
    // old backend, and new ones must not queue behind it: return with the gate
    // ARMED, and the next datagram of this client opens a new session.
    let drained = tokio::select! {
        biased;
        () = session.retired() => false,
        drained = forward_retained_datagrams(
            &session,
            &data,
            pending_sessions,
            &session_key,
            client_addr,
            metrics,
        ) => drained?,
    };
    if drained {
        // The queue was found empty and the gate entry was removed under the
        // shard lock; disarm so Drop doesn't double-remove (harmless, but
        // explicit).
        gate.disarm();
    }
    Ok(())
}

/// Forward the first datagram of a new session and then the ones that queued
/// up behind it. Returns `true` once the pending gate entry is gone, and
/// `false` when the session ended first and the entry is still there.
async fn forward_retained_datagrams(
    session: &Arc<UdpSession>,
    data: &[u8],
    pending_sessions: &PendingSessionMap,
    session_key: &UdpSessionKey,
    client_addr: SocketAddr,
    metrics: &UdpProxyMetrics,
) -> Result<bool, anyhow::Error> {
    forward_client_datagram_to_backend(session, data).await?;
    metrics.record_datagrams_out(1, data.len() as u64);

    // Drain follow-up datagrams that arrived while setup ran, in arrival
    // order, then atomically remove the pending gate. Each drained datagram
    // goes through the same per-datagram plugin hooks and debug-level
    // packet-error handling as the established-session path.
    while let Some(batch) = take_pending_datagrams(pending_sessions, session_key) {
        for dgram in batch {
            // Stop the drain the moment the admitted credential stops
            // authorizing this session: no further hook runs and no further
            // backend datagram is produced for this source. The forward below
            // would refuse anyway; stopping here also keeps a slow
            // `on_udp_datagram` hook from running post-expiry. A non-empty
            // `take_pending_datagrams` leaves the gate entry in place, so
            // return with the gate still ARMED: its `Drop` removes the entry
            // and anything queued meanwhile. Disarming here would leak the
            // entry, blackholing this client tuple and holding a pending slot
            // against `max_sessions` for the listener's lifetime.
            if session.refuse_if_authorization_expired().is_some() {
                return Ok(false);
            }
            // The pending gate is keyed by the full session identity, but the
            // client tuple inside that key is still forgeable. Re-authorize
            // the actual ingress interface retained with every datagram
            // before any plugin side effect. A queued datagram from a
            // different interface is exactly the forged-tuple case, so it is
            // dropped on its own rather than ending the admitted session.
            if let Some(source) = session.node_waypoint_source.as_ref()
                && let Err(verdict) =
                    source.revalidate_datagram(dgram.ingress_ifindex, client_addr.ip())
            {
                let refusal = verdict.refusal();
                source.scoping.index.warn_refusal(
                    session.proxy_id.as_str(),
                    session.datagram_client_ip.as_ref(),
                    refusal,
                );
                if !verdict.closes_session() {
                    continue;
                }
                session.expired.store(true, Ordering::Release);
                signal_udp_reply_task_stop(&session.stop_reply_task, session.stop_notify.as_ref());
                session.close_hook_ingress();
                return Err(anyhow::anyhow!(
                    "NodeWaypoint UDP pending datagram attribution does not match the admitted \
                     session ({}); closing the session",
                    refusal.as_str()
                ));
            }
            if !udp_datagram_allowed(
                &session.datagram_plugins,
                Arc::clone(&session.datagram_client_ip),
                session.datagram_client_addr,
                Arc::clone(&session.datagram_proxy_id),
                session.datagram_proxy_name.clone(),
                session.listen_port,
                &dgram.data,
                session.datagram_payload_kind,
                UdpDatagramDirection::ClientToBackend,
                Some(UdpMetadataSink::new(&session.metadata)),
                false,
            )
            .await
            {
                continue;
            }
            // The hook above may await arbitrary I/O. Revalidate again so a
            // registry/slice change during it cannot produce a late backend
            // side effect under the opening workload's identity.
            if let Some(source) = session.node_waypoint_source.as_ref()
                && let Err(verdict) =
                    source.revalidate_datagram(dgram.ingress_ifindex, client_addr.ip())
            {
                let refusal = verdict.refusal();
                source.scoping.index.warn_refusal(
                    session.proxy_id.as_str(),
                    session.datagram_client_ip.as_ref(),
                    refusal,
                );
                if !verdict.closes_session() {
                    continue;
                }
                session.expired.store(true, Ordering::Release);
                signal_udp_reply_task_stop(&session.stop_reply_task, session.stop_notify.as_ref());
                session.close_hook_ingress();
                return Err(anyhow::anyhow!(
                    "NodeWaypoint UDP pending datagram attribution changed while policy hooks ran \
                     ({}); closing the session",
                    refusal.as_str()
                ));
            }
            if let Err(e) = forward_client_datagram_to_backend(session, &dgram.data).await {
                debug!(
                    proxy_id = %session.datagram_proxy_id,
                    client = %udp_client_log_addr(client_addr),
                    listen_port = session.listen_port,
                    error = %e,
                    "UDP pending datagram forward error"
                );
                continue;
            }
            metrics.record_datagrams_out(1, dgram.data.len() as u64);
        }
    }
    // The loop only ends when `take_pending_datagrams` found the queue empty.
    Ok(true)
}

async fn forward_client_datagram_to_backend(
    session: &Arc<UdpSession>,
    data: &[u8],
) -> Result<(), anyhow::Error> {
    // A shared listener stays bound while its Service routes republish. The
    // admission-time route is not a lifetime capability: fail closed before
    // every backend side effect if this destination was removed or reowned.
    session.revalidate_destination()?;
    let send = async {
        if let Some(ref dtls) = session.dtls_conn {
            dtls.send(data)
                .await
                .map(|()| data.len())
                .map_err(|e| std::io::Error::other(e.to_string()))
        } else if let Some(ref sock) = session.backend_socket {
            sock.send(data).await
        } else {
            Err(std::io::Error::other("no backend socket available"))
        }
    };
    forward_client_datagram_commit(session, data, send, true).await
}

/// Admit one client→backend datagram WITHOUT awaiting the backend send
/// (issue #5045).
///
/// This is the shared listener's client→backend path for an established session
/// with no `on_udp_datagram` hooks. Plain connected UDP keeps its borrowed,
/// allocation-free fast path: one `sendto(2)` straight out of the receive
/// buffer, no `Bytes`, no channel, no task handoff. Only when that socket
/// answers `WouldBlock` — a full LOCAL socket buffer, which is the condition
/// tokio documents for `try_send`, not remote application backpressure — is the
/// datagram handed to this session's bounded writer, and every later datagram
/// then queues behind it until the writer drains so arrival order is preserved.
///
/// DTLS origination always goes to the writer: `DtlsConnection::send` completes
/// only after the driver task has encrypted the plaintext and the socket has
/// accepted every resulting ciphertext datagram, so leaving it inline makes one
/// session's driver scheduling a listener-wide dependency. Enqueue is
/// deliberately NOT a wire commit — the writer accounts the send afterwards.
fn forward_client_datagram_without_blocking(
    session: &Arc<UdpSession>,
    data: &[u8],
    metrics: &Arc<UdpProxyMetrics>,
    client_addr: SocketAddr,
    now_ms: u64,
) -> UdpEgressAdmission {
    // A shared listener stays bound while its Service routes republish. The
    // admission-time route is not a lifetime capability: fail closed before
    // every backend side effect if this destination was removed or reowned.
    if let Err(error) = session.revalidate_destination() {
        return UdpEgressAdmission::Failed(error);
    }

    // Authorization-lifetime gate for the client→backend direction (issue
    // #3816), ahead of the amplification-budget publish AND of any queueing, so
    // an expired credential moves no gateway state and retains no payload.
    if session.refuse_if_authorization_expired().is_some() {
        return UdpEgressAdmission::Failed(udp_authorization_expired_error());
    }

    // FIFO fence first, then the DTLS leg. While the writer still owns
    // datagrams for this session a later one must not overtake them.
    if session.egress_writer_engaged() || session.dtls_conn.is_some() {
        return enqueue_egress_datagram(session, data, false, metrics, client_addr);
    }

    let Some(socket) = session.backend_socket.as_ref() else {
        return UdpEgressAdmission::Failed(anyhow::anyhow!("no backend socket available"));
    };

    // Publish the response budget before the send. A loopback backend can
    // receive and answer between the send syscall and this task being polled
    // again; publishing only after completion lets that first response bypass
    // the amplification guard. A refused or queued datagram still leaves a
    // conservative budget based on bytes accepted from the client.
    publish_session_request_budget(session, data.len() as u64);

    match udp_timed!(BorrowedSend, socket.try_send(data)) {
        Ok(sent) => {
            let _ = sent;
            udp_count!(BorrowedSendSuccess, 1);
            udp_count!(BorrowedSendBytes, sent);
            udp_count!(FastActivityStores, 1);
            udp_count!(FastByteAdds, 1);
            if session.last_activity.load(Ordering::Relaxed) < now_ms {
                session.last_activity.fetch_max(now_ms, Ordering::Relaxed);
            }
            session
                .bytes_sent
                .fetch_add(data.len() as u64, Ordering::Relaxed);
            UdpEgressAdmission::Sent
        }
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
            udp_count!(BorrowedSendWouldBlock, 1);
            // The LOCAL socket buffer is full. Hand this datagram to the
            // session's writer instead of parking the shared receive loop on
            // writability; its response budget was already published above, so
            // the writer must not publish it again.
            enqueue_egress_datagram(session, data, true, metrics, client_addr)
        }
        Err(e) => {
            udp_count!(BorrowedSendIoError, 1);
            UdpEgressAdmission::Failed(anyhow::anyhow!("send to backend failed: {}", e))
        }
    }
}

/// Authorization-aware client→backend datagram commit (issue #3816 / #3820).
///
/// The pre-send `refuse_if_authorization_expired` check still refuses an
/// already-elapsed plan before any amplification budget is published. The
/// gateway-owned send itself is then raced through
/// [`udp_frontend_send_until_expiry`]: a socket parked on writability cannot
/// commit after the absolute deadline, an already-elapsed plan never polls
/// `send`, and an exact-deadline tie is expiry-first. Settlement goes through
/// the session latch and reply-task wake exactly once — never as hook-ingress
/// overload or a backend health failure.
///
/// Unauthenticated sessions (`authorization == None`) take the `Option`
/// discriminant only: no extra clock read, lock, allocation, or timer beyond
/// that existing gate.
///
/// `send` is the production backend send, or a parked test future that stands
/// in for a socket waiting on writability.
///
/// `publish_budget` is `false` for exactly one case: a datagram whose inline
/// fast-path attempt already accrued its amplification response budget before
/// the connected socket answered `WouldBlock` and it was handed to the
/// per-session writer. Accruing again on the queued commit would grant one
/// client datagram two response budgets.
async fn forward_client_datagram_commit<F>(
    session: &Arc<UdpSession>,
    data: &[u8],
    send: F,
    publish_budget: bool,
) -> Result<(), anyhow::Error>
where
    F: std::future::Future<Output = Result<usize, std::io::Error>>,
{
    // Authorization-lifetime gate for the client→backend direction (issue
    // #3816). Placed ahead of the amplification-budget publish and the backend
    // send so an expired credential moves no gateway state and produces no
    // backend datagram. An already-elapsed deadline refuses THIS datagram
    // immediately rather than waiting for the reply task's timer arm to be
    // scheduled.
    //
    // Cost on the datagram hot path: one `Option` discriminant test for an
    // unauthenticated session (no clock read, no lock, no allocation, no timer)
    // and one additional monotonic instant comparison for an authenticated one.
    if session.refuse_if_authorization_expired().is_some() {
        return Err(udp_authorization_expired_error());
    }

    // Publish the response budget before the send. In particular, a loopback
    // backend can receive and answer between the send syscall and this task
    // being polled again; publishing only after send completion lets that first
    // response bypass the amplification guard. A failed send still leaves a
    // conservative budget based on bytes accepted from the client.
    if publish_budget {
        publish_session_request_budget(session, data.len() as u64);
    }

    let plan = session
        .authorization
        .as_ref()
        .map(|authorization| authorization.plan);
    match udp_frontend_send_until_expiry(plan, send).await {
        UdpFrontendSendOutcome::AuthorizationExpired(_) => {
            // Settle through the existing session latch and wake the reply task
            // exactly once. A parked send that lost the race is dropped, so it
            // cannot complete afterwards.
            let _ = session.refuse_if_authorization_expired();
            Err(udp_authorization_expired_error())
        }
        UdpFrontendSendOutcome::Sent(Ok(_)) => {
            session
                .last_activity
                .store(coarse_epoch_millis(), Ordering::Relaxed);
            session
                .bytes_sent
                .fetch_add(data.len() as u64, Ordering::Relaxed);
            Ok(())
        }
        UdpFrontendSendOutcome::Sent(Err(e)) if e.to_string() == "no backend socket available" => {
            Err(anyhow::anyhow!("no backend socket available"))
        }
        UdpFrontendSendOutcome::Sent(Err(e)) => {
            Err(anyhow::anyhow!("send to backend failed: {}", e))
        }
    }
}

/// Metadata key naming why a UDP or DTLS proxy session ended with its target.
/// Its values are the closed set of [`SessionTargetEnd::as_str`].
const UDP_TERMINATION_METADATA_KEY: &str = "udp.termination_reason";

/// Put the reason a session ended with its target into the metadata its
/// disconnect summary is built from.
fn record_session_target_end(
    end: SessionTargetEnd,
    session_metadata: &std::sync::Mutex<crate::plugins::MetadataMap>,
) {
    session_metadata
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(
            UDP_TERMINATION_METADATA_KEY.to_string(),
            end.as_str().to_string(),
        );
}

/// A session that a cleanup pass removed.
struct EndedUdpSession {
    session_key: UdpSessionKey,
    session: Arc<UdpSession>,
    /// `None` for an idle session.
    target_end: Option<SessionTargetEnd>,
}

/// One cleanup pass: end every idle session, and every session whose target is
/// no longer in its route's pool.
///
/// The pass never awaits, so all of them stop relaying and give their slots back
/// before the caller waits for the first backend close or disconnect hook.
fn end_due_udp_sessions(
    sessions: &SessionMap,
    metrics: &UdpProxyMetrics,
    current: &RequestEpoch,
    now_ms: u64,
) -> Vec<EndedUdpSession> {
    let now = Instant::now();
    let mut lookups = TargetLookups::new(current);
    let mut due: Vec<EndedUdpSession> = Vec::new();
    for entry in sessions.iter() {
        let session = entry.value();
        let last = session.last_activity.load(Ordering::Relaxed);
        let idle = udp_idle_expired(now_ms, last, session.idle_timeout_ms);
        let target_end = if idle {
            None
        } else {
            session.target_end(&mut lookups, now)
        };
        if idle || target_end.is_some() {
            // Capture the Arc so removal below is identity-aware: a session
            // re-created at the same client address between this scan and the
            // remove must NOT be evicted by us (it is a newer, still-live
            // session).
            due.push(EndedUdpSession {
                session_key: entry.key().clone(),
                session: Arc::clone(session),
                target_end,
            });
        }
    }

    due.retain(|ended| {
        if remove_idle_udp_session(sessions, &ended.session_key, &ended.session).is_none() {
            return false;
        }
        if let Some(end) = ended.target_end {
            record_session_target_end(end, &ended.session.metadata);
        }
        release_idle_udp_session(&ended.session, metrics);
        true
    });
    due
}

/// Spawn a background task that periodically ends idle UDP sessions and the
/// sessions of targets that are gone.
fn spawn_session_cleanup(
    sessions: SessionMap,
    metrics: Arc<UdpProxyMetrics>,
    proxy_id: String,
    request_epoch: Arc<RequestEpochStore>,
    mut shutdown: watch::Receiver<bool>,
    cleanup_interval_seconds: u64,
) {
    spawn_on_main_runtime(async move {
        let mut interval =
            tokio::time::interval(Duration::from_secs(cleanup_interval_seconds.max(1)));
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    let now = coarse_epoch_millis();
                    let ended =
                        end_due_udp_sessions(&sessions, &metrics, &request_epoch.load(), now);

                    for EndedUdpSession { session_key, session, target_end } in ended {
                        // Close DTLS connection if active
                        if let Some(ref dtls) = session.dtls_conn {
                            dtls.close().await;
                        }
                        let client = udp_client_log_addr(session_key.client);
                        let bs = session.bytes_sent.load(Ordering::Relaxed);
                        let br = session.bytes_received.load(Ordering::Relaxed);
                        let cause = match target_end {
                            None => {
                                debug!(
                                    proxy_id = %proxy_id,
                                    client = %client,
                                    bytes_sent = bs,
                                    bytes_received = br,
                                    "UDP session expired (idle timeout)"
                                );
                                crate::plugins::DisconnectCause::IdleTimeout
                            }
                            Some(end) => {
                                debug!(
                                    proxy_id = %session.proxy_id,
                                    client = %client,
                                    bytes_sent = bs,
                                    bytes_received = br,
                                    reason = end.as_str(),
                                    "UDP session ended: its route no longer uses the target"
                                );
                                crate::plugins::DisconnectCause::GatewayPolicy
                            }
                        };

                        emit_udp_stream_disconnect(
                            session.plugins.as_ref(),
                            UdpDisconnectContext {
                                namespace: &session.proxy_namespace,
                                proxy_id: &session.proxy_id,
                                proxy_name: session.proxy_name.as_deref(),
                                session: &session,
                                backend_scheme: session.backend_scheme,
                                listen_port: session.listen_port,
                                disconnected_ms: now,
                                disconnected_wall_at: crate::time_compat::UtcTimestamp::now(),
                                connection_error: None,
                                error_class: None,
                                disconnect_direction: None,
                                disconnect_cause: Some(cause),
                            },
                        )
                        .await;
                    }
                }
                _ = shutdown.changed() => {
                    return;
                }
            }
        }
    });
}

/// Classify an unexpected DTLS recv-loop task exit for listener failure.
///
/// Any completion of the recv-loop task while the accept loop is still live is
/// an operational failure: graceful shutdown closes the server on a different
/// select arm and awaits the task there. `Ok(())` without that path means the
/// loop stopped without an operator/listener shutdown signal.
pub(crate) fn classify_dtls_recv_loop_exit(
    join_result: Result<Result<(), anyhow::Error>, tokio::task::JoinError>,
) -> anyhow::Error {
    match join_result {
        Ok(Ok(())) => {
            anyhow::anyhow!("DTLS server recv loop exited unexpectedly without error")
        }
        Ok(Err(err)) => err.context("DTLS server recv loop exited with error"),
        Err(join_err) if join_err.is_cancelled() => {
            anyhow::anyhow!("DTLS server recv loop was cancelled unexpectedly")
        }
        #[cfg(panic = "unwind")]
        Err(join_err) if join_err.is_panic() => {
            anyhow::anyhow!("DTLS server recv loop panicked: {join_err}")
        }
        Err(join_err) => {
            anyhow::anyhow!("DTLS server recv loop failed to join: {join_err}")
        }
    }
}

/// Fail the DTLS frontend listener after an unexpected recv-loop exit.
///
/// Clears `started` so readiness cannot stay healthy while UDP demux has
/// stopped, then returns a contextual error for `StreamListenerManager`
/// async bind-failure / reconcile.
pub(crate) fn fail_dtls_listener_on_recv_loop_exit(
    started: &AtomicBool,
    join_result: Result<Result<(), anyhow::Error>, tokio::task::JoinError>,
) -> anyhow::Error {
    let err = classify_dtls_recv_loop_exit(join_result);
    error!(
        error = %err,
        "DTLS server recv loop exited unexpectedly; failing listener"
    );
    started.store(false, Ordering::Release);
    err
}

/// Supervise the DTLS recv-loop task against operator/global shutdown.
///
/// Production wires the same classification beside `server.accept()` in
/// [`start_dtls_frontend_listener`]. This seam lets external tests drive
/// panic/error/shutdown classification with synthetic tasks without a
/// production panic or socket fault injector.
pub(crate) async fn supervise_dtls_recv_loop_task(
    mut server_task: tokio::task::JoinHandle<Result<(), anyhow::Error>>,
    mut shutdown_rx: watch::Receiver<bool>,
    mut global_shutdown_rx: Option<watch::Receiver<bool>>,
    started: Arc<AtomicBool>,
    on_shutdown: impl FnOnce(),
) -> Result<(), anyhow::Error> {
    tokio::select! {
        join_result = &mut server_task => {
            Err(fail_dtls_listener_on_recv_loop_exit(&started, join_result))
        }
        _ = shutdown_rx.changed() => {
            on_shutdown();
            let _ = server_task.await;
            Ok(())
        }
        _ = async {
            match global_shutdown_rx.as_mut() {
                Some(rx) => {
                    let _ = rx.changed().await;
                }
                None => std::future::pending::<()>().await,
            }
        } => {
            on_shutdown();
            let _ = server_task.await;
            Ok(())
        }
    }
}

/// The targets of one DTLS listener's established sessions, for its periodic
/// check. A session is added when its relay starts, and removed when it ends.
#[derive(Default)]
struct DtlsSessionTargets {
    /// Locked for one insertion and one removal per session, and by the check.
    /// Never for a datagram.
    sessions: std::sync::Mutex<HashMap<u64, WatchedDtlsSession>>,
    next_id: AtomicU64,
}

struct WatchedDtlsSession {
    target: SessionTarget,
    end: tokio::sync::oneshot::Sender<SessionTargetEnd>,
}

/// One session's entry in [`DtlsSessionTargets`], removed on drop.
struct DtlsSessionTargetWatch {
    targets: Arc<DtlsSessionTargets>,
    id: u64,
    /// Resolves when the session must end with its target.
    ended: tokio::sync::oneshot::Receiver<SessionTargetEnd>,
}

impl DtlsSessionTargets {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<u64, WatchedDtlsSession>> {
        self.sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn watch(this: &Arc<Self>, target: SessionTarget) -> DtlsSessionTargetWatch {
        let (end, ended) = tokio::sync::oneshot::channel();
        let id = this.next_id.fetch_add(1, Ordering::Relaxed);
        this.lock().insert(id, WatchedDtlsSession { target, end });
        DtlsSessionTargetWatch {
            targets: Arc::clone(this),
            id,
            ended,
        }
    }

    /// Tell every session whose target is no longer in its route's pool to end.
    fn check(&self, current: &RequestEpoch, now: Instant) {
        let mut lookups = TargetLookups::new(current);
        let mut sessions = self.lock();
        let ended: Vec<(u64, SessionTargetEnd)> = sessions
            .iter_mut()
            .filter_map(|(id, session)| Some((*id, session.target.check(&mut lookups, now)?)))
            .collect();
        for (id, end) in ended {
            if let Some(session) = sessions.remove(&id) {
                // A session that is ending by itself no longer listens.
                let _ = session.end.send(end);
            }
        }
    }
}

impl Drop for DtlsSessionTargetWatch {
    fn drop(&mut self) {
        self.targets.lock().remove(&self.id);
    }
}

/// A DTLS session that ended with its target.
///
/// Typed so that the disconnect summary reports a gateway decision, not a fault
/// of either peer.
#[derive(Debug)]
struct DtlsSessionTargetGone(SessionTargetEnd);

impl std::fmt::Display for DtlsSessionTargetGone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the route no longer uses the session's target ({})",
            self.0.as_str()
        )
    }
}

impl std::error::Error for DtlsSessionTargetGone {}

/// Start a DTLS frontend listener that accepts encrypted client connections.
///
/// Uses `DtlsServer` from the `dtls` module which demultiplexes incoming UDP
/// datagrams by source address and manages per-client DTLS 1.2/1.3 sessions.
/// Each accepted client (post-handshake) is handled in its own spawned task,
/// including epoch lookup and the full `on_stream_connect` admission chain so
/// a slow stream-connect plugin cannot stall the shared accept loop.
#[allow(clippy::too_many_arguments)]
async fn start_dtls_frontend_listener(
    port: u16,
    bind_addr: IpAddr,
    proxy_id: String,
    // Namespace owning `proxy_id`, carried from the listener's exact identity.
    proxy_namespace: String,
    dns_cache: DnsCache,
    request_epoch: Arc<RequestEpochStore>,
    health_checker: Arc<HealthChecker>,
    shutdown: watch::Receiver<bool>,
    global_shutdown: Option<watch::Receiver<bool>>,
    metrics: Arc<UdpProxyMetrics>,
    dtls_config: crate::dtls::FrontendDtlsConfig,
    dtls_server_tx: Option<tokio::sync::oneshot::Sender<Arc<crate::dtls::DtlsServer>>>,
    tls_no_verify: bool,
    tls_ca_bundle_path: Option<String>,
    max_sessions: usize,
    frontend_tls_handshake_timeout_seconds: u64,
    circuit_breaker_cache: Arc<CircuitBreakerCache>,
    crls: crate::tls::CrlList,
    started: Arc<AtomicBool>,
    overload: Arc<crate::overload::OverloadState>,
    backend_dtls_config_cache: BackendDtlsConfigCache,
    node_waypoint_udp_source_scoping: Option<
        crate::proxy::node_waypoint_udp_identity::NodeWaypointUdpSourceScoping,
    >,
    node_waypoint_udp_owner: bool,
    datagram_client_address: Option<Arc<DatagramClientAddressGate>>,
    mesh_outbound_enforcement:
        crate::modes::mesh::outbound_enforcement::SharedMeshOutboundEnforcement,
    cleanup_interval_seconds: u64,
    // This listener's claim in the in-process UDP port ledger (issue #5843),
    // armed once the DTLS server's socket is bound.
    udp_port_hold: Option<UdpPortHold>,
) -> Result<(), anyhow::Error> {
    let addr = SocketAddr::new(bind_addr, port);
    let admission_overload = overload.clone();
    let dtls_source_admission = node_waypoint_udp_source_scoping.clone().map(|scoping| {
        let admission_proxy_id = proxy_id.clone();
        Arc::new(move |peer_addr: SocketAddr, ingress_ifindex: Option<u32>| {
            match scoping.resolve(ingress_ifindex, peer_addr.ip()) {
                Ok(_) => true,
                Err(refusal) => {
                    scoping.index.warn_refusal(
                        &admission_proxy_id,
                        &udp_session_client_ip(peer_addr),
                        refusal,
                    );
                    false
                }
            }
        }) as Arc<crate::dtls::DtlsNewSessionAuthorizer>
    });
    let dtls_limits = crate::dtls::DtlsServerLimits {
        max_sessions: Some(max_sessions),
        handshake_timeout: (frontend_tls_handshake_timeout_seconds > 0)
            .then_some(Duration::from_secs(frontend_tls_handshake_timeout_seconds)),
        // Pre-allocation admission: refused before the server allocates any
        // association state. Covers critical overload AND the #3726 stale
        // last-known-good configuration fence, so a DP that can no longer be
        // told this listener or its policy was revoked stops admitting new
        // DTLS associations while established sessions drain.
        allow_new_session: Some(Arc::new(move || {
            !refuse_new_udp_source(&admission_overload)
        })),
        // A marked NodeWaypoint socket may not emit even the first handshake
        // flight until the ClientHello's kernel-observed source has been
        // attributed to an enrolled workload. Ordinary DTLS listeners leave
        // this gate off.
        authorize_new_session: dtls_source_admission,
        active_session_mirror: Some(metrics.dtls_demux_sessions.clone()),
        // NodeWaypoint DTLS sessions are attributed to a source workload by the
        // kernel-reported ingress interface of their ClientHello (issue #3286),
        // so the demux must capture it. Off for every other listener.
        capture_ingress_ifindex: node_waypoint_udp_source_scoping.is_some(),
        // The `DtlsServer` owns the socket every encrypted record leaves from,
        // so the NodeWaypoint inbound auth mark has to be applied there rather
        // than here: the pod-veth tc guard drops UDP toward an enrolled pod IP
        // unless it carries the mark, which would otherwise strand every
        // ServerHello and every application reply. `from_socket_with_limits` applies
        // it before the socket is used and fails the listener if it cannot,
        // so this is a startup precondition, not an optimization. Off for
        // every other DTLS listener.
        socket_mark: node_waypoint_udp_source_scoping
            .as_ref()
            .map(|_| crate::ebpf::NODE_WAYPOINT_INBOUND_AUTH_MARK),
        // Service-path steering delivers the datagram with the Service
        // ClusterIP still in its IP header, and each session sources every
        // encrypted record from exactly that pinned address. The ClusterIP is
        // not configured on this node, so the socket has to be transparent or
        // the kernel refuses the source. Applied before the server object
        // exists, like the mark; off for every other DTLS listener.
        transparent_reply_source: node_waypoint_udp_source_scoping.is_some(),
        // Envelope validation happens inside the demux loop, ahead of any
        // per-peer allocation, so an unauthenticated datagram never reserves a
        // session slot.
        datagram_client_address,
        datagram_client_address_drops: Some(Arc::clone(&metrics.client_address_metadata_drops)),
        // Refusal diagnostics on the demux path name the same listener the
        // plain-UDP path's do. Built once here, never per datagram.
        datagram_client_address_listener: Some((Arc::from(proxy_id.as_str()), port)),
        // Owner-scoped client-trust retirement domain (issues #3857, #3858).
        // Only an operator-owned `FERRUM_DTLS_*` listener joins the
        // `FrontendDtls` domain, because that is the only domain whose
        // material `publish_frontend_dtls_generation` swaps onto this server.
        // A generated NodeWaypoint listener's posture is published by the mesh
        // slice, which `swap_active_dtls_frontend_config` deliberately skips,
        // so its sessions must not be retirable by an unrelated operator CRL
        // or client-CA edit.
        // Listener OWNERSHIP, not the mesh-wide source-scoping option: the
        // latter is built once per manager and handed to every UDP listener
        // spawn, so an operator `FERRUM_DTLS_*` listener running alongside
        // NodeWaypoint would otherwise leave the operator domain and survive
        // the CRL edit meant to retire it.
        client_trust_scope: crate::dtls::dtls_client_trust_scope_for_owner(node_waypoint_udp_owner),
        // Per-effective-source-IP bound on the PRE-HANDSHAKE demux table
        // (`FERRUM_UDP_MAX_SESSIONS_PER_IP`, issue #4544). `max_sessions` above
        // is listener-wide, so without this one source address can fill the
        // demux table with unauthenticated ClientHellos and deny DTLS service
        // to every other client. The accept path below reserves the session
        // slot from the SAME gateway-wide counter map, and the demux releases
        // its pre-handshake slot at accept handoff, so TCP, plain UDP and DTLS
        // share one accounting and one configuration surface without charging
        // an established DTLS session twice.
        per_source_ip_admission: metrics.per_ip_admission.clone(),
    };
    let Some(socket) = bind_frontend_udp_socket(
        addr,
        udp_port_hold.as_ref(),
        &shutdown,
        global_shutdown.as_ref(),
    )
    .await
    .map_err(|e| anyhow::anyhow!("Failed to bind DTLS server on {}: {}", addr, e))?
    else {
        return Ok(());
    };
    let mut server =
        crate::dtls::DtlsServer::from_socket_with_limits(socket, dtls_config, dtls_limits)?;
    if let Some(hold) = udp_port_hold {
        hold.arm();
        server.attach_udp_port_hold(hold);
    }
    let server = Arc::new(server);
    // Publish the live DTLS server handle so StreamListenerManager can apply
    // the matching owner's generation (`publish_frontend_dtls_generation` or
    // `publish_mesh_node_waypoint_dtls_generation`) via `swap_frontend_config`
    // on the same instance the recv loop is using.
    // Send-failure is benign: the receiver may have been dropped or the
    // manager may have moved on without wanting the handle.
    if let Some(tx) = dtls_server_tx {
        let _ = tx.send(server.clone());
    }
    ensure_coarse_timer_started();
    started.store(true, Ordering::Release);
    info!(proxy_id = %proxy_id, "DTLS frontend listener started on {}", addr);

    // Spawn the server's recv loop in a background task. The accept select
    // below supervises this handle (issue #3215): an unexpected exit must
    // fail the listener promptly rather than leaving `accept()` blocked with
    // `started` still true while no task reads UDP.
    let server_runner = server.clone();
    let mut server_task = tokio::spawn(async move { server_runner.run().await });

    let mut shutdown_rx = shutdown;
    // Optional gateway-wide shutdown — fires on SIGTERM/SIGINT regardless of
    // per-listener config-driven removal. Watch BOTH so the DTLS accept loop
    // exits promptly during graceful drain.
    let mut global_shutdown_rx = global_shutdown;

    // A DTLS session is its own task, with its own idle watchdog, so this
    // listener has no session map to clean up. Its periodic check is only for
    // the sessions' targets.
    let session_targets = Arc::new(DtlsSessionTargets::default());
    let mut target_check =
        tokio::time::interval(Duration::from_secs(cleanup_interval_seconds.max(1)));
    target_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = target_check.tick() => {
                session_targets.check(&request_epoch.load(), Instant::now());
            }
            result = server.accept() => {
                let (client_conn, client_addr) = match result {
                    Ok(r) => r,
                    Err(e) => {
                        warn!(proxy_id = %proxy_id, "DTLS accept error: {}", e);
                        continue;
                    }
                };

                // Post-accept admission: `allow_new_session` is a soft
                // pre-allocation gate, so re-check the same predicate here —
                // critical overload or a stale applied configuration (#3726) —
                // and close any association that raced past it. Neither race
                // path may admit new work behind revoked policy.
                if refuse_new_udp_source(&overload) {
                    client_conn.close().await;
                    continue;
                }

                // Atomically reserve a session slot against BOTH the
                // listener-wide `FERRUM_UDP_MAX_SESSIONS` bound and the
                // per-effective-source-IP `FERRUM_UDP_MAX_SESSIONS_PER_IP`
                // bound (issue #4544) — the same admission point plain UDP
                // uses. Epoch lookup and the full `on_stream_connect` admission
                // chain run inside the per-client task below (TCP accept-loop
                // isolation parity) so a slow or hung stream-connect plugin
                // cannot stall `server.accept()`.
                //
                // The reservation is MOVED into that task and released by its
                // `Drop` on every exit path, so no exit needs its own
                // decrement. `forwarded_client_addr` is the authenticated
                // forwarded client the DTLS driver already accepted; the socket
                // peer otherwise. No envelope is re-parsed here.
                let admission_identity = DatagramClientIdentity {
                    socket_peer: client_addr,
                    forwarded: client_conn.forwarded_client_addr,
                };
                let admission_client_ip =
                    udp_session_client_ip(admission_identity.resolved());
                let reservation = match reserve_udp_session_slot(
                    &metrics,
                    max_sessions,
                    &admission_client_ip,
                    &proxy_id,
                    port,
                ) {
                    Ok(reservation) => reservation,
                    Err(e) => {
                        // Sampled: the refusal rate is the client's
                        // connection rate (GHSA-wfg6-vhp9-hj45); the
                        // per-source refusal is also counted by
                        // `record_udp_per_ip_rejection`.
                        crate::warn_sampled!(
                            proxy_id = %proxy_id,
                            "Rejecting DTLS connection: {}",
                            e
                        );
                        client_conn.close().await;
                        continue;
                    }
                };

                // Spawn per-client handler. Epoch lookup + stream-connect
                // admission run inside the task (main's accept-loop isolation);
                // plugin-cache lookups use the namespace-qualified proxy key.
                let handler_proxy_id = proxy_id.clone();
                let handler_proxy_namespace = proxy_namespace.clone();
                let handler_request_epoch = Arc::clone(&request_epoch);
                let handler_health_checker = health_checker.clone();
                let handler_dns = dns_cache.clone();
                let handler_metrics = metrics.clone();
                let handler_cb_cache = circuit_breaker_cache.clone();
                let handler_crls = crls.clone();
                let handler_ca_bundle = tls_ca_bundle_path.clone();
                let handler_dtls_cache = backend_dtls_config_cache.clone();
                let handler_overload = overload.clone();
                let handler_mesh_outbound_enforcement =
                    Arc::clone(&mesh_outbound_enforcement);
                let handler_session_targets = Arc::clone(&session_targets);
                // NodeWaypoint per-datagram source attribution for this DTLS
                // session (issue #3286); `None` for every other listener.
                let handler_node_waypoint_source = node_waypoint_udp_source_scoping.clone();
                let mut handler_listener_stop =
                    UdpListenerStop::new(&shutdown_rx, global_shutdown_rx.as_ref());
                // Monotonic session start for duration_ms; wall clock is only
                // for human-readable connect/disconnect timestamps. Captured
                // at accept so admission wait is included in the summary.
                let connected_mono = Instant::now();
                let connected_at = crate::time_compat::UtcTimestamp::now();
                tokio::spawn(async move {
                    // Owns the listener-wide session slot AND the per-source-IP
                    // slot for the whole handler; `Drop` releases both on every
                    // exit path below (issue #4544).
                    let _session_slot = reservation;
                    let epoch = handler_request_epoch.load();
                    let Some(proxy) = epoch
                        .proxy_by_namespaced_id(&handler_proxy_namespace, &handler_proxy_id)
                        .filter(|proxy| proxy.effective_scheme().is_udp())
                    else {
                        client_conn.close().await;
                        warn!(
                            namespace = %handler_proxy_namespace,
                            proxy_id = %handler_proxy_id,
                            "DTLS listener proxy no longer exists as a UDP proxy in request epoch"
                        );
                        return;
                    };
                    // Extract the few fields needed for admission/logging
                    // without cloning the full Proxy (hot-path ownership).
                    let resolved_proxy_id = proxy.id.clone();
                    let proxy_name = proxy.name.clone();
                    let proxy_namespace = proxy.namespace.clone();
                    let backend_scheme = proxy.effective_scheme();
                    let plugins = epoch.plugin_cache.plugins_for_protocol(
                        &proxy_namespace,
                        &resolved_proxy_id,
                        ProxyProtocol::Udp,
                    );
                    let datagram_plugins: Arc<[Arc<dyn Plugin>]> = plugins
                        .iter()
                        .filter(|p| p.requires_udp_datagram_hooks())
                        .cloned()
                        .collect();
                    // Ends this DTLS session if the proxy's datagram-hook
                    // policy changes after admission (see the fence).
                    let datagram_policy_fence = Arc::new(UdpDatagramPolicyFence::new(
                        Arc::clone(&handler_request_epoch),
                        &epoch,
                        &proxy_namespace,
                        &resolved_proxy_id,
                        Arc::clone(&plugins),
                    ));
                    let consumer_index =
                        Arc::new(ConsumerIndex::from_inner(Arc::clone(&epoch.consumer_index)));
                    // `client_ip` (remote.ip) follows the authenticated
                    // forwarded client when the datagram client-address gate
                    // supplied one; `direct_client_ip` (source.ip) is always
                    // the socket peer. Without the gate both are the peer,
                    // which is the historical DTLS behavior.
                    let identity = DatagramClientIdentity {
                        socket_peer: client_addr,
                        forwarded: client_conn.forwarded_client_addr,
                    };
                    let client_ip = udp_session_client_ip(identity.resolved());
                    // The established session's frontend client-trust decision
                    // (issue #3857), carried out of the DTLS driver on the
                    // accepted connection. Everything this detached handler is
                    // about to do — the `on_stream_connect` chain, backend
                    // selection and setup, and both relay directions — is bound
                    // by it, because the driver's own fences stop only the
                    // driver. `None` for anonymous / static DTLS, which arms
                    // nothing and behaves exactly as before.
                    let client_trust = DtlsClientTrustFence::from_session(
                        client_conn.client_trust_session().cloned(),
                    );

                    // Run on_stream_connect plugins (with DTLS client cert if available)
                    let stream_client_ip = client_ip.to_string();
                    let stream_direct_client_ip =
                        udp_session_client_ip(identity.socket_peer).to_string();
                    let mut stream_ctx = StreamConnectionContext::new(
                        stream_client_ip,
                        stream_direct_client_ip,
                        resolved_proxy_id.clone(),
                        proxy_name.clone(),
                        port,
                        backend_scheme,
                        consumer_index,
                    );
                    stream_ctx.frontend_transport =
                        crate::plugins::StreamFrontendTransport::Dtls;
                    stream_ctx.proxy_namespace = proxy_namespace.clone();
                    stream_ctx.proxy_lifecycle_generation = epoch
                        .plugin_cache
                        .proxy_lifecycle_generation(&proxy_namespace, &resolved_proxy_id);
                    stream_ctx.tls_client_cert_der = client_conn.tls_client_cert_der.clone();
                    stream_ctx.tls_client_cert_chain_der =
                        client_conn.tls_client_cert_chain_der.clone();
                    stream_ctx.sni_hostname = client_conn.sni_hostname.clone();
                    // NodeWaypoint per-pod source scoping for DTLS (issue
                    // #3286). The session's source workload is resolved from the
                    // kernel-reported ingress interface of its ClientHello plus
                    // the node-agent-published source address, and its
                    // `PolicyScopeCache` + SPIFFE principal are stamped before
                    // the `on_stream_connect` chain so `mesh_authz` enforces
                    // namespace/selector-scoped policy for that exact pod. An
                    // unattributable session leaves the scope absent, which
                    // `mesh_authz` turns into a rejection while any scoped policy
                    // exists — never a mesh-wide fallback. `None` for every other
                    // topology and non-mesh DTLS proxy, whose behaviour is
                    // unchanged. See docs/mesh.md.
                    let mut handler_node_waypoint_session_source = None;
                    if let Some(scoping) = handler_node_waypoint_source.as_ref() {
                        let (policy_generation, resolution) = scoping
                            .resolve_observed(client_conn.ingress_ifindex, client_addr.ip());
                        match resolution {
                            Ok(resolved) => {
                                stream_ctx.node_waypoint_policy_scope = Some(resolved.scope);
                                stream_ctx.insert_metadata(
                                    "peer_spiffe_id".to_string(),
                                    resolved.binding.principal.as_str().to_string(),
                                );
                                handler_node_waypoint_session_source =
                                    Some(NodeWaypointUdpSessionSource {
                                        scoping: scoping.clone(),
                                        binding: Some(resolved.binding),
                                        ingress_ifindex: client_conn.ingress_ifindex,
                                        policy_generation: resolved.policy_generation,
                                        unresolved_refusal: None,
                                    });
                            }
                            Err(refusal) => {
                                scoping.index.warn_refusal(
                                    &resolved_proxy_id,
                                    &client_ip,
                                    refusal,
                                );
                                // Mesh-wide-only policy may deliberately admit
                                // this missing scope. Keep the miss state and
                                // exact policy generation so a later accepted
                                // scoped-policy slice terminates the session.
                                handler_node_waypoint_session_source =
                                    Some(NodeWaypointUdpSessionSource {
                                        scoping: scoping.clone(),
                                        binding: None,
                                        ingress_ifindex: client_conn.ingress_ifindex,
                                        policy_generation,
                                        unresolved_refusal: Some(refusal),
                                    });
                            }
                        }
                    }
                    let admission = tokio::select! {
                        biased;
                        // As for a plain UDP session, a listener that stops
                        // abandons the sessions it is opening.
                        () = handler_listener_stop.stopped() => {
                            stream_ctx.release_admission_permits();
                            client_conn.close().await;
                            return;
                        }
                        admission = run_dtls_stream_connect_plugins(
                            plugins.as_slice(),
                            &mut stream_ctx,
                            &client_trust,
                        ) => admission,
                    };
                    match admission {
                        DtlsStreamConnectOutcome::Admitted => {}
                        DtlsStreamConnectOutcome::Rejected => {
                            debug!(
                                proxy_id = %handler_proxy_id,
                                client = %udp_client_log_addr(client_addr),
                                "DTLS connection rejected by plugin"
                            );
                            client_conn.close().await;
                            // Same terminal contract as a plain-UDP plugin
                            // reject: one zero-byte, client-side summary
                            // carrying the chain's metadata (for example
                            // `ip_restriction.reason`). The session never
                            // reached accepted-session accounting, so
                            // `total_sessions` stays untouched.
                            let progress = dtls_plugin_rejection_progress(
                                Arc::clone(&plugins),
                                proxy_name.as_deref(),
                                backend_scheme,
                                format!("{}:{}", proxy.backend_host, proxy.backend_port),
                                &stream_ctx,
                            );
                            emit_dtls_plugin_rejection_summary(
                                progress,
                                DtlsPluginRejection {
                                    namespace: &proxy_namespace,
                                    proxy_id: &resolved_proxy_id,
                                    client_ip: client_ip.as_ref(),
                                    listen_port: port,
                                    connected_wall_at: connected_at,
                                    duration_ms: connected_mono.elapsed().as_secs_f64()
                                        * 1000.0,
                                },
                            )
                            .await;
                            return;
                        }
                        DtlsStreamConnectOutcome::TrustWithdrawn => {
                            // The chain already settled this session's
                            // admission lifecycle: every permit the completed
                            // hooks took is released, and the connection's
                            // fixed-cardinality fence counter is recorded once
                            // through the shared latch. What is left here is the
                            // transport and the reserved session slot. The
                            // session never reached the accepted-session
                            // accounting below, so `total_sessions` is not
                            // incremented and no disconnect summary is built
                            // (a plugin refusal at the same point emits one
                            // zero-byte setup-failure summary instead).
                            warn!(
                                proxy_id = %handler_proxy_id,
                                client = %udp_client_log_addr(client_addr),
                                "Refusing accepted DTLS session: frontend client-certificate trust was withdrawn"
                            );
                            client_conn.close().await;
                            return;
                        }
                    }

                    handler_metrics.total_sessions.fetch_add(1, Ordering::Relaxed);

                    debug!(
                        proxy_id = %handler_proxy_id,
                        client = %udp_client_log_addr(client_addr),
                        "DTLS frontend connection accepted"
                    );

                    // Acquire the OverloadState connection guard for the accepted
                    // (post-handshake, post-admission) DTLS session. Pre-handshake
                    // demux peers are tracked separately in
                    // `metrics.dtls_demux_sessions` and via the
                    // `allow_new_session` callback; we intentionally only
                    // contribute to `OverloadState.active_connections` after the
                    // handshake completed and plugin checks passed, so the global
                    // counter reflects committed sessions (parity with TCP/H3).
                    // Drop at task exit decrements regardless of exit path.
                    let _overload_guard =
                        crate::overload::ConnectionGuard::new(&handler_overload);

                    let handler_has_plugins = !plugins.is_empty();
                    let (handler_consumer_username, handler_principal_origin) =
                        if handler_has_plugins {
                            stream_ctx.summary_identity()
                        } else {
                            (None, None)
                        };
                    let handler_auth_method = stream_ctx.auth_method;
                    let handler_proxy_lifecycle_generation = stream_ctx.proxy_lifecycle_generation;
                    // Preserve the accepted connection's SNI across the session
                    // so disconnect summaries match `on_stream_connect`.
                    let handler_sni_hostname = stream_ctx.sni_hostname.clone();
                    // Opaque connect-time execution-trigger outcomes, carried to
                    // the disconnect summary so a skipped instance stays skipped.
                    let handler_trigger_decisions = stream_ctx.plugin_trigger_decisions();
                    // Bind this DTLS flow's datagram hooks to the same
                    // decisions, once, before any datagram hook runs. Every
                    // later datagram traverses the filtered list with no
                    // predicate re-evaluation (issue #3734).
                    let datagram_plugins = crate::plugins::admitted_datagram_plugins(
                        &datagram_plugins,
                        &handler_trigger_decisions,
                    );
                    let (handler_metadata, handler_correlation_ids) = if handler_has_plugins {
                        stream_ctx.take_metadata_with_correlation_ids()
                    } else {
                        Default::default()
                    };

                    // Authorization lifetime for the admitted DTLS session
                    // (issue #3816). `on_stream_connect` ran once at admission
                    // and is never repeated, so the session would otherwise
                    // outlive the certificate that admitted it. Earliest of the
                    // accepted credential's own deadline and the finite
                    // authenticated-stream maximum, anchored here and never
                    // refreshed by relayed datagrams. `None` for an
                    // unauthenticated session.
                    let handler_auth_max_lifetime =
                        crate::proxy::auth_lifetime::authenticated_stream_max_lifetime_seconds();
                    let handler_auth_deadline =
                        crate::proxy::auth_lifetime::effective_stream_auth_deadline(
                            stream_ctx.is_authenticated(),
                            stream_ctx.credential_deadline_at(),
                            tokio::time::Instant::now(),
                            handler_auth_max_lifetime,
                        );

                    let result = handle_dtls_client(
                        client_conn,
                        identity,
                        &resolved_proxy_id,
                        &proxy_namespace,
                        &epoch,
                        &handler_health_checker,
                        &handler_dns,
                        &handler_metrics,
                        tls_no_verify,
                        handler_ca_bundle.as_deref(),
                        &handler_cb_cache,
                        &datagram_plugins,
                        datagram_policy_fence,
                        proxy_name.as_deref(),
                        port,
                        &handler_crls,
                        &handler_dtls_cache,
                        handler_node_waypoint_session_source,
                        handler_auth_deadline,
                        &client_trust,
                        &handler_mesh_outbound_enforcement,
                        &handler_session_targets,
                        handler_listener_stop,
                    )
                    .await;
                    let (err_msg, error_class, disconnect_cause, disconnect_direction) =
                        match &result.outcome {
                            Ok(()) => (
                                None,
                                None,
                                Some(crate::plugins::DisconnectCause::GracefulShutdown),
                                None,
                            ),
                            Err(e) => {
                                debug!(
                                    proxy_id = %resolved_proxy_id,
                                    client = %udp_client_log_addr(client_addr),
                                    "DTLS client session ended: {}",
                                    e
                                );
                                if e.downcast_ref::<DtlsSessionTargetGone>().is_some() {
                                    // Neither peer failed, so there is no error
                                    // to report. The reason is in the metadata.
                                    (
                                        None,
                                        None,
                                        Some(crate::plugins::DisconnectCause::GatewayPolicy),
                                        None,
                                    )
                                } else if crate::retry::error_is_tls_close_without_notify(
                                    e.as_ref(),
                                ) {
                                    // Same userspace-rustls teardown as TCP:
                                    // a missing `close_notify` is not a TLS
                                    // handshake failure.
                                    (
                                        None,
                                        None,
                                        Some(
                                            crate::plugins::DisconnectCause::GracefulShutdown,
                                        ),
                                        None,
                                    )
                                } else {
                                    let error_message = e.to_string();
                                    let err_class = dtls_error_class(e);
                                    let cause = dtls_disconnect_cause(e, &err_class);
                                    let direction =
                                        dtls_disconnect_direction(e, &err_class);
                                    (
                                        Some(error_message),
                                        Some(err_class),
                                        Some(cause),
                                        Some(direction),
                                    )
                                }
                            }
                        };

                    if !plugins.is_empty() || error_class.is_some() {
                        let duration_ms = connected_mono.elapsed().as_millis() as f64;
                        let disconnected_at = crate::time_compat::UtcTimestamp::now();
                        // Merge per-datagram WAF metadata recorded during
                        // forwarding with any on_stream_connect metadata so DTLS
                        // hits ride the transaction summary by default.
                        let mut merged_metadata = handler_metadata;
                        merged_metadata.extend(result.metadata);
                        let summary = build_dtls_stream_summary(DtlsDisconnectContext {
                            namespace: &proxy_namespace,
                            proxy_id: &resolved_proxy_id,
                            proxy_name: proxy_name.as_deref(),
                            proxy_lifecycle_generation: handler_proxy_lifecycle_generation,
                            resolved_client: identity.resolved(),
                            consumer_username: handler_consumer_username.clone(),
                            principal_origin: handler_principal_origin,
                            auth_method: handler_auth_method,
                            backend_target: &result.backend.backend_target,
                            backend_resolved_ip: result.backend.backend_resolved_ip.as_deref(),
                            backend_scheme,
                            listen_port: port,
                            connected_at,
                            disconnected_at,
                            duration_ms,
                            bytes_sent: result.bytes_sent,
                            bytes_received: result.bytes_received,
                            connection_error: err_msg,
                            error_class,
                            disconnect_direction,
                            disconnect_cause,
                            sni_hostname: handler_sni_hostname.clone(),
                            metadata: &merged_metadata,
                            correlation_ids: &handler_correlation_ids,
                            plugin_trigger_decisions: handler_trigger_decisions,
                        });
                        crate::runtime_metrics::global_ref().record_stream_transaction(&summary);

                        // Fire on_stream_disconnect plugins
                        if !plugins.is_empty() {
                            for plugin in plugins.iter() {
                                plugin.on_stream_disconnect(&summary).await;
                            }
                        }
                    }
                });
            }
            join_result = &mut server_task => {
                // Recv loop terminated while accept was still live. Close so
                // any lingering accept waiters / sessions stop, clear started,
                // and return Err for StreamListenerManager reconcile.
                let err = fail_dtls_listener_on_recv_loop_exit(&started, join_result);
                server.close().await;
                return Err(err);
            }
            _ = shutdown_rx.changed() => {
                info!(proxy_id = %proxy_id, "DTLS frontend listener shutting down on port {}", port);
                server.close().await;
                let _ = server_task.await;
                return Ok(());
            }
            _ = async {
                match global_shutdown_rx.as_mut() {
                    Some(rx) => { let _ = rx.changed().await; }
                    None => std::future::pending::<()>().await,
                }
            } => {
                info!(proxy_id = %proxy_id, "DTLS frontend listener shutting down on port {} (global SIGTERM)", port);
                server.close().await;
                let _ = server_task.await;
                return Ok(());
            }
        }
    }
}

/// Backend target info resolved during DTLS connection setup, available for logging
/// regardless of whether the connection succeeded or failed.
struct DtlsBackendInfo {
    /// The backend target hostname:port (e.g., "10.0.2.10:5353").
    backend_target: String,
    /// The DNS-resolved IP address, if resolution succeeded.
    backend_resolved_ip: Option<String>,
}

/// Result of a DTLS client handler: backend info (always present) plus the outcome.
struct DtlsHandlerResult {
    backend: DtlsBackendInfo,
    bytes_sent: u64,
    bytes_received: u64,
    /// Session metadata recorded by per-datagram hooks during forwarding (e.g.
    /// WAF `waf.*` signature hits), merged into the disconnect summary.
    metadata: crate::plugins::MetadataMap,
    outcome: Result<(), anyhow::Error>,
}

/// Handle a single DTLS frontend client connection.
///
/// Reads decrypted datagrams from the client via the DTLS connection and forwards
/// them to the backend (plain UDP or backend DTLS). Backend replies are forwarded
/// back through the client's DTLS connection.
///
/// Always returns a `DtlsHandlerResult` containing backend info (for logging)
/// and the connection outcome, so even failed connections log which backend was attempted.
#[allow(clippy::too_many_arguments)]
async fn handle_dtls_client(
    client_conn: crate::dtls::DtlsServerConn,
    identity: DatagramClientIdentity,
    proxy_id: &str,
    proxy_namespace: &str,
    epoch: &RequestEpoch,
    health_checker: &HealthChecker,
    dns_cache: &DnsCache,
    metrics: &Arc<UdpProxyMetrics>,
    tls_no_verify: bool,
    tls_ca_bundle_path: Option<&str>,
    circuit_breaker_cache: &CircuitBreakerCache,
    datagram_plugins: &Arc<[Arc<dyn Plugin>]>,
    datagram_policy_fence: Arc<UdpDatagramPolicyFence>,
    proxy_name: Option<&str>,
    listen_port: u16,
    crls: &crate::tls::CrlList,
    backend_dtls_config_cache: &BackendDtlsConfigCache,
    node_waypoint_source: Option<NodeWaypointUdpSessionSource>,
    auth_deadline: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
    client_trust: &DtlsClientTrustFence,
    mesh_outbound_enforcement:
        &crate::modes::mesh::outbound_enforcement::SharedMeshOutboundEnforcement,
    session_targets: &Arc<DtlsSessionTargets>,
    listener_stop: UdpListenerStop,
) -> DtlsHandlerResult {
    let mut backend_info = DtlsBackendInfo {
        backend_target: String::new(),
        backend_resolved_ip: None,
    };
    let bytes_sent = Arc::new(AtomicU64::new(0));
    let bytes_received = Arc::new(AtomicU64::new(0));
    let response_budget_remaining = Arc::new(AtomicU64::new(0));
    // Shared sink for per-datagram WAF metadata recorded by the forwarding tasks
    // inside `handle_dtls_client_inner`; drained into the disconnect summary
    // below so DTLS hits are observable by default (parity with plain UDP/TCP).
    let datagram_metadata = Arc::new(std::sync::Mutex::new(crate::plugins::MetadataMap::default()));
    let outcome = handle_dtls_client_inner(
        client_conn,
        identity,
        proxy_id,
        proxy_namespace,
        epoch,
        health_checker,
        dns_cache,
        metrics,
        tls_no_verify,
        tls_ca_bundle_path,
        circuit_breaker_cache,
        &mut backend_info,
        Arc::clone(&bytes_sent),
        Arc::clone(&bytes_received),
        Arc::clone(&response_budget_remaining),
        Arc::clone(&datagram_metadata),
        datagram_plugins,
        datagram_policy_fence,
        proxy_name,
        listen_port,
        crls,
        backend_dtls_config_cache,
        node_waypoint_source,
        auth_deadline,
        client_trust,
        mesh_outbound_enforcement,
        session_targets,
        listener_stop,
    )
    .await;
    DtlsHandlerResult {
        backend: backend_info,
        bytes_sent: bytes_sent.load(Ordering::Relaxed),
        bytes_received: bytes_received.load(Ordering::Relaxed),
        metadata: datagram_metadata
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone(),
        outcome,
    }
}

/// Legacy DTLS error-message prefix.
///
/// Now produced by [`StreamSetupKind::BackendDtlsHandshake`] via
/// [`StreamSetupError`]; the constant remains as a public-API surface for
/// log consumers and integration tests. New construction sites MUST use the
/// typed error wrapper. See [`crate::proxy::stream_error`] for the rationale.
pub(crate) const STREAM_ERR_BACKEND_DTLS_HANDSHAKE_FAILED: &str = "Backend DTLS handshake failed";

/// Error class for a DTLS session failure.
///
/// Typed markers first: the idle watchdog and the authorization-lifetime
/// terminator are both explicit types, so neither is inferred from message
/// text. Everything else falls back to the shared boxed-error classifier.
pub(crate) fn dtls_error_class(error: &anyhow::Error) -> crate::retry::ErrorClass {
    if is_udp_dtls_idle_timeout(error) {
        return crate::retry::ErrorClass::ReadWriteTimeout;
    }
    if is_dtls_authorization_expired(error) {
        // The same class the typed setup-phase `AuthorizationExpired` kind maps
        // to, so a policy expiry never reads as a transport or backend fault.
        return crate::retry::ErrorClass::RequestError;
    }
    crate::retry::classify_boxed_error(error.as_ref())
}

/// Map a DTLS session failure to a `DisconnectCause`.
///
/// **Typed-kind first.** When the chain carries a [`StreamSetupError`] (the
/// canonical wrapper at every DTLS construction site that previously used the
/// `STREAM_ERR_BACKEND_DTLS_HANDSHAKE_FAILED` prefix), its
/// [`StreamSetupKind`] is the authoritative signal and the error class is
/// only used as a backup for non-setup failures (raw recv errors, generic
/// I/O timeouts).
///
/// Backend-facing classes (DNS, connect, port exhaustion, pool) map to
/// `BackendError` so DTLS `stream_disconnects` metrics don't collapse every
/// failure into `recv_error`. Generic decrypt errors remain client-side
/// (`RecvError`).
pub(crate) fn dtls_disconnect_cause(
    error: &anyhow::Error,
    class: &crate::retry::ErrorClass,
) -> crate::plugins::DisconnectCause {
    use crate::plugins::DisconnectCause;
    use crate::retry::ErrorClass;

    if is_udp_dtls_idle_timeout(error) {
        return DisconnectCause::IdleTimeout;
    }
    if error.is::<UdpSetupListenerStopped>() {
        return DisconnectCause::GracefulShutdown;
    }

    // A relay-phase authorization expiry is a gateway-policy decision about the
    // client's own credential, so it is attributed client-side exactly like the
    // setup-phase `StreamSetupKind::AuthorizationExpired` below, and never as a
    // backend fault.
    if is_dtls_authorization_expired(error) {
        return DisconnectCause::RecvError;
    }
    if is_dtls_backend_relay_failure(error) {
        return DisconnectCause::BackendError;
    }

    if let Some(setup_err) = find_stream_setup_error(error) {
        return setup_err.kind.disconnect_cause();
    }

    match class {
        ErrorClass::DnsLookupError
        | ErrorClass::ConnectionTimeout
        | ErrorClass::ConnectionRefused
        | ErrorClass::ConnectionReset
        | ErrorClass::ConnectionClosed
        | ErrorClass::PortExhaustion
        | ErrorClass::ConnectionPoolError
        | ErrorClass::ProtocolError => DisconnectCause::BackendError,
        ErrorClass::TlsError => {
            // Untyped TLS error in the chain — conservative default. Migrate
            // remaining sites to `StreamSetupError` to remove this fallback.
            DisconnectCause::RecvError
        }
        _ => DisconnectCause::RecvError,
    }
}

/// Direction attribution for DTLS session failures, mirroring
/// [`dtls_disconnect_cause`]. Used to populate
/// [`StreamTransactionSummary::disconnect_direction`] for UDP/DTLS sessions
/// — historically `None`, now derived from the typed kind (when present) or
/// inferred from the error class so operators can tell whether the client or
/// the backend tore down the session.
pub(crate) fn dtls_disconnect_direction(
    error: &anyhow::Error,
    class: &crate::retry::ErrorClass,
) -> Direction {
    use crate::retry::ErrorClass;
    if is_udp_dtls_idle_timeout(error) {
        return Direction::Unknown;
    }
    // Same client-side attribution as the setup-phase typed kind.
    if is_dtls_authorization_expired(error) {
        return Direction::ClientToBackend;
    }
    if is_dtls_backend_relay_failure(error) {
        return Direction::BackendToClient;
    }
    if let Some(setup_err) = find_stream_setup_error(error) {
        return setup_err.kind.direction();
    }
    match class {
        ErrorClass::DnsLookupError
        | ErrorClass::ConnectionTimeout
        | ErrorClass::ConnectionRefused
        | ErrorClass::ConnectionReset
        | ErrorClass::ConnectionClosed
        | ErrorClass::PortExhaustion
        | ErrorClass::ConnectionPoolError
        | ErrorClass::ProtocolError => Direction::BackendToClient,
        ErrorClass::ClientDisconnect
        | ErrorClass::RequestBodyTooLarge
        | ErrorClass::RequestHeaderTooLarge => Direction::ClientToBackend,
        _ => Direction::Unknown,
    }
}

async fn dtls_shared_idle_watchdog(
    last_activity_ms: Arc<AtomicU64>,
    idle_timeout: Duration,
) -> Result<(), anyhow::Error> {
    let idle_timeout_ms = idle_timeout.as_millis().min(u64::MAX as u128) as u64;
    let poll_ms = (idle_timeout_ms / 4).clamp(100, 1_000);
    let mut interval = tokio::time::interval(Duration::from_millis(poll_ms));
    loop {
        interval.tick().await;
        let now = coarse_epoch_millis();
        let last = last_activity_ms.load(Ordering::Relaxed);
        if udp_idle_expired(now, last, idle_timeout_ms) {
            return Err(UdpDtlsIdleTimeout.into());
        }
    }
}

/// Which of a DTLS session's two relay tasks (if either) resolved on its own
/// before the handler stopped waiting.
///
/// A `JoinHandle` panics if it is polled again after it has yielded its output,
/// so the winner of the `select!` must be excluded from the post-abort join.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DtlsRelayCompletion {
    /// The client → backend relay resolved.
    ClientToBackend,
    /// The backend → client relay resolved.
    BackendToClient,
    /// Neither relay resolved — the idle watchdog fired.
    Neither,
}

/// Abort both DTLS relay tasks and await the ones that had not already
/// resolved, so neither can still be executing once the caller returns.
///
/// `JoinHandle::abort` is a request: the task stops at its next await point, so
/// without this join a losing relay could forward one more datagram *after* the
/// handler reported the session terminated and released its scope pin and
/// session accounting. Awaiting an aborted handle resolves as soon as the task
/// observes the cancellation, and the relays are pure socket-await loops, so
/// this cannot outlive one in-flight datagram copy.
///
/// The already-resolved handle named by `finished` is deliberately not polled
/// again.
pub async fn abort_and_join_dtls_relays<T>(
    client_to_backend: &mut tokio::task::JoinHandle<T>,
    backend_to_client: &mut tokio::task::JoinHandle<T>,
    finished: DtlsRelayCompletion,
) {
    client_to_backend.abort();
    backend_to_client.abort();
    if finished != DtlsRelayCompletion::ClientToBackend {
        let _ = client_to_backend.await;
    }
    if finished != DtlsRelayCompletion::BackendToClient {
        let _ = backend_to_client.await;
    }
}

/// A DTLS session terminated because the authorization lifetime of the
/// credential that admitted it elapsed while the relay was running (issue
/// #3816).
///
/// Typed rather than a bare `anyhow!` so the disconnect cause, direction, and
/// error class are derived from the type instead of inferred from message text.
/// Its `Display` is a compiled-in literal: it names the contract, never the
/// credential, its subject, its provider, its expiry instant, or the client.
#[derive(Debug)]
pub(crate) struct DtlsAuthorizationExpired;

impl std::fmt::Display for DtlsAuthorizationExpired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("authenticated DTLS session terminated: authorization lifetime reached")
    }
}

impl std::error::Error for DtlsAuthorizationExpired {}

/// `true` when this DTLS session failure is the relay-phase authorization
/// expiry above. Health-neutral and client-side: it is a gateway-policy
/// decision about the client's own credential, not a backend fault.
pub(crate) fn is_dtls_authorization_expired(error: &anyhow::Error) -> bool {
    error.downcast_ref::<DtlsAuthorizationExpired>().is_some()
}

/// Settle a UDP/DTLS stream-session authorization expiry exactly once, in any
/// phase.
///
/// The shared latch records the fixed-cardinality `stream_udp` termination
/// counter for the FIRST caller only, and only that caller stamps the bounded
/// class into the session metadata map; the return value reports whether THIS
/// call owned the settlement. `handle_dtls_client` drains that map into
/// `DtlsHandlerResult::metadata`, which the accept loop merges into the
/// `StreamTransactionSummary` and delivers to `on_stream_disconnect`; the
/// plain-UDP session writes the same key straight into `UdpSession::metadata`,
/// which `build_udp_stream_summary` reads. Either way the setup phase and the
/// relay phase reach the summary through the ordinary lifecycle. Only the
/// bounded class string is published: no identity, certificate field, expiry
/// instant, provider detail, or client address.
pub(crate) fn settle_stream_udp_auth_expiry(
    termination: crate::proxy::auth_lifetime::StreamAuthTermination,
    latch: &crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
    session_metadata: &std::sync::Mutex<crate::plugins::MetadataMap>,
) -> bool {
    let won = latch.record_once(
        termination,
        crate::proxy::auth_lifetime::StreamAuthProtocolFamily::StreamUdp,
    );
    if won {
        session_metadata
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(
                crate::proxy::auth_lifetime::STREAM_AUTH_TERMINATION_METADATA_KEY.to_string(),
                termination.as_str().to_string(),
            );
    }
    won
}

/// DTLS-named alias retained for the DTLS relay/setup call sites and their
/// external coverage. The implementation is protocol-neutral because plain UDP
/// and DTLS share one `stream_udp` counter family and one metadata key.
pub(crate) fn settle_dtls_auth_expiry(
    termination: crate::proxy::auth_lifetime::StreamAuthTermination,
    latch: &crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
    session_metadata: &std::sync::Mutex<crate::plugins::MetadataMap>,
) {
    let _settled = settle_stream_udp_auth_expiry(termination, latch, session_metadata);
}

/// Fixed suffix identifying the plain-UDP session lifecycle in the typed
/// authorization setup error. Names the contract, never the credential.
pub(crate) const UDP_SESSION_SETUP_CONTEXT: &str = "(UDP session)";
/// Fixed suffix identifying the DTLS session lifecycle in the same error.
pub(crate) const DTLS_SESSION_SETUP_CONTEXT: &str = "(DTLS session)";

/// Fixed detail suffix for every accepted-DTLS client-trust fence.
///
/// It states only what is true at EVERY fence. A withdrawal can land after the
/// handler already forwarded datagrams under the decision that was still
/// standing, so "before any backend datagram" was not a claim this refusal
/// could make; what the fence guarantees is that nothing FURTHER is forwarded
/// on the retired session's behalf. Compiled-in and redacted: it names the
/// contract, never the certificate, its subject, its SANs, its serial, its
/// issuer, its key ID, its fingerprint, or the trust generation.
pub(crate) const DTLS_TRUST_WITHDRAWN_SETUP_DETAIL: &str =
    "(DTLS session) with no further backend datagram forwarded";

/// The typed, client-side, health-neutral refusal for an accepted DTLS session
/// whose frontend client-certificate trust decision was withdrawn (issue
/// #3857).
///
/// [`StreamSetupKind::ClientTrustWithdrawn`] is client-side, so
/// `dtls_disconnect_cause` reports `RecvError` / `ClientToBackend` and
/// `dtls_error_class` reports `RequestError`: withdrawing a trust root is the
/// operator's own local authorization decision, never evidence about the
/// upstream, so no circuit-breaker, passive-health, or load-balancer state
/// moves for it.
pub(crate) fn dtls_trust_withdrawn_error() -> anyhow::Error {
    StreamSetupError::new(
        StreamSetupKind::ClientTrustWithdrawn,
        DTLS_TRUST_WITHDRAWN_SETUP_DETAIL,
    )
    .into()
}

/// The registered frontend client-trust decision one ACCEPTED DTLS session was
/// admitted under, plus that session's once-only fence-settlement latch (issue
/// #3857).
///
/// The DTLS driver fences its own plaintext delivery, accept handoff, and
/// ciphertext sends, and then exits and closes its channels. That closure is
/// not a retirement fence for the detached handler the connection was already
/// delivered to: an awaited `on_stream_connect` hook, a DNS resolution, a
/// backend dial, a backend DTLS handshake, or a parked per-datagram hook can
/// all be pending when the withdrawal lands, and each would otherwise resume
/// and commit backend work under a decision the operator has revoked. This
/// carries the same bound into the handler and both relay directions.
///
/// An anonymous / static DTLS session holds no withdrawable trust decision, so
/// its fence is UNARMED: every helper here takes an `Option` miss, arms no
/// retirement future, registers no waker, and reads no atomic.
#[derive(Clone)]
pub(crate) struct DtlsClientTrustFence {
    armed: Option<ArmedDtlsClientTrust>,
}

#[derive(Clone)]
struct ArmedDtlsClientTrust {
    session: crate::tls::ClientTrustSession,
    /// Shared by every fence observation on this connection — the admission
    /// chain, each setup stage, the pre-relay gate, and both relay directions —
    /// so the fixed-cardinality fence counter is recorded exactly once for the
    /// connection however many of them see the same withdrawal.
    settled: Arc<AtomicBool>,
}

/// A post-admission stage that a client-trust withdrawal ended. Carries no
/// certificate, trust material, or generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DtlsTrustWithdrawn;

impl DtlsClientTrustFence {
    /// Arm the fence from the accepted connection's registered session.
    /// `None` (anonymous / static DTLS) produces an unarmed fence.
    pub(crate) fn from_session(session: Option<crate::tls::ClientTrustSession>) -> Self {
        Self {
            armed: session.map(|session| ArmedDtlsClientTrust {
                session,
                settled: Arc::new(AtomicBool::new(false)),
            }),
        }
    }

    /// An unarmed fence, for plain UDP and for anonymous DTLS. Allocates
    /// nothing.
    pub(crate) fn unarmed() -> Self {
        Self { armed: None }
    }

    /// Whether this session carries a withdrawable trust decision at all.
    #[inline]
    pub(crate) fn is_armed(&self) -> bool {
        self.armed.is_some()
    }

    fn session(&self) -> Option<&crate::tls::ClientTrustSession> {
        self.armed.as_ref().map(|armed| &armed.session)
    }

    /// Whether the trust decision has already been withdrawn. One relaxed
    /// atomic read for an armed session; an `Option` miss otherwise.
    #[inline]
    pub(crate) fn is_retired(&self) -> bool {
        self.armed
            .as_ref()
            .is_some_and(|armed| armed.session.is_retired())
    }

    /// Resolves once the trust decision is withdrawn. An unarmed fence parks
    /// forever, so a `select!` arm built on it is never taken and registers no
    /// waker.
    pub(crate) async fn retired(&self) {
        match self.armed.as_ref() {
            Some(armed) => armed.session.retired().await,
            None => std::future::pending().await,
        }
    }

    /// Record the fixed-cardinality, scope-labelled fence counter once for this
    /// connection. Repeat observations of the same withdrawal are absorbed by
    /// the shared latch.
    pub(crate) fn record_fenced_once(&self) {
        if let Some(armed) = self.armed.as_ref()
            && !armed.settled.swap(true, Ordering::AcqRel)
        {
            armed.session.record_fenced();
        }
    }

    /// Record the fence once and return the typed, client-side, health-neutral
    /// refusal.
    pub(crate) fn settle_withdrawal(&self) -> anyhow::Error {
        self.record_fenced_once();
        dtls_trust_withdrawn_error()
    }
}

/// Race one awaited accepted-DTLS stage against the established session's
/// trust retirement (issue #3857).
///
/// An already-visible withdrawal never polls `stage`. One that becomes ready
/// together with `stage` wins the biased race, and DROPPING `stage` is what
/// guarantees a half-run hook, a half-completed dial, or a datagram commit is
/// abandoned rather than finished. An unarmed session awaits `stage` with no
/// select, no timer, and no retirement future at all.
pub(crate) async fn within_dtls_trust_fence<F>(
    trust: &DtlsClientTrustFence,
    stage: F,
) -> Result<F::Output, DtlsTrustWithdrawn>
where
    F: std::future::Future,
{
    if !trust.is_armed() {
        return Ok(stage.await);
    }
    if trust.is_retired() {
        return Err(DtlsTrustWithdrawn);
    }
    tokio::select! {
        biased;
        () = trust.retired() => Err(DtlsTrustWithdrawn),
        output = stage => Ok(output),
    }
}

/// How the accepted-DTLS `on_stream_connect` chain ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DtlsStreamConnectOutcome {
    /// Every hook ran and admitted the session.
    Admitted,
    /// A hook returned `PluginResult::Reject`.
    Rejected,
    /// The frontend client-certificate trust decision was withdrawn before the
    /// chain started, while a hook was pending, or as the last hook returned.
    TrustWithdrawn,
}

/// Run the accepted-DTLS `on_stream_connect` chain under the established
/// session's client-trust fence (issue #3857).
///
/// The DTLS driver hands this connection to a DETACHED handler through
/// `accept_tx`, and the very first thing that handler does is await arbitrary
/// plugin hooks. Without an interruptible chain, a withdrawal landing after the
/// accept left a retired session parked in a hook and then free to resolve a
/// backend, take a circuit-breaker slot, dial, and start relaying — the DTLS
/// analogue of the TCP+TLS chain gap.
///
/// Withdrawal-first ordering, checked before each hook is even constructed: an
/// already-retired session STARTS no hook; a withdrawal that becomes visible in
/// the same poll as a hook's completion is reported as the withdrawal; and the
/// in-flight hook future is dropped mid-poll, so no later hook and no backend
/// stage runs. An anonymous / static session arms nothing and runs the chain
/// exactly as before.
pub(crate) async fn run_dtls_stream_connect_plugins(
    plugins: &[Arc<dyn Plugin>],
    stream_ctx: &mut StreamConnectionContext,
    trust: &DtlsClientTrustFence,
) -> DtlsStreamConnectOutcome {
    for plugin in plugins {
        if trust.is_retired() {
            return settle_dtls_stream_connect_trust_withdrawal(stream_ctx, trust);
        }
        match within_dtls_trust_fence(trust, plugin.on_stream_connect(stream_ctx)).await {
            Err(DtlsTrustWithdrawn) => {
                return settle_dtls_stream_connect_trust_withdrawal(stream_ctx, trust);
            }
            Ok(PluginResult::Reject { .. }) => return DtlsStreamConnectOutcome::Rejected,
            Ok(_) => {}
        }
    }
    // A withdrawal that landed as the last hook returned is settled here rather
    // than handed on as an accepted admission: this is the last point at which
    // the chain still owns the session's lifecycle.
    if trust.is_retired() {
        return settle_dtls_stream_connect_trust_withdrawal(stream_ctx, trust);
    }
    DtlsStreamConnectOutcome::Admitted
}

/// Settle a client-trust withdrawal that ended the accepted-DTLS
/// `on_stream_connect` chain (issue #3857).
///
/// The interrupted hook future has already been dropped by the caller's race,
/// so no later hook and no backend work runs. Here the admission permits every
/// completed hook took are handed back — the bookkeeping the plugin-reject path
/// settles by dropping the context, run eagerly so a fence cannot hold a
/// concurrency slot while the caller tears the transport down — and the
/// connection's fixed-cardinality fence counter is recorded through the shared
/// latch, so this observation and every later one settle it once between them.
/// There is no mesh opened/closed TCP lifecycle on the DTLS path to finalize.
fn settle_dtls_stream_connect_trust_withdrawal(
    stream_ctx: &mut StreamConnectionContext,
    trust: &DtlsClientTrustFence,
) -> DtlsStreamConnectOutcome {
    stream_ctx.release_admission_permits();
    trust.record_fenced_once();
    DtlsStreamConnectOutcome::TrustWithdrawn
}

/// The typed, client-side, health-neutral error returned when authorization
/// elapsed during post-admission DTLS setup, before any backend or application
/// datagram was forwarded. Fixed redacted wording.
pub(crate) fn dtls_authorization_setup_error() -> anyhow::Error {
    StreamSetupError::new(
        StreamSetupKind::AuthorizationExpired,
        DTLS_SESSION_SETUP_CONTEXT,
    )
    .into()
}

/// The typed, client-side, health-neutral error returned when a plain-UDP
/// session's authorization lifetime elapsed — during post-admission setup
/// (before any backend datagram was sent) or on an established session's
/// client→backend forward.
///
/// `StreamSetupKind::AuthorizationExpired` is client-side, so
/// `is_client_or_policy_udp_setup_drop` logs it at `debug!` and no backend
/// health, circuit-breaker, or load-balancer state moves. Its wording is a
/// compiled-in literal that names the contract, never the credential, its
/// subject, its provider, its expiry instant, or the client address.
pub(crate) fn udp_authorization_expired_error() -> anyhow::Error {
    StreamSetupError::new(
        StreamSetupKind::AuthorizationExpired,
        UDP_SESSION_SETUP_CONTEXT,
    )
    .into()
}

/// Fixed `StreamTransactionSummary::connection_error` for a plain-UDP session
/// the authorization contract terminated. A compiled-in literal, redacted the
/// same way [`DtlsAuthorizationExpired`]'s `Display` is.
pub(crate) const UDP_AUTHORIZATION_EXPIRED_MESSAGE: &str =
    "authenticated UDP session terminated: authorization lifetime reached";

/// Disconnect attribution for a plain-UDP session ended by the authorization
/// contract.
///
/// Client-side and backend-health-neutral by construction, matching
/// [`dtls_error_class`] / [`dtls_disconnect_cause`] / [`dtls_disconnect_direction`]
/// for the DTLS equivalent: this is a gateway policy decision about the
/// CLIENT's own credential, so `stream_disconnects` must not read it as a
/// backend outage and no upstream is scored for it.
pub(crate) fn udp_authorization_disconnect_classification() -> (
    String,
    crate::retry::ErrorClass,
    crate::plugins::DisconnectCause,
    Direction,
) {
    (
        UDP_AUTHORIZATION_EXPIRED_MESSAGE.to_string(),
        crate::retry::ErrorClass::RequestError,
        crate::plugins::DisconnectCause::RecvError,
        Direction::ClientToBackend,
    )
}

/// Settled disconnect attribution for a UDP session teardown:
/// `(message, error class, cause, direction)`.
type UdpDisconnectError = (
    String,
    crate::retry::ErrorClass,
    crate::plugins::DisconnectCause,
    Direction,
);

/// The disconnect-summary fields a reply-task exit settles:
/// `(connection_error, error_class, disconnect_cause, disconnect_direction)`.
type UdpReplyExitSummaryFields = (
    Option<String>,
    Option<crate::retry::ErrorClass>,
    Option<crate::plugins::DisconnectCause>,
    Option<Direction>,
);

/// Authorization attribution for a backend reply task's exit.
///
/// Taken from the session's own settlement LATCH rather than from which select
/// arm broke the loop (issue #3816): the client→backend direction and the
/// hook-ingress worker can both observe the expiry first and then wake the
/// reply task through the ordinary stop signal, which is indistinguishable
/// from an idle-cleanup stop at that point. The latch IS the record of the
/// decision, so the summary reports it whichever direction saw it. A genuine
/// backend or client-write failure that already broke the loop keeps its own
/// attribution — that failure really is what ended the session.
fn attribute_udp_reply_task_exit(
    session: &UdpSession,
    disconnect_error: Option<UdpDisconnectError>,
) -> Option<UdpDisconnectError> {
    if disconnect_error.is_none() && session.observed_authorization_termination().is_some() {
        return Some(udp_authorization_disconnect_classification());
    }
    disconnect_error
}

/// The backend reply task's exit teardown, after its DTLS close: mark this
/// generation expired, close its hook ingress, remove ONLY this generation
/// from the session map, and release its guards and the active-session gauge
/// exactly once. Returns the disconnect-summary fields when this call owned
/// the removal, `None` when the idle cleanup (or a newer generation's
/// teardown) already did. Shared by production and
/// [`UdpAuthorizationSessionProbe`] so the probe cannot drift from it.
fn settle_udp_reply_task_exit(
    sessions: &SessionMap,
    session_key: &UdpSessionKey,
    session: &Arc<UdpSession>,
    metrics: &UdpProxyMetrics,
    disconnect_error: Option<UdpDisconnectError>,
) -> Option<UdpReplyExitSummaryFields> {
    // Mark expired BEFORE removal so the recv-loop's `last_client`
    // fast-path cache (which checks only this flag) stops forwarding
    // through the dead session and re-creates one. The flag is on THIS
    // generation's Arc, so a newer session re-created at the same client
    // address is unaffected.
    session
        .expired
        .store(true, std::sync::atomic::Ordering::Release);
    session.close_hook_ingress();
    // Only decrement active_sessions if we actually removed THIS session
    // (the cleanup task may have already removed and decremented it, or a
    // newer session may have been re-created at the same client address —
    // identity-aware removal must not evict that newer generation).
    sessions.remove_if(session_key, |_, v| Arc::ptr_eq(v, session))?;
    session.release_session_guards();
    metrics.active_sessions.fetch_sub(1, Ordering::Relaxed);
    metrics.note_session_evicted();
    Some(match disconnect_error {
        Some((message, error_class, cause, direction)) => (
            Some(message),
            Some(error_class),
            Some(cause),
            Some(direction),
        ),
        None => (
            None,
            None,
            Some(crate::plugins::DisconnectCause::GracefulShutdown),
            None,
        ),
    })
}

/// Identity-aware cleanup removal shared by the cleanup task and
/// [`UdpAuthorizationSessionProbe`]: removes ONLY `expected` (a session
/// re-created at the same client address after the scan is a newer, still-live
/// generation) and marks it expired before any reference is released, so the
/// recv-loop's `last_client` fast path notices it must re-create.
fn remove_idle_udp_session(
    sessions: &SessionMap,
    session_key: &UdpSessionKey,
    expected: &Arc<UdpSession>,
) -> Option<Arc<UdpSession>> {
    let (_, session) = sessions.remove_if(session_key, |_, v| Arc::ptr_eq(v, expected))?;
    session
        .expired
        .store(true, std::sync::atomic::Ordering::Release);
    Some(session)
}

/// The rest of a cleanup removal: stop the backend reply task even when no
/// backend datagram arrives to wake `recv()`
/// (`notify_one` stores a permit, so the wakeup cannot be lost if the task has
/// not registered yet), close hook ingress, and release the session's guards
/// and the active-session gauge.
fn release_idle_udp_session(session: &UdpSession, metrics: &UdpProxyMetrics) {
    signal_udp_reply_task_stop(&session.stop_reply_task, session.stop_notify.as_ref());
    session.close_hook_ingress();
    session.release_session_guards();
    metrics.active_sessions.fetch_sub(1, Ordering::Relaxed);
    metrics.note_session_evicted();
}

/// Outcome of one authorization-bounded backend-reply receive.
#[derive(Debug)]
pub(crate) enum UdpReplyRecvOutcome<T> {
    /// A backend datagram (or a backend receive error) arrived first.
    Received(T),
    /// Per-session stop, listener shutdown, or global shutdown won.
    Stopped,
    /// The admitted session's authorization lifetime elapsed.
    AuthorizationExpired(crate::proxy::auth_lifetime::StreamAuthTermination),
}

/// Outcome of one backend→client datagram after the awaitable hook chain is
/// raced against the admitted absolute authorization plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UdpReplyDatagramCommit {
    /// The datagram may be sent or enqueued for the client.
    Commit,
    /// A plugin dropped it while the session was still authorized; continue
    /// receiving.
    Drop,
    /// The absolute plan elapsed while a hook was pending, or was already
    /// elapsed before the chain was polled. The still-pending hook future is
    /// dropped. The datagram must not be sent or enqueued, and the reply task
    /// must tear down.
    AuthorizationExpired(crate::proxy::auth_lifetime::StreamAuthTermination),
}

/// Recheck the admitted absolute authorization plan at a backend→client
/// post-receive commitment boundary (issue #3816).
///
/// Unauthenticated sessions (`None`) take the `Option` miss only — no clock,
/// timer, lock, or allocation. Authenticated sessions pay one monotonic
/// comparison against the SAME absolute plan armed outside the receive loop.
/// Relayed datagrams never refresh it.
///
/// This predicate is the synchronous gate used before enqueue, flush, and the
/// post-`writable()` syscall. It cannot own an asynchronous client send: a
/// check followed by `send_to`/`writable().await` can stay pending across the
/// deadline and still emit. Those awaits go through
/// [`udp_frontend_send_until_expiry`] / [`udp_frontend_writable_until_expiry`].
#[inline]
pub(crate) fn udp_reply_expired_at_commit(
    plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
) -> Option<crate::proxy::auth_lifetime::StreamAuthTermination> {
    let plan = plan?;
    (tokio::time::Instant::now() >= plan.at).then_some(plan.termination)
}

/// Outcome of racing one client-facing UDP/DTLS frontend send (or writable
/// wait) against the admitted absolute authorization plan.
#[derive(Debug)]
pub(crate) enum UdpFrontendSendOutcome<T> {
    /// The send or writable wait completed while the session was still
    /// authorized. The inner value is the operation's own result.
    Sent(T),
    /// The absolute plan elapsed before the operation was allowed to emit.
    /// The send/writable future was dropped, so it cannot complete afterwards.
    AuthorizationExpired(crate::proxy::auth_lifetime::StreamAuthTermination),
}

/// Race one client-facing send against the admitted absolute authorization
/// plan (issue #3816 / #3820).
///
/// A pre-send `udp_reply_expired_at_commit` check is not enough: `send_to`
/// can remain pending across the deadline and still emit a client-facing
/// packet. This helper owns the send future for the whole wait.
///
/// Authenticated sessions: an already-elapsed plan never polls `send`.
/// Otherwise the expiry arm is `biased` FIRST so an exact-deadline tie fails
/// closed (expiry wins over send readiness). `timeout_at` is refused here
/// because it polls the inner future before the timer. The plan is never
/// refreshed. The send future is dropped when expiry wins — it is not
/// detached and cannot outlive the race. For terminating frontend DTLS the
/// raced future is `DtlsServerSender::send_committed`: dropping it also
/// cancels the queued driver request so ciphertext cannot be encrypted or
/// written after the bound.
///
/// Unauthenticated sessions (`None`) await `send` with no timer, lock, or
/// clock read — the previous fast path.
pub(crate) async fn udp_frontend_send_until_expiry<F>(
    plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
    send: F,
) -> UdpFrontendSendOutcome<F::Output>
where
    F: std::future::Future,
{
    let Some(plan) = plan else {
        return UdpFrontendSendOutcome::Sent(send.await);
    };
    if tokio::time::Instant::now() >= plan.at {
        return UdpFrontendSendOutcome::AuthorizationExpired(plan.termination);
    }
    tokio::select! {
        biased;
        () = tokio::time::sleep_until(plan.at) => {
            UdpFrontendSendOutcome::AuthorizationExpired(plan.termination)
        }
        result = send => UdpFrontendSendOutcome::Sent(result),
    }
}

/// Race one DTLS client→backend stage — receive, an awaited hook, or the
/// backend application-datagram commit — against the admitted absolute
/// authorization plan (issue #3816 / #3820).
///
/// The client-to-backend task owns this boundary: the outer relay select is
/// not sufficient, because abort is scheduled after the inner task may already
/// have committed. An already-elapsed plan never polls `stage`. An exact
/// deadline tie is expiry-first. Settlement goes through the shared session
/// latch exactly once and is not counted as hook-ingress overload or a backend
/// health failure.
///
/// Unauthenticated sessions (`None`) await `stage` with no timer, lock, or
/// clock read.
pub(crate) async fn dtls_c2b_until_expiry<F>(
    plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
    latch: &crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
    session_metadata: &std::sync::Mutex<crate::plugins::MetadataMap>,
    stage: F,
) -> Result<F::Output, crate::proxy::auth_lifetime::StreamAuthTermination>
where
    F: std::future::Future,
{
    match udp_frontend_send_until_expiry(plan, stage).await {
        UdpFrontendSendOutcome::AuthorizationExpired(termination) => {
            settle_dtls_auth_expiry(termination, latch, session_metadata);
            Err(termination)
        }
        UdpFrontendSendOutcome::Sent(value) => Ok(value),
    }
}

/// Why one relayed DTLS datagram stage was interrupted.
///
/// Independent, earliest-wins causes with the operator's decision reported on
/// a tie, matching the setup-phase pairing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DtlsRelayInterrupt {
    /// The admitted credential's authorization lifetime elapsed (issue #3816).
    AuthorizationExpired(crate::proxy::auth_lifetime::StreamAuthTermination),
    /// The frontend client-certificate trust decision was withdrawn (issue
    /// #3857).
    TrustWithdrawn,
}

/// Race one DTLS client→backend stage — receive, an awaited per-datagram hook,
/// or the backend application-datagram commit — against BOTH post-admission
/// bounds (issues #3816, #3857).
///
/// The relay's outer supervisor is not sufficient for either bound: abort is
/// scheduled only after this task may already have committed, so a datagram
/// that was received while the decision still stood could otherwise be
/// forwarded from inside a parked hook after the withdrawal. An already-retired
/// session never polls `stage`, and a withdrawal that races it drops it.
pub(crate) async fn dtls_c2b_under_bounds<F>(
    plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
    latch: &crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
    session_metadata: &std::sync::Mutex<crate::plugins::MetadataMap>,
    trust: &DtlsClientTrustFence,
    stage: F,
) -> Result<F::Output, DtlsRelayInterrupt>
where
    F: std::future::Future,
{
    match within_dtls_trust_fence(
        trust,
        dtls_c2b_until_expiry(plan, latch, session_metadata, stage),
    )
    .await
    {
        Err(DtlsTrustWithdrawn) => {
            trust.record_fenced_once();
            Err(DtlsRelayInterrupt::TrustWithdrawn)
        }
        Ok(Err(termination)) => Err(DtlsRelayInterrupt::AuthorizationExpired(termination)),
        Ok(Ok(output)) => Ok(output),
    }
}

/// Race a client-facing `writable()` wait against the same absolute plan,
/// then re-read the plan after readiness and before the caller may issue
/// the send syscall.
///
/// `writable()` becoming ready is not permission to emit. Exact-deadline
/// ties fail closed in the race, and the post-ready recheck catches a clock
/// that has already reached `plan.at` even if the Sleep arm was not the one
/// `select!` observed. Unauthenticated sessions skip both the timer and the
/// clock read.
pub(crate) async fn udp_frontend_writable_until_expiry<W>(
    plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
    writable: W,
) -> UdpFrontendSendOutcome<W::Output>
where
    W: std::future::Future,
{
    match udp_frontend_send_until_expiry(plan, writable).await {
        UdpFrontendSendOutcome::AuthorizationExpired(termination) => {
            UdpFrontendSendOutcome::AuthorizationExpired(termination)
        }
        UdpFrontendSendOutcome::Sent(ready) => {
            if let Some(termination) = udp_reply_expired_at_commit(plan) {
                UdpFrontendSendOutcome::AuthorizationExpired(termination)
            } else {
                UdpFrontendSendOutcome::Sent(ready)
            }
        }
    }
}

/// Run the backend→client `on_udp_datagram` chain raced against the admitted
/// absolute authorization plan (issue #3816 / #3820).
///
/// A post-hook clock recheck is not enough: if a hook stays pending, the
/// reply task no longer polls the session deadline and the authenticated
/// session, backend socket, guards, retained payload, and hook future can
/// survive indefinitely. This helper owns the hook-chain future for the whole
/// wait. When expiry wins, that future is dropped immediately — it is not
/// detached and cannot complete afterwards.
///
/// Authenticated sessions: an already-elapsed plan never polls a hook.
/// Otherwise the chain is raced with the SAME absolute `StreamAuthDeadline`
/// (never refreshed per hook or datagram) through
/// [`udp_frontend_send_until_expiry`], so an exact-deadline tie is expiry-first
/// (`biased`). A plugin `Drop` is honored only when it becomes ready strictly
/// before expiry; if expiry and Drop are ready together, expiry wins.
///
/// Unauthenticated sessions (`plan == None`) await the chain with no timer,
/// lock, or clock read — the previous fast path.
pub(crate) async fn udp_reply_commit_after_backend_hooks(
    datagram_plugins: &[Arc<dyn Plugin>],
    ctx: &UdpDatagramContext<'_>,
    plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
) -> UdpReplyDatagramCommit {
    let chain = async {
        for plugin in datagram_plugins {
            if matches!(plugin.on_udp_datagram(ctx).await, UdpDatagramVerdict::Drop) {
                return UdpReplyDatagramCommit::Drop;
            }
        }
        UdpReplyDatagramCommit::Commit
    };
    match udp_frontend_send_until_expiry(plan, chain).await {
        UdpFrontendSendOutcome::AuthorizationExpired(termination) => {
            UdpReplyDatagramCommit::AuthorizationExpired(termination)
        }
        UdpFrontendSendOutcome::Sent(commit) => commit,
    }
}

/// Outcome of one accepted-DTLS backend→client datagram after the awaitable
/// hook chain is raced against both post-admission bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DtlsReplyDatagramCommit {
    /// The datagram may be encrypted and sent to the client.
    Commit,
    /// A plugin dropped it while the session was still authorized and trusted;
    /// continue receiving.
    Drop,
    /// The admitted credential's authorization lifetime elapsed.
    AuthorizationExpired(crate::proxy::auth_lifetime::StreamAuthTermination),
    /// The frontend client-certificate trust decision was withdrawn while a
    /// hook was pending, or was already withdrawn before the chain was polled.
    /// The still-pending hook future is dropped and the reply task tears down.
    TrustWithdrawn,
}

/// Run the accepted-DTLS backend→client `on_udp_datagram` chain under both
/// post-admission bounds (issues #3816, #3857).
///
/// A backend reply hook that is already running when the withdrawal lands would
/// otherwise complete and deliver a client-facing datagram under a decision the
/// operator revoked. The chain is owned for the whole wait, so a withdrawal
/// drops it mid-hook, and a `Drop` verdict is honoured only when it becomes
/// ready strictly before the fence.
pub(crate) async fn dtls_reply_commit_after_backend_hooks(
    datagram_plugins: &[Arc<dyn Plugin>],
    ctx: &UdpDatagramContext<'_>,
    plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
    trust: &DtlsClientTrustFence,
) -> DtlsReplyDatagramCommit {
    match within_dtls_trust_fence(
        trust,
        udp_reply_commit_after_backend_hooks(datagram_plugins, ctx, plan),
    )
    .await
    {
        Err(DtlsTrustWithdrawn) => {
            trust.record_fenced_once();
            DtlsReplyDatagramCommit::TrustWithdrawn
        }
        Ok(UdpReplyDatagramCommit::Commit) => DtlsReplyDatagramCommit::Commit,
        Ok(UdpReplyDatagramCommit::Drop) => DtlsReplyDatagramCommit::Drop,
        Ok(UdpReplyDatagramCommit::AuthorizationExpired(termination)) => {
            DtlsReplyDatagramCommit::AuthorizationExpired(termination)
        }
    }
}

/// Race one backend-reply receive against the session's absolute authorization
/// deadline, the per-session stop signal, and listener/global shutdown.
///
/// The authorization arm is `biased` FIRST, and an ALREADY-elapsed plan settles
/// without polling `recv` at all: a backend datagram that is already readable
/// must not be delivered to a client whose credential has stopped authorizing
/// the session, and the decision must not depend on `select!`'s scheduling.
///
/// `authorization_deadline` is armed ONCE by the caller, outside its receive
/// loop, so no per-datagram timer is registered. An unauthenticated session
/// passes `None` and takes the previous code path exactly, with no timer arm.
pub(crate) async fn udp_reply_recv_until_stop_or_expiry<F, C, T>(
    stop_flag: &std::sync::atomic::AtomicBool,
    stop_notify: &tokio::sync::Notify,
    authorization: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
    authorization_deadline: &mut std::pin::Pin<Box<tokio::time::Sleep>>,
    recv: F,
    cancel: C,
) -> UdpReplyRecvOutcome<T>
where
    F: std::future::Future<Output = T>,
    C: std::future::Future<Output = ()>,
{
    let Some(plan) = authorization else {
        return match udp_reply_recv_until_stop(stop_flag, stop_notify, recv, cancel).await {
            Some(value) => UdpReplyRecvOutcome::Received(value),
            None => UdpReplyRecvOutcome::Stopped,
        };
    };
    if tokio::time::Instant::now() >= plan.at {
        return UdpReplyRecvOutcome::AuthorizationExpired(plan.termination);
    }
    tokio::select! {
        biased;
        () = authorization_deadline.as_mut() => {
            UdpReplyRecvOutcome::AuthorizationExpired(plan.termination)
        }
        inner = udp_reply_recv_until_stop(stop_flag, stop_notify, recv, cancel) => match inner {
            Some(value) => UdpReplyRecvOutcome::Received(value),
            None => UdpReplyRecvOutcome::Stopped,
        },
    }
}

/// Whether an admitted DTLS session may still be handed to the relay tasks.
///
/// Setup between two await points is synchronous work the deadline arms cannot
/// observe, so the absolute plan is re-checked immediately before backend
/// success accounting and relay task creation. Returns the bounded termination
/// class when the session may no longer be admitted. `None` (unauthenticated)
/// is always admissible.
pub(crate) fn dtls_authorization_expired_before_relay(
    plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
    now: tokio::time::Instant,
) -> Option<crate::proxy::auth_lifetime::StreamAuthTermination> {
    plan.filter(|plan| now >= plan.at)
        .map(|plan| plan.termination)
}

/// Whether an admitted plain-UDP session may still be COMMITTED: inserted into
/// the session map, counted as a backend success, handed a reply task, and
/// given its first backend send.
///
/// Identical contract to [`dtls_authorization_expired_before_relay`] — the
/// synchronous work between two `await` points is invisible to the deadline
/// arms, so the absolute plan is re-read immediately before commitment. `None`
/// (unauthenticated) is always committable.
pub(crate) fn udp_authorization_expired_before_commit(
    plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
    now: tokio::time::Instant,
) -> Option<crate::proxy::auth_lifetime::StreamAuthTermination> {
    dtls_authorization_expired_before_relay(plan, now)
}

/// Run one awaitable post-admission UDP/DTLS stream-setup stage — the
/// first-datagram policy hooks, DNS resolution, backend UDP/DTLS connect and
/// handshake — under the admitted credential's absolute authorization deadline
/// (issue #3816).
///
/// The deadline is anchored at admission and never refreshed, so composing it
/// over a stage cannot extend it. An already-elapsed plan never builds or polls
/// the stage at all, so an expired session runs no hook, resolves no name and
/// dials no backend; a stage that started earlier has its future DROPPED at the
/// deadline, so a partially completed connect or DTLS handshake is abandoned
/// rather than finished.
///
/// On expiry `release_probe` runs first — the caller uses it to release a
/// claimed HALF_OPEN circuit-breaker probe slot NEUTRALLY, because this is a
/// gateway security decision and must record neither backend success nor
/// backend failure — then the termination is settled once and the typed
/// client-side setup error is returned, carrying `context` as its fixed,
/// credential-free suffix.
///
/// `None` (an unauthenticated UDP/DTLS session) runs the stage unbounded, with
/// no timer registered at all.
pub(crate) async fn stream_udp_setup_stage_under_authorization<S, F>(
    plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
    latch: &crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
    session_metadata: &std::sync::Mutex<crate::plugins::MetadataMap>,
    context: &'static str,
    release_probe: impl FnOnce(),
    stage: S,
) -> Result<F::Output, anyhow::Error>
where
    S: FnOnce() -> F,
    F: std::future::Future,
{
    // Plain UDP terminates no client certificate, so it holds no withdrawable
    // trust decision and takes the unarmed path: no select, no retirement
    // future, byte-for-byte the previous behaviour.
    let unarmed = DtlsClientTrustFence::unarmed();
    stream_udp_setup_stage_under_bounds(
        plan,
        latch,
        session_metadata,
        context,
        &unarmed,
        release_probe,
        stage,
    )
    .await
}

/// Run one awaitable post-admission UDP/DTLS stream-setup stage under BOTH
/// post-admission bounds: the admitted credential's absolute authorization
/// deadline (issue #3816) and the established frontend transport's
/// client-trust retirement (issue #3857).
///
/// The two are independent, earliest-wins causes, and a withdrawal the operator
/// has already taken outranks a timer that merely also elapsed — the same
/// biased ordering the TCP+TLS setup bound and the DTLS delivery fence use. An
/// already-retired session never BUILDS the stage, so it resolves no name,
/// dials no backend, and runs no hook; a withdrawal that races a running stage
/// drops that stage's future rather than letting it finish.
///
/// `release_probe` runs on either bound so a claimed HALF_OPEN circuit-breaker
/// probe slot is released NEUTRALLY: both are gateway-side authorization
/// decisions and must record neither backend success nor backend failure.
pub(crate) async fn stream_udp_setup_stage_under_bounds<S, F>(
    plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
    latch: &crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
    session_metadata: &std::sync::Mutex<crate::plugins::MetadataMap>,
    context: &'static str,
    trust: &DtlsClientTrustFence,
    release_probe: impl FnOnce(),
    stage: S,
) -> Result<F::Output, anyhow::Error>
where
    S: FnOnce() -> F,
    F: std::future::Future,
{
    if trust.is_retired() {
        release_probe();
        return Err(trust.settle_withdrawal());
    }
    if let Some(termination) =
        dtls_authorization_expired_before_relay(plan, tokio::time::Instant::now())
    {
        release_probe();
        settle_stream_udp_auth_expiry(termination, latch, session_metadata);
        return Err(StreamSetupError::new(StreamSetupKind::AuthorizationExpired, context).into());
    }
    let bounded =
        crate::proxy::tcp_proxy::within_stream_setup_bounds(plan, trust.session(), stage()).await;
    match bounded {
        Ok(output) => Ok(output),
        Err(crate::proxy::tcp_proxy::StreamSetupInterrupt::TrustWithdrawn) => {
            release_probe();
            Err(trust.settle_withdrawal())
        }
        Err(crate::proxy::tcp_proxy::StreamSetupInterrupt::AuthorizationExpired(termination)) => {
            release_probe();
            settle_stream_udp_auth_expiry(termination, latch, session_metadata);
            Err(StreamSetupError::new(StreamSetupKind::AuthorizationExpired, context).into())
        }
    }
}

/// DTLS projection of [`stream_udp_setup_stage_under_bounds`]: every
/// post-admission backend-setup await of an accepted DTLS session — DNS
/// resolution, the backend UDP connect, and the backend DTLS handshake — runs
/// under both the credential's authorization deadline and the session's
/// client-trust fence.
pub(crate) async fn dtls_setup_stage_under_bounds<S, F>(
    plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
    latch: &crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
    session_metadata: &std::sync::Mutex<crate::plugins::MetadataMap>,
    trust: &DtlsClientTrustFence,
    release_probe: impl FnOnce(),
    stage: S,
) -> Result<F::Output, anyhow::Error>
where
    S: FnOnce() -> F,
    F: std::future::Future,
{
    stream_udp_setup_stage_under_bounds(
        plan,
        latch,
        session_metadata,
        DTLS_SESSION_SETUP_CONTEXT,
        trust,
        release_probe,
        stage,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_dtls_client_inner(
    client_conn: crate::dtls::DtlsServerConn,
    identity: DatagramClientIdentity,
    proxy_id: &str,
    proxy_namespace: &str,
    epoch: &RequestEpoch,
    health_checker: &HealthChecker,
    dns_cache: &DnsCache,
    metrics: &Arc<UdpProxyMetrics>,
    tls_no_verify: bool,
    tls_ca_bundle_path: Option<&str>,
    circuit_breaker_cache: &CircuitBreakerCache,
    backend_info: &mut DtlsBackendInfo,
    bytes_sent: Arc<AtomicU64>,
    bytes_received: Arc<AtomicU64>,
    response_budget_remaining: Arc<AtomicU64>,
    datagram_metadata: Arc<std::sync::Mutex<crate::plugins::MetadataMap>>,
    datagram_plugins: &Arc<[Arc<dyn Plugin>]>,
    datagram_policy_fence: Arc<UdpDatagramPolicyFence>,
    proxy_name: Option<&str>,
    listen_port: u16,
    crls: &crate::tls::CrlList,
    backend_dtls_config_cache: &BackendDtlsConfigCache,
    node_waypoint_source: Option<NodeWaypointUdpSessionSource>,
    auth_deadline: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
    client_trust: &DtlsClientTrustFence,
    mesh_outbound_enforcement:
        &crate::modes::mesh::outbound_enforcement::SharedMeshOutboundEnforcement,
    session_targets: &Arc<DtlsSessionTargets>,
    mut listener_stop: UdpListenerStop,
) -> Result<(), anyhow::Error> {
    // Frontend client-trust fence, before any post-admission work (issue
    // #3857). A withdrawal can land between the driver's accept handoff and
    // this handler being polled, so an already-retired session must select no
    // backend, advance no load-balancer cursor, claim no circuit-breaker slot,
    // resolve no name, and dial nothing. Health-neutral by construction: the
    // typed refusal is client-side, so no breaker or passive-health state moves.
    if client_trust.is_retired() {
        return Err(client_trust.settle_withdrawal());
    }
    // Look up proxy config. Borrowed from the pinned epoch, which outlives this
    // handler, rather than cloned per DTLS session (issue #7167).
    let proxy = epoch
        .proxy_by_namespaced_id(proxy_namespace, proxy_id)
        .ok_or_else(|| anyhow::anyhow!("Proxy {proxy_namespace}/{proxy_id} not found"))?;
    let idle_timeout = Duration::from_secs(proxy.udp_idle_timeout_seconds.max(1));
    if crate::udp_amplification::factor_is_unlimited(proxy.udp_max_response_amplification_factor) {
        crate::udp_amplification::record_policy_unlimited();
    }
    // Socket peer for reply routing and diagnostics; resolved client for
    // identity-bearing values (backend stickiness, per-datagram hook context).
    let client_addr = identity.socket_peer;

    // Source admission ran before the potentially asynchronous stream plugin
    // chain. Revalidate at the handler boundary so a pod deletion, identity
    // rotation, or interface reuse during that chain cannot even begin backend
    // selection/setup under stale workload evidence.
    if let Some(source) = node_waypoint_source.as_ref()
        && let Err(refusal) = source.revalidate(source.ingress_ifindex, client_addr.ip())
    {
        source.scoping.index.warn_refusal(
            proxy_id,
            udp_session_client_ip(client_addr).as_ref(),
            refusal,
        );
        return Err(anyhow::anyhow!(
            "NodeWaypoint DTLS source attribution changed after stream admission ({})",
            refusal.as_str()
        ));
    }

    // Resolve backend target. Frontend DTLS demux is still client-tuple keyed
    // and has no destination router here; leave destination unset so undestined
    // listeners keep the historical client-IP hash. Hash on the resolved client
    // so backend stickiness follows the real client rather than the load
    // balancer's socket address.
    let lb_hash_key = udp_lb_hash_key_for_client_ip(identity.resolved().ip());
    let (backend_host, backend_port) = resolve_backend_target(
        proxy,
        &epoch.load_balancer,
        health_checker,
        &lb_hash_key,
        None,
    )
    .inspect_err(|error| {
        metrics
            .warnings
            .target_transport
            .observe(proxy, listen_port, error);
    })?;
    // Populate backend target as soon as it's known — even if DNS or connect fails.
    backend_info.backend_target = format!("{}:{}", backend_host, backend_port);

    // A terminating DTLS frontend bypasses the plain-UDP session path, so it
    // must apply the mesh egress decision here, after selecting the concrete
    // backend but before circuit-breaker admission, DNS, or socket creation.
    let mesh_enforcement_snapshot = mesh_outbound_enforcement.load_full();
    if let Some(enforcement) = mesh_enforcement_snapshot.as_ref() {
        use crate::modes::mesh::outbound_enforcement::{Decision, PROTOCOL_UDP, PROTOCOL_UDP_DTLS};
        let protocol_label = if matches!(proxy.effective_scheme(), BackendScheme::Dtls) {
            PROTOCOL_UDP_DTLS
        } else {
            PROTOCOL_UDP
        };
        match enforcement.check_destination(listen_port, &backend_host, backend_port) {
            Decision::Admit => {
                enforcement.record_stream_decision(protocol_label, Decision::Admit);
            }
            Decision::Deny => {
                enforcement.record_stream_decision(protocol_label, Decision::Deny);
                if let Some(due) = metrics.warnings.unregistered_destination.on_event() {
                    warn!(
                        proxy_id = %proxy_id,
                        client = %udp_client_log_addr(identity.resolved()),
                        listen_port,
                        backend_host = %backend_host,
                        backend_port,
                        protocol = protocol_label,
                        rejections = due.total,
                        suppressed = due.suppressed,
                        "Mesh REGISTRY_ONLY: rejecting DTLS frontend session to unadmitted destination"
                    );
                }
                return Err(StreamSetupError::new(
                    StreamSetupKind::RejectedByPlugin,
                    "(mesh REGISTRY_ONLY)",
                )
                .into());
            }
            Decision::Skip => {}
        }
    }

    // Least-connection accounting for the DTLS session's lifetime (issue
    // #4514). Unlike plain UDP, a DTLS session has no `UdpSession` record: this
    // task IS the session, so the guard is a local held to the end of the
    // relay and dropped on every early return, cancellation, and panic unwind.
    let lb_balancer = proxy.upstream_id.as_deref().and_then(|upstream_id| {
        crate::proxy::mesh_tcp_egress::connection_balancer(
            &epoch.load_balancer,
            &proxy.namespace,
            upstream_id,
        )
    });
    let lb_target = lb_balancer.is_some().then(|| {
        Arc::new(crate::proxy::stream_lb_accounting_target(
            &backend_host,
            backend_port,
            backend_port,
        ))
    });
    let _lb_guard = LoadBalancerConnectionGuard::new(lb_target.as_deref(), lb_balancer.as_deref());
    // Setup between here and the established backend abandons the selection on
    // any `?`; the penalty sample is owed once, from `Drop`.
    // Passive failure sampling follows the same precedence rule the HTTP path
    // uses: active health-check probes win outright, so the penalty sample is
    // recorded only when no active probes are running for this upstream.
    let lb_passive_latency = proxy.upstream_id.as_deref().is_some_and(|upstream_id| {
        !health_checker.has_running_active_probes(&proxy.namespace, upstream_id)
    });
    let mut lb_setup_failure = crate::proxy::StreamLbSetupFailureGuard::new(
        lb_target,
        if lb_passive_latency {
            lb_balancer.clone()
        } else {
            None
        },
        listener_stop.clone(),
    );

    // Circuit breaker check — reject before creating backend connection if open.
    // Own an admitted HALF_OPEN slot through setup so early returns and dropped
    // session futures release it neutrally (GHSA-4cq4-3f3f-mq76).
    let cb_target_key = proxy
        .upstream_id
        .as_ref()
        .map(|_| crate::circuit_breaker::target_key(&backend_host, backend_port));
    let mut cb_probe = HalfOpenProbeGuard::none();
    if let Some(ref cb_config) = proxy.circuit_breaker {
        match circuit_breaker_cache.can_execute(
            &proxy.namespace,
            proxy_id,
            cb_target_key.as_deref(),
            cb_config,
        ) {
            Ok((cb, probe_ticket, _admission_generation)) => {
                cb_probe = HalfOpenProbeGuard::for_admitted_probe(&cb, probe_ticket);
            }
            Err(_) => {
                if let Some(due) = metrics.warnings.breaker_open.on_event() {
                    warn!(
                        proxy_id = %proxy_id,
                        client = %udp_client_log_addr(client_addr),
                        rejections = due.total,
                        suppressed = due.suppressed,
                        "DTLS session rejected: circuit breaker open"
                    );
                }
                return Err(StreamSetupError::new(
                    StreamSetupKind::CircuitBreakerOpen,
                    "(DTLS session)",
                )
                .into());
            }
        }
    }

    // Once-only settlement for this session's authorization lifetime, shared by
    // the setup-phase stages below and the relay-phase deadline arm, so a
    // session is counted and stamped exactly once no matter which phase ended
    // it (issue #3816).
    let auth_termination_latch = crate::proxy::auth_lifetime::StreamAuthTerminationLatch::default();

    let resolved = dtls_setup_stage_under_bounds(
        auth_deadline,
        &auth_termination_latch,
        &datagram_metadata,
        client_trust,
        || cb_probe.release_neutral(),
        || {
            dns_cache.resolve_candidates(
                &backend_host,
                proxy.dns_override.as_deref(),
                proxy.dns_cache_ttl_seconds,
            )
        },
    );
    let resolved = tokio::select! {
        biased;
        () = listener_stop.stopped() => return Err(UdpSetupListenerStopped.into()),
        resolved = resolved => resolved?,
    };
    let candidates = match resolved {
        Ok(addresses) => addresses,
        Err(e) => {
            // Settle any HALF_OPEN probe slot `can_execute` admitted. A
            // backend-egress-policy denial dialed no backend, so release the slot
            // NEUTRALLY (no count) rather than leaking it — otherwise
            // `half_open_in_flight` stays consumed and the breaker can never
            // recover. Genuine DNS/transport failures still record a failure.
            if let Some(cb) = cb_probe.current_breaker(
                circuit_breaker_cache,
                &proxy.namespace,
                proxy_id,
                cb_target_key.as_deref(),
            ) {
                if crate::dns::is_egress_policy_denial(&e) {
                    cb.settle(cb_probe.take_slot(), BreakerOutcome::Neutral);
                } else {
                    cb.settle(
                        cb_probe.take_slot(),
                        BreakerOutcome::Failure {
                            status_code: 502,
                            connection_error: true,
                        },
                    );
                }
            }
            return Err(stream_dns_setup_error(&backend_host, e));
        }
    };
    let dtls_params = (proxy.effective_scheme() == BackendScheme::Dtls)
        .then(|| {
            cached_backend_dtls_config(
                backend_dtls_config_cache,
                proxy,
                &backend_host,
                tls_no_verify,
                crls,
                tls_ca_bundle_path,
            )
        })
        .transpose()?;
    let connect_timeout = Duration::from_millis(proxy.backend_connect_timeout_ms);
    let connected = dtls_setup_stage_under_bounds(
        auth_deadline,
        &auth_termination_latch,
        &datagram_metadata,
        client_trust,
        || cb_probe.release_neutral(),
        || {
            connect_udp_backend_candidates(
                &candidates,
                backend_port,
                connect_timeout,
                dtls_params,
                node_waypoint_source
                    .as_ref()
                    .map(|_| crate::ebpf::NODE_WAYPOINT_INBOUND_AUTH_MARK),
            )
        },
    );
    let connected = tokio::select! {
        biased;
        () = listener_stop.stopped() => return Err(UdpSetupListenerStopped.into()),
        connected = connected => connected?,
    };
    let (connected, backend_addr) = match connected {
        Ok(connected) => connected,
        Err(error) => {
            if let Some(cb) = cb_probe.current_breaker(
                circuit_breaker_cache,
                &proxy.namespace,
                proxy_id,
                cb_target_key.as_deref(),
            ) {
                cb.settle(
                    cb_probe.take_slot(),
                    BreakerOutcome::Failure {
                        status_code: 502,
                        connection_error: true,
                    },
                );
            }
            return Err(error);
        }
    };
    lb_setup_failure.disarm();
    backend_info.backend_resolved_ip = Some(backend_addr.ip().to_string());
    let (backend_udp, backend_dtls) = match connected {
        ConnectedUdpBackend::Plain(socket) => (Some(Arc::new(socket)), None),
        ConnectedUdpBackend::Dtls(connection) => (None, Some(Arc::new(connection))),
    };

    // Synchronous work between the await points above is invisible to the
    // deadline arms, so re-check the absolute plan before ANY backend success is
    // recorded and before either relay task exists (issue #3816). The backend
    // socket / DTLS connection just established is dropped on return, so an
    // expired session forwards no application datagram and leaves no detached
    // producer.
    //
    // The trust fence is re-read FIRST for the same reason and with the same
    // withdrawal-first ordering the setup stages use: a withdrawal that landed
    // while the backend was being established must not be credited as a backend
    // success, and must not reach the relay tasks. The HALF_OPEN probe slot is
    // released NEUTRALLY — the operator's authorization decision is not evidence
    // about this upstream.
    if client_trust.is_retired() {
        cb_probe.release_neutral();
        return Err(client_trust.settle_withdrawal());
    }
    if let Some(termination) =
        dtls_authorization_expired_before_relay(auth_deadline, tokio::time::Instant::now())
    {
        cb_probe.release_neutral();
        settle_dtls_auth_expiry(termination, &auth_termination_latch, &datagram_metadata);
        return Err(dtls_authorization_setup_error());
    }

    // Record circuit breaker success — backend connection established.
    if let Some(cb) = cb_probe.current_breaker(
        circuit_breaker_cache,
        &proxy.namespace,
        proxy_id,
        cb_target_key.as_deref(),
    ) {
        cb.settle(cb_probe.take_slot(), BreakerOutcome::Success);
    }

    debug!(
        proxy_id = %proxy_id,
        client = %udp_client_log_addr(client_addr),
        backend = %backend_addr,
        dtls_backend = backend_dtls.is_some(),
        "DTLS frontend session established"
    );

    // Bidirectional forwarding: client (DTLS) ↔ backend (UDP or DTLS)
    // Clone a sender for the backend→client direction before moving client_conn.
    let client_sender = client_conn.clone_sender();
    if let Some(plan) = auth_deadline {
        client_sender.bind_authorization_deadline(plan.at);
    }
    let client_close = client_sender.clone();
    let backend_dtls_write = backend_dtls.clone();
    let backend_udp_write = backend_udp.clone();
    let backend_dtls_cleanup = backend_dtls.clone();
    let metrics_fwd = metrics.clone();
    let proxy_id_fwd = proxy_id.to_string();
    let bytes_sent_fwd = Arc::clone(&bytes_sent);
    let remaining_fwd = Arc::clone(&response_budget_remaining);
    let amplification_factor_fwd = proxy.udp_max_response_amplification_factor;
    // Pre-compute datagram plugin list once, share between both direction tasks.
    // Arc<[...]> avoids the per-session filter+collect being done twice.
    let dgram_plugins = Arc::clone(datagram_plugins);
    // Pre-compute context strings as Arc<str> — per-datagram "clone" is a pointer
    // bump (~5ns) instead of heap allocation + memcpy.
    let dgram_client_ip = udp_session_client_ip(identity.resolved());
    let dgram_client_addr = udp_session_client_addr(identity.resolved());
    let dgram_proxy_id: Arc<str> = Arc::from(proxy_id);
    let dgram_proxy_name: Option<Arc<str>> = proxy_name.map(Arc::from);
    let dgram_listen_port = listen_port;
    // Clone Arcs for the reverse direction BEFORE the forward spawn moves them.
    let dgram_plugins_rev = Arc::clone(&dgram_plugins);
    let dgram_client_ip_rev = Arc::clone(&dgram_client_ip);
    let dgram_proxy_id_rev = Arc::clone(&dgram_proxy_id);
    let dgram_proxy_name_rev = dgram_proxy_name.clone();
    // Shared per-datagram WAF metadata sink, one clone per direction task; both
    // feed the same session map drained into the disconnect summary.
    let dgram_metadata_fwd = Arc::clone(&datagram_metadata);
    let dgram_metadata_rev = Arc::clone(&datagram_metadata);
    let node_waypoint_source_fwd = node_waypoint_source.clone();
    let node_waypoint_source_rev = node_waypoint_source;
    let policy_fence_fwd = Arc::clone(&datagram_policy_fence);
    let policy_fence_rev = datagram_policy_fence;
    let shared_activity_ms = Arc::new(AtomicU64::new(coarse_epoch_millis()));

    // Client → Backend
    // Idle activity advances only after policy admission + successful forward
    // (parity with plain UDP). Decrypt/receive alone must not refresh the
    // watchdog — otherwise rate-rejected application datagrams pin the session.
    let activity_fwd = Arc::clone(&shared_activity_ms);
    // The client→backend task owns the absolute authorization boundary around
    // receive, every awaited hook, and the backend application-datagram commit.
    // The outer select abort is scheduled after this task may already commit,
    // so a parked recv/hook/send must race the plan itself (issue #3816 / #3820).
    let c2b_auth_plan = auth_deadline;
    let c2b_auth_latch = auth_termination_latch.clone();
    // The same task also owns the frontend client-trust boundary (issue #3857):
    // the outer supervisor's abort is scheduled only after this task may
    // already have committed a datagram to the backend, so a receive, hook, or
    // send that is parked when the withdrawal lands has to race the fence
    // itself. An anonymous session clones an unarmed fence and polls nothing.
    let c2b_trust = client_trust.clone();
    let b2c_trust = client_trust.clone();
    let client_to_backend = tokio::spawn(async move {
        // The accept-time `on_stream_connect` chain already admitted this
        // session; its first application datagram is the event that chain's
        // per-session decisions (for example a fault-injection abort roll)
        // stand for, so datagram hooks must not decide them a second time.
        let mut first_application_datagram = true;
        'c2b: loop {
            let data = match dtls_c2b_under_bounds(
                c2b_auth_plan,
                &c2b_auth_latch,
                dgram_metadata_fwd.as_ref(),
                &c2b_trust,
                client_conn.recv(),
            )
            .await
            {
                Ok(Ok(d)) => d,
                Ok(Err(_)) => break,
                Err(DtlsRelayInterrupt::TrustWithdrawn) => {
                    return Err(dtls_trust_withdrawn_error());
                }
                Err(DtlsRelayInterrupt::AuthorizationExpired(_)) => break,
            };
            if let Some(source) = node_waypoint_source_fwd.as_ref()
                && let Err(refusal) = source.revalidate(source.ingress_ifindex, client_addr.ip())
            {
                source
                    .scoping
                    .index
                    .warn_refusal(&proxy_id_fwd, dgram_client_ip.as_ref(), refusal);
                return Err(anyhow::anyhow!(
                    "NodeWaypoint DTLS source attribution no longer valid ({})",
                    refusal.as_str()
                ));
            }
            // Datagram-hook policy changed since admission: end the session
            // rather than keep applying the admission generation's hooks.
            if !policy_fence_fwd.is_current() {
                return Err(udp_datagram_policy_changed_error());
            }
            let len = data.len();
            let admission_datagram = first_application_datagram;
            first_application_datagram = false;

            // Run per-datagram plugins before forwarding. Each awaited hook is
            // itself an authorization boundary: a blocked plugin cannot commit
            // an application datagram after the credential expires.
            if !dgram_plugins.is_empty() {
                let ctx = UdpDatagramContext {
                    client_ip: Arc::clone(&dgram_client_ip),
                    client_ip_addr: dgram_client_addr,
                    proxy_id: Arc::clone(&dgram_proxy_id),
                    proxy_name: dgram_proxy_name.clone(),
                    listen_port: dgram_listen_port,
                    datagram_size: len,
                    direction: UdpDatagramDirection::ClientToBackend,
                    // DTLS-terminating frontend: `data` is decrypted plaintext.
                    payload: &data,
                    payload_kind: StreamBytesKind::DecryptedApp,
                    metadata_sink: Some(UdpMetadataSink::new(dgram_metadata_fwd.as_ref())),
                    admission_datagram,
                };
                let mut dropped = false;
                for plugin in dgram_plugins.iter() {
                    match dtls_c2b_under_bounds(
                        c2b_auth_plan,
                        &c2b_auth_latch,
                        dgram_metadata_fwd.as_ref(),
                        &c2b_trust,
                        plugin.on_udp_datagram(&ctx),
                    )
                    .await
                    {
                        Ok(UdpDatagramVerdict::Drop) => {
                            dropped = true;
                            break;
                        }
                        Ok(_) => {}
                        // A datagram received while the decision still stood
                        // must not reach the backend from inside a hook that
                        // was still pending when it was withdrawn.
                        Err(DtlsRelayInterrupt::TrustWithdrawn) => {
                            return Err(dtls_trust_withdrawn_error());
                        }
                        Err(DtlsRelayInterrupt::AuthorizationExpired(_)) => break 'c2b,
                    }
                }
                if dropped {
                    // Rejected application datagram: leave shared idle watermark
                    // untouched so the session can still expire.
                    continue; // Silent drop — standard UDP behavior
                }
            }

            // A datagram hook may await arbitrary I/O. Revalidate after it and
            // immediately before the backend side effect so a registry/slice
            // change cannot forward under stale workload identity.
            if let Some(source) = node_waypoint_source_fwd.as_ref()
                && let Err(refusal) = source.revalidate(source.ingress_ifindex, client_addr.ip())
            {
                source
                    .scoping
                    .index
                    .warn_refusal(&proxy_id_fwd, dgram_client_ip.as_ref(), refusal);
                return Err(anyhow::anyhow!(
                    "NodeWaypoint DTLS source attribution changed while client policy hooks ran \
                     ({})",
                    refusal.as_str()
                ));
            }
            // A reload may have changed the datagram-hook policy while a hook
            // awaited: do not forward under the admission generation's verdict.
            if !policy_fence_fwd.is_current() {
                return Err(udp_datagram_policy_changed_error());
            }

            // Publish before sending so a fast backend reply cannot observe a
            // zero or stale amplification budget.
            if let Some(factor) = amplification_factor_fwd {
                crate::udp_amplification::publish_request_budget(
                    remaining_fwd.as_ref(),
                    len as u64,
                    factor,
                );
            }
            let send = async {
                if let Some(ref dtls) = backend_dtls_write {
                    dtls.send_owned(data).await.map_err(|e| e.to_string())
                } else if let Some(ref sock) = backend_udp_write {
                    sock.send(&data)
                        .await
                        .map(|_| ())
                        .map_err(|e| e.to_string())
                } else {
                    Err("no backend socket available".to_string())
                }
            };
            match dtls_c2b_under_bounds(
                c2b_auth_plan,
                &c2b_auth_latch,
                dgram_metadata_fwd.as_ref(),
                &c2b_trust,
                send,
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    if e == "no backend socket available" {
                        break;
                    }
                    // A backend send error is per-datagram, as on plain UDP:
                    // drop this datagram and keep the session (issue #7186).
                    // The datagram is not counted and does not refresh idle
                    // activity. A backend leg that is gone for good ends its
                    // receive half, which reports the typed backend failure.
                    debug!(
                        proxy_id = %proxy_id_fwd,
                        "DTLS client→backend send failed; datagram dropped: {}", e
                    );
                    continue;
                }
                Err(DtlsRelayInterrupt::TrustWithdrawn) => {
                    return Err(dtls_trust_withdrawn_error());
                }
                Err(DtlsRelayInterrupt::AuthorizationExpired(_)) => break,
            }

            metrics_fwd.record_datagrams_out(1, len as u64);
            bytes_sent_fwd.fetch_add(len as u64, Ordering::Relaxed);
            maybe_touch_udp_idle_activity(activity_fwd.as_ref(), coarse_epoch_millis(), true, true);
        }
        Ok::<(), anyhow::Error>(())
    });

    // Backend → Client — reuse pre-computed plugin list and context strings
    // (dgram_*_rev cloned above before the forward spawn moved the originals).
    let metrics_rev = metrics.clone();
    let proxy_id_rev = dgram_proxy_id_rev.to_string();
    let bytes_received_rev = Arc::clone(&bytes_received);
    let amplification_factor_rev = proxy.udp_max_response_amplification_factor;
    let remaining_rev = Arc::clone(&response_budget_remaining);
    let listen_port_rev = listen_port;

    // Backend → Client (plain UDP or backend-DTLS): refresh idle only after
    // amplification/plugin admission and successful client delivery.
    let activity_rev = Arc::clone(&shared_activity_ms);
    // The reply task owns client-facing DTLS sends against the same absolute
    // plan the outer deadline arm uses. Clone the latch so expiry on a pending
    // send settles exactly once even if this task exits before that arm fires.
    let reply_auth_plan = auth_deadline;
    let reply_auth_latch = auth_termination_latch.clone();
    let backend_to_client = tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_UDP_DATAGRAM_SIZE];
        loop {
            // The backend receive is fenced too, so a withdrawal ends this
            // direction promptly rather than leaving it parked until the
            // supervisor's abort lands.
            let received = within_dtls_trust_fence(&b2c_trust, async {
                if let Some(ref dtls) = backend_dtls {
                    dtls.recv().await.map(Some)
                } else if let Some(ref sock) = backend_udp {
                    sock.recv(&mut buf)
                        .await
                        .map(|n| Some(buf[..n].to_vec()))
                        .map_err(anyhow::Error::from)
                } else {
                    Ok(None)
                }
            })
            .await;
            let data = match received {
                Ok(Ok(Some(data))) => data,
                Ok(Ok(None)) => break,
                // The backend leg failed or its DTLS association ended while
                // the client was still served: a backend-side termination,
                // exactly as the plain-UDP reply task records it, never a
                // graceful close (issue #7186).
                Ok(Err(error)) => return Err(DtlsBackendRelayFailure(error).into()),
                Err(DtlsTrustWithdrawn) => {
                    b2c_trust.record_fenced_once();
                    return Err(dtls_trust_withdrawn_error());
                }
            };
            if let Some(source) = node_waypoint_source_rev.as_ref()
                && let Err(refusal) = source.revalidate(source.ingress_ifindex, client_addr.ip())
            {
                source.scoping.index.warn_refusal(
                    &proxy_id_rev,
                    dgram_client_ip_rev.as_ref(),
                    refusal,
                );
                return Err(anyhow::anyhow!(
                    "NodeWaypoint DTLS source attribution no longer valid ({})",
                    refusal.as_str()
                ));
            }
            if !policy_fence_rev.is_current() {
                return Err(udp_datagram_policy_changed_error());
            }
            let len = data.len();

            // Amplification factor check for DTLS path — cumulative remaining
            // budget, same contract as plain UDP.
            if !admit_udp_response(
                remaining_rev.as_ref(),
                amplification_factor_rev,
                len as u64,
                &proxy_id_rev,
                listen_port_rev,
            ) {
                continue; // Drop oversized / over-budget response
            }

            // Backend→client plugin hooks share the raced helper: a pending
            // hook is cancelled at the absolute plan, and settlement goes
            // through the shared latch exactly once.
            if !dgram_plugins_rev.is_empty() {
                let ctx = UdpDatagramContext {
                    client_ip: dgram_client_ip_rev.clone(),
                    client_ip_addr: dgram_client_addr,
                    proxy_id: dgram_proxy_id_rev.clone(),
                    proxy_name: dgram_proxy_name_rev.clone(),
                    listen_port,
                    datagram_size: len,
                    direction: UdpDatagramDirection::BackendToClient,
                    // DTLS-terminating frontend: `data` is decrypted plaintext.
                    payload: &data,
                    payload_kind: StreamBytesKind::DecryptedApp,
                    metadata_sink: Some(UdpMetadataSink::new(dgram_metadata_rev.as_ref())),
                    admission_datagram: false,
                };
                match dtls_reply_commit_after_backend_hooks(
                    dgram_plugins_rev.as_ref(),
                    &ctx,
                    reply_auth_plan,
                    &b2c_trust,
                )
                .await
                {
                    DtlsReplyDatagramCommit::Drop => continue,
                    DtlsReplyDatagramCommit::AuthorizationExpired(termination) => {
                        settle_dtls_auth_expiry(
                            termination,
                            &reply_auth_latch,
                            dgram_metadata_rev.as_ref(),
                        );
                        break;
                    }
                    // A backend reply hook that was still pending when the
                    // decision was withdrawn must not deliver its datagram.
                    DtlsReplyDatagramCommit::TrustWithdrawn => {
                        return Err(dtls_trust_withdrawn_error());
                    }
                    DtlsReplyDatagramCommit::Commit => {}
                }
            }

            // The response hook above may await arbitrary I/O. Revalidate at
            // the last boundary before delivery so stale-session data is never
            // encrypted and sent to a workload that inherited the peer tuple.
            if let Some(source) = node_waypoint_source_rev.as_ref()
                && let Err(refusal) = source.revalidate(source.ingress_ifindex, client_addr.ip())
            {
                source.scoping.index.warn_refusal(
                    &proxy_id_rev,
                    dgram_client_ip_rev.as_ref(),
                    refusal,
                );
                return Err(anyhow::anyhow!(
                    "NodeWaypoint DTLS source attribution changed while response policy hooks ran \
                     ({})",
                    refusal.as_str()
                ));
            }
            if !policy_fence_rev.is_current() {
                return Err(udp_datagram_policy_changed_error());
            }

            let sent = within_dtls_trust_fence(
                &b2c_trust,
                udp_frontend_send_until_expiry(
                    reply_auth_plan,
                    client_sender.send_committed(data, reply_auth_plan.map(|plan| plan.at)),
                ),
            )
            .await;
            let sent = match sent {
                Ok(sent) => sent,
                // The driver refuses application ciphertext after withdrawal on
                // its own; racing the send here also drops the queued request so
                // nothing is left pending against a retired session.
                Err(DtlsTrustWithdrawn) => {
                    b2c_trust.record_fenced_once();
                    return Err(dtls_trust_withdrawn_error());
                }
            };
            match sent {
                UdpFrontendSendOutcome::AuthorizationExpired(termination) => {
                    settle_dtls_auth_expiry(
                        termination,
                        &reply_auth_latch,
                        dgram_metadata_rev.as_ref(),
                    );
                    break;
                }
                UdpFrontendSendOutcome::Sent(Err(_)) => {
                    if let Some(termination) = udp_reply_expired_at_commit(reply_auth_plan) {
                        settle_dtls_auth_expiry(
                            termination,
                            &reply_auth_latch,
                            dgram_metadata_rev.as_ref(),
                        );
                        break;
                    }
                    debug!(
                        proxy_id = %proxy_id_rev,
                        "DTLS backend→client send failed"
                    );
                    break;
                }
                UdpFrontendSendOutcome::Sent(Ok(())) => {}
            }

            metrics_rev.record_datagrams_out(1, len as u64);
            bytes_received_rev.fetch_add(len as u64, Ordering::Relaxed);
            maybe_touch_udp_idle_activity(activity_rev.as_ref(), coarse_epoch_millis(), true, true);
        }
        Ok::<(), anyhow::Error>(())
    });

    let mut client_to_backend = client_to_backend;
    let mut backend_to_client = backend_to_client;
    let mut target_watch = DtlsSessionTargets::watch(
        session_targets,
        SessionTarget::new(epoch, proxy, &backend_host, backend_port),
    );
    let mut idle_watchdog = Box::pin(dtls_shared_idle_watchdog(shared_activity_ms, idle_timeout));
    // Absolute authorization deadline for the admitted session. Armed once and
    // never refreshed by relayed datagrams, unlike the idle watchdog beside it.
    // An unauthenticated session (or one whose plan is absent) leaves the arm
    // permanently pending, so the relay behaves exactly as before.
    let authorization_deadline_active = auth_deadline.is_some();
    let mut authorization_deadline = Box::pin(tokio::time::sleep_until(
        auth_deadline
            .map(|plan| plan.at)
            .unwrap_or_else(tokio::time::Instant::now),
    ));
    let (outcome, finished) = tokio::select! {
        biased;
        // Frontend client-certificate trust withdrawal is the FIRST arm (issue
        // #3857): an authority decision the operator has already taken outranks
        // a timer that merely also elapsed, matching the withdrawal-first
        // ordering every other paired observation on this path uses. Both relay
        // directions carry the same fence, so this arm is the supervisor's
        // promptness guarantee rather than the only boundary; teardown below
        // aborts AND joins them, so no direction is left detached. An anonymous
        // session's fence is unarmed, so the branch is disabled and its future
        // is never polled.
        () = client_trust.retired(), if client_trust.is_armed() => {
            warn!(
                proxy_id = %proxy_id,
                client = %udp_client_log_addr(client_addr),
                "Retiring established DTLS session: frontend client-certificate trust was withdrawn"
            );
            (Err(client_trust.settle_withdrawal()), DtlsRelayCompletion::Neither)
        }
        _ = &mut authorization_deadline, if authorization_deadline_active => {
            // Fixed-cardinality termination class, recorded once through the
            // same latch the setup phase uses, and stamped into the session
            // metadata so the bounded class reaches the stream transaction
            // summary and `on_stream_disconnect` (issue #3816). Authorization
            // is first so an exact tie with a relay task completing (or the
            // idle watchdog) is attributed to the security bound.
            if let Some(plan) = auth_deadline {
                settle_dtls_auth_expiry(
                    plan.termination,
                    &auth_termination_latch,
                    &datagram_metadata,
                );
            }
            // Typed and health-neutral: no expiry value, identity, or
            // certificate detail reaches the message.
            (Err(DtlsAuthorizationExpired.into()), DtlsRelayCompletion::Neither)
        }
        Ok(end) = &mut target_watch.ended => {
            record_session_target_end(end, &datagram_metadata);
            (Err(DtlsSessionTargetGone(end).into()), DtlsRelayCompletion::Neither)
        }
        result = &mut client_to_backend => (match result {
            Ok(outcome) => outcome,
            Err(error) => Err(anyhow::anyhow!("DTLS client forwarding task failed: {error}")),
        }, DtlsRelayCompletion::ClientToBackend),
        result = &mut backend_to_client => (match result {
            Ok(outcome) => outcome,
            Err(error) => Err(anyhow::anyhow!("DTLS backend forwarding task failed: {error}")),
        }, DtlsRelayCompletion::BackendToClient),
        result = &mut idle_watchdog => (result, DtlsRelayCompletion::Neither),
    };
    // Aborting only *requests* cancellation. Returning here would release the
    // session's security and accounting lifetime (scope pin, session slot, byte
    // counters, disconnect summary) while a losing relay could still be inside
    // an await and forward one more datagram. Join the losers first so the
    // handler's termination is also the relays' termination. Both directions
    // are torn down on every exit path, including the authorization deadline.
    abort_and_join_dtls_relays(&mut client_to_backend, &mut backend_to_client, finished).await;

    client_close.close().await;
    if let Some(ref dtls) = backend_dtls_cleanup {
        dtls.close().await;
    }

    // A pending client-facing send that lost the authorization race settles
    // the latch and exits the reply task. That completion can win this select
    // before the deadline arm, so re-read the latch: teardown above still
    // runs exactly once, and the close reason stays the typed expiry.
    if outcome.is_ok() && auth_termination_latch.observed().is_some() {
        Err(DtlsAuthorizationExpired.into())
    } else {
        outcome
    }
}

/// Create a new UDP session for a client (plain UDP frontend path).
///
/// In NodeWaypoint topology (`node_waypoint_udp_source` present) the session's
/// SOURCE workload is resolved from `ingress_ifindex` plus the datagram's source
/// address before the `on_stream_connect` chain runs, and the resolved pod's
/// `PolicyScopeCache` + SPIFFE principal are stamped onto the stream context so
/// the mesh-injected `mesh_authz` enforces namespace/selector-scoped policy for
/// that exact pod. An unattributable datagram leaves the scope absent, which
/// `mesh_authz` turns into a 403 whenever any scoped policy exists — the same
/// fail-closed gate the TCP stream path applies. Returns the admitted context
/// together with the binding to pin on the session for per-datagram
/// re-authorization.
async fn admit_plain_udp_stream(
    epoch: &RequestEpoch,
    view: &UdpSessionEpochView<'_>,
    identity: DatagramClientIdentity,
    listen_port: u16,
    node_waypoint_udp_source: Option<
        &crate::proxy::node_waypoint_udp_identity::NodeWaypointUdpSourceScoping,
    >,
    ingress_ifindex: Option<u32>,
    progress: &mut UdpSetupProgress,
) -> Result<
    (
        StreamConnectionContext,
        Option<NodeWaypointUdpSessionSource>,
    ),
    anyhow::Error,
> {
    let client_addr = identity.socket_peer;
    // `client_ip` (remote.ip) is the authenticated forwarded client when the
    // datagram client-address gate supplied one; `direct_client_ip` (source.ip)
    // is always the socket peer. Without the gate the two are identical, which
    // is the historical UDP behavior. NodeWaypoint attribution still uses the
    // socket peer plus ingress interface — those are the kernel facts the
    // node-agent registry vouches for.
    let client_ip = udp_session_client_ip(identity.resolved()).to_string();
    let direct_client_ip = udp_session_client_ip(identity.socket_peer).to_string();
    let mut stream_ctx = StreamConnectionContext::new(
        client_ip,
        direct_client_ip,
        view.proxy.id.clone(),
        view.proxy.name.clone(),
        listen_port,
        view.proxy.effective_scheme(),
        Arc::clone(&view.consumer_index),
    );
    stream_ctx.frontend_transport = crate::plugins::StreamFrontendTransport::Udp;
    stream_ctx.proxy_namespace = view.proxy.namespace.clone();
    stream_ctx.proxy_lifecycle_generation = epoch
        .plugin_cache
        .proxy_lifecycle_generation(&view.proxy.namespace, &view.proxy.id);
    stream_ctx.sni_hostname = view.sni_hostname.clone();
    // NodeWaypoint per-pod source scoping (issue #3286). Absent for every other
    // topology and for non-mesh UDP proxies, which keeps their behaviour
    // unchanged. Both the identity and the scope come from ONE resolve, so a
    // vouched pod can never be paired with a scope from a different slice
    // generation — the same "never partial" rule the TCP path follows.
    let mut node_waypoint_session_source = None;
    if let Some(scoping) = node_waypoint_udp_source {
        let (policy_generation, resolution) =
            scoping.resolve_observed(ingress_ifindex, client_addr.ip());
        match resolution {
            Ok(resolved) => {
                stream_ctx.node_waypoint_policy_scope = Some(resolved.scope);
                // The resolved pod's SPIFFE ID is this session's authenticated
                // source principal (parity with the TCP stream path), so
                // source-principal-matched policies evaluate against the actual
                // workload rather than an unauthenticated address.
                stream_ctx.insert_metadata(
                    "peer_spiffe_id".to_string(),
                    resolved.binding.principal.as_str().to_string(),
                );
                node_waypoint_session_source = Some(NodeWaypointUdpSessionSource {
                    scoping: scoping.clone(),
                    binding: Some(resolved.binding),
                    ingress_ifindex,
                    policy_generation: resolved.policy_generation,
                    unresolved_refusal: None,
                });
            }
            Err(refusal) => {
                // Leave the scope absent: `mesh_authz` denies the session when
                // scoped policies exist, and evaluates mesh-wide-only when the
                // mesh has none. Never a plaintext or mesh-wide fallback while
                // scoped enforcement applies.
                scoping.index.warn_refusal(
                    view.proxy.id.as_str(),
                    &udp_session_client_ip(client_addr),
                    refusal,
                );
                // Mesh-wide-only policy may admit the absent scope. Preserve
                // both the miss and this exact accepted slice generation so a
                // later scoped-policy update cannot inherit the old admission.
                node_waypoint_session_source = Some(NodeWaypointUdpSessionSource {
                    scoping: scoping.clone(),
                    binding: None,
                    ingress_ifindex,
                    policy_generation,
                    unresolved_refusal: Some(refusal),
                });
            }
        }
    }
    let mut rejected_by_plugin = false;
    for plugin in view.plugins.iter() {
        if let PluginResult::Reject { .. } = plugin.on_stream_connect(&mut stream_ctx).await {
            rejected_by_plugin = true;
            break;
        }
    }
    // Single snapshot point for the whole admission chain, taken before any of
    // its verdicts branch. A rejected, revalidation-failed, and admitted
    // attempt therefore all carry the SAME epoch: this generation's plugin
    // slice, this proxy's lifecycle generation, and the trigger decisions the
    // chain just memoized. Nothing downstream re-reads `request_epoch`.
    progress.record_stream_admission(
        Arc::clone(&view.plugins),
        view.proxy.name.as_deref(),
        view.proxy.effective_scheme(),
        format!("{}:{}", view.proxy.backend_host, view.proxy.backend_port),
        &stream_ctx,
    );
    if rejected_by_plugin {
        return Err(
            StreamSetupError::new(StreamSetupKind::RejectedByPlugin, "(UDP session)").into(),
        );
    }
    if let Some(source) = node_waypoint_session_source.as_ref()
        && let Err(refusal) = source.revalidate(ingress_ifindex, client_addr.ip())
    {
        source.scoping.index.warn_refusal(
            view.proxy.id.as_str(),
            &udp_session_client_ip(client_addr),
            refusal,
        );
        return Err(anyhow::anyhow!(
            "NodeWaypoint UDP source attribution changed while stream admission hooks ran ({})",
            refusal.as_str()
        ));
    }
    Ok((stream_ctx, node_waypoint_session_source))
}

/// Create a new UDP session after stream admission and first-datagram policy.
#[allow(clippy::too_many_arguments)]
async fn create_session(
    request_epoch: &Arc<RequestEpochStore>,
    epoch: &RequestEpoch,
    view: UdpSessionEpochView<'_>,
    dns_cache: &DnsCache,
    frontend_socket: &Arc<FrontendUdpSocket>,
    identity: DatagramClientIdentity,
    // Exact identity of this session on this listener: the client tuple, the
    // selected destination IP, the exact namespaced route owner (issue #3861),
    // and the bound socket's spawn generation. Every map insertion and
    // identity-aware removal uses this same key.
    session_key: UdpSessionKey,
    sessions: &SessionMap,
    metrics: &Arc<UdpProxyMetrics>,
    tls_no_verify: bool,
    tls_ca_bundle_path: Option<&str>,
    backend_dtls_config_cache: &BackendDtlsConfigCache,
    listen_port: u16,
    circuit_breaker_cache: &CircuitBreakerCache,
    crls: &crate::tls::CrlList,
    adaptive_buffer: &Arc<crate::adaptive_buffer::AdaptiveBufferTracker>,
    udp_gso_enabled: bool,
    listener_shutdown: &watch::Receiver<bool>,
    global_shutdown: Option<&watch::Receiver<bool>>,
    overload: &Arc<crate::overload::OverloadState>,
    health_checker: &HealthChecker,
    preselected_backend_target: Option<(String, u16)>,
    admitted_datagram_plugins: Arc<[Arc<dyn Plugin>]>,
    mut stream_ctx: StreamConnectionContext,
    node_waypoint_source: Option<NodeWaypointUdpSessionSource>,
    node_waypoint_destination: Option<NodeWaypointUdpSessionDestination>,
    auth_deadline: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
    auth_latch: &crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
    setup_metadata: &std::sync::Mutex<crate::plugins::MetadataMap>,
    progress: &mut UdpSetupProgress,
    // Per-effective-source-IP slot already taken by `reserve_udp_session_slot`
    // (issue #4544), transferred onto the session so it is released exactly
    // once through `release_session_guards`.
    per_ip_guard: Option<crate::proxy::PerIpConnectionGuard>,
) -> Result<Arc<UdpSession>, anyhow::Error> {
    let UdpSessionEpochView {
        proxy,
        plugins,
        datagram_plugins: _,
        consumer_index: _,
        sni_hostname: _,
    } = view;
    // The caller bound this list once before applying first-datagram policy.
    // Reuse that exact list for the session so admission counters and wrapper
    // hooks are not consulted a second time.
    let datagram_plugins = admitted_datagram_plugins;
    let proxy_id = proxy.id.as_str();
    let proxy_name = proxy.name.clone();
    let proxy_namespace = proxy.namespace.clone();
    let backend_scheme = proxy.effective_scheme();
    let is_passthrough = proxy.passthrough;
    let client_addr = identity.socket_peer;
    // Session identity strings follow the resolved (authenticated) client.
    let client_ip = udp_session_client_ip(identity.resolved());

    let lb_hash_key = udp_session_lb_hash_key(identity.resolved().ip(), session_key.destination);
    let (backend_host, backend_port) = resolve_or_reuse_backend_target(
        preselected_backend_target,
        proxy,
        &epoch.load_balancer,
        health_checker,
        &lb_hash_key,
        session_key.destination,
    )
    .inspect_err(|error| {
        metrics
            .warnings
            .target_transport
            .observe(proxy, listen_port, error);
    })?;
    // The target this session actually dials, recorded before any failure can
    // occur against it, so a setup-failure summary names the selected backend
    // rather than the proxy's configured default.
    progress.record_backend_selection(&backend_host, backend_port);

    // Least-connection accounting for the session's lifetime (issue #4514).
    // Without this every UDP/DTLS target reports zero active connections
    // forever and `least_connections` pins every session to the first healthy
    // target. The guard is moved onto the session below, so it is released
    // exactly once on every teardown path — idle expiry, auth-lifetime expiry,
    // listener shutdown — through `release_session_guards`, and by `Drop` if a
    // path never reaches there. Direct-backend proxies own no balancer and get
    // the no-op form.
    let lb_balancer = proxy.upstream_id.as_deref().and_then(|upstream_id| {
        crate::proxy::mesh_tcp_egress::connection_balancer(
            &epoch.load_balancer,
            &proxy.namespace,
            upstream_id,
        )
    });
    let lb_target = lb_balancer.is_some().then(|| {
        Arc::new(crate::proxy::stream_lb_accounting_target(
            &backend_host,
            backend_port,
            backend_port,
        ))
    });
    let lb_guard = LoadBalancerConnectionGuard::new(lb_target.as_deref(), lb_balancer.as_deref());
    // Every `?` below this point abandons the selection, so the penalty sample
    // is owed from `Drop` rather than from each individual failure arm.
    // Passive failure sampling follows the same precedence rule the HTTP path
    // uses: active health-check probes win outright, so the penalty sample is
    // recorded only when no active probes are running for this upstream.
    let lb_passive_latency = proxy.upstream_id.as_deref().is_some_and(|upstream_id| {
        !health_checker.has_running_active_probes(&proxy.namespace, upstream_id)
    });
    let mut lb_setup_failure = crate::proxy::StreamLbSetupFailureGuard::new(
        lb_target,
        if lb_passive_latency {
            lb_balancer.clone()
        } else {
            None
        },
        UdpListenerStop::new(listener_shutdown, global_shutdown),
    );

    // Circuit breaker check — reject before creating backend socket if open.
    // Own an admitted HALF_OPEN slot through setup so early returns and dropped
    // session futures release it neutrally (GHSA-4cq4-3f3f-mq76).
    let cb_target_key = proxy
        .upstream_id
        .as_ref()
        .map(|_| crate::circuit_breaker::target_key(&backend_host, backend_port));
    let mut cb_probe = HalfOpenProbeGuard::none();
    if let Some(ref cb_config) = proxy.circuit_breaker {
        match circuit_breaker_cache.can_execute(
            &proxy.namespace,
            proxy_id,
            cb_target_key.as_deref(),
            cb_config,
        ) {
            Ok((cb, probe_ticket, _admission_generation)) => {
                cb_probe = HalfOpenProbeGuard::for_admitted_probe(&cb, probe_ticket);
            }
            Err(_) => {
                if let Some(due) = metrics.warnings.breaker_open.on_event() {
                    warn!(
                        proxy_id = %proxy_id,
                        client = %udp_client_log_addr(client_addr),
                        rejections = due.total,
                        suppressed = due.suppressed,
                        "UDP session rejected: circuit breaker open"
                    );
                }
                return Err(StreamSetupError::new(
                    StreamSetupKind::CircuitBreakerOpen,
                    "(UDP session)",
                )
                .into());
            }
        }
    }

    // DNS resolve, bounded by the admitted credential's absolute authorization
    // deadline (issue #3816). An already-elapsed plan resolves no name at all.
    let candidates = match stream_udp_setup_stage_under_authorization(
        auth_deadline,
        auth_latch,
        setup_metadata,
        UDP_SESSION_SETUP_CONTEXT,
        || cb_probe.release_neutral(),
        || {
            dns_cache.resolve_candidates(
                &backend_host,
                proxy.dns_override.as_deref(),
                proxy.dns_cache_ttl_seconds,
            )
        },
    )
    .await?
    {
        Ok(addresses) => addresses,
        Err(e) => {
            // Settle any HALF_OPEN probe slot `can_execute` admitted. A
            // backend-egress-policy denial dialed no backend, so release the slot
            // NEUTRALLY (no count) rather than leaking it — otherwise
            // `half_open_in_flight` stays consumed and the breaker can never
            // recover. Genuine DNS/transport failures still record a failure.
            if let Some(cb) = cb_probe.current_breaker(
                circuit_breaker_cache,
                &proxy.namespace,
                proxy_id,
                cb_target_key.as_deref(),
            ) {
                if crate::dns::is_egress_policy_denial(&e) {
                    cb.settle(cb_probe.take_slot(), BreakerOutcome::Neutral);
                } else {
                    cb.settle(
                        cb_probe.take_slot(),
                        BreakerOutcome::Failure {
                            status_code: 502,
                            connection_error: true,
                        },
                    );
                }
            }
            return Err(stream_dns_setup_error(&backend_host, e));
        }
    };
    let candidates = match session_key.destination {
        Some(destination) => {
            let filtered = candidates.matching_family(destination);
            if filtered.is_empty() {
                if let Some(cb) = cb_probe.current_breaker(
                    circuit_breaker_cache,
                    &proxy.namespace,
                    proxy_id,
                    cb_target_key.as_deref(),
                ) {
                    cb.settle(
                        cb_probe.take_slot(),
                        BreakerOutcome::Failure {
                            status_code: 502,
                            connection_error: true,
                        },
                    );
                }
                return Err(StreamSetupError::new(
                    StreamSetupKind::NoHealthyTargets,
                    format!("no backends in destination family for {backend_host}"),
                )
                .into());
            }
            filtered
        }
        None => candidates,
    };
    let use_dtls = proxy.effective_scheme() == BackendScheme::Dtls && !is_passthrough;
    let dtls_params = use_dtls
        .then(|| {
            cached_backend_dtls_config(
                backend_dtls_config_cache,
                proxy,
                &backend_host,
                tls_no_verify,
                crls,
                tls_ca_bundle_path,
            )
        })
        .transpose()?;
    let connect_timeout = Duration::from_millis(proxy.backend_connect_timeout_ms);
    // Backend bind/connect (and backend DTLS handshake) under the same absolute
    // deadline: a stage that started earlier has its future DROPPED at expiry,
    // so a partially completed connect or handshake is abandoned rather than
    // finished on behalf of a credential that is no longer authorizing.
    let (connected, backend_addr) = match stream_udp_setup_stage_under_authorization(
        auth_deadline,
        auth_latch,
        setup_metadata,
        UDP_SESSION_SETUP_CONTEXT,
        || cb_probe.release_neutral(),
        || {
            connect_udp_backend_candidates(
                &candidates,
                backend_port,
                connect_timeout,
                dtls_params,
                node_waypoint_source
                    .as_ref()
                    .map(|_| crate::ebpf::NODE_WAYPOINT_INBOUND_AUTH_MARK),
            )
        },
    )
    .await?
    {
        Ok(connected) => connected,
        Err(error) => {
            if let Some(cb) = cb_probe.current_breaker(
                circuit_breaker_cache,
                &proxy.namespace,
                proxy_id,
                cb_target_key.as_deref(),
            ) {
                cb.settle(
                    cb_probe.take_slot(),
                    BreakerOutcome::Failure {
                        status_code: 502,
                        connection_error: true,
                    },
                );
            }
            return Err(error);
        }
    };
    let resolved_ip = backend_addr.ip();
    progress.record_backend_resolved_ip(resolved_ip);
    let (backend_socket, dtls_conn) = match connected {
        ConnectedUdpBackend::Plain(socket) => (Some(Arc::new(socket)), None),
        ConnectedUdpBackend::Dtls(connection) => (None, Some(Arc::new(connection))),
    };

    // Synchronous work between the await points above is invisible to the
    // deadline arms, so re-read the absolute plan before ANY backend success is
    // recorded and before this session is COMMITTED — inserted into the session
    // map, given a reply task, or handed its first backend send (issue #3816).
    // Returning here releases everything this setup claimed: the HALF_OPEN
    // probe slot goes back NEUTRALLY, the caller's session-slot reservation is
    // released by its own guard (it is disarmed only on success), no overload
    // `ConnectionGuard` was taken yet, and the backend socket / DTLS connection
    // just established is closed and dropped — so no detached producer remains
    // and no application datagram is ever forwarded.
    if let Some(termination) =
        udp_authorization_expired_before_commit(auth_deadline, tokio::time::Instant::now())
    {
        cb_probe.release_neutral();
        settle_stream_udp_auth_expiry(termination, auth_latch, setup_metadata);
        if let Some(ref dtls) = dtls_conn {
            dtls.close().await;
        }
        return Err(udp_authorization_expired_error());
    }

    // Record circuit breaker success — backend socket established.
    if let Some(cb) = cb_probe.current_breaker(
        circuit_breaker_cache,
        &proxy.namespace,
        proxy_id,
        cb_target_key.as_deref(),
    ) {
        cb.settle(cb_probe.take_slot(), BreakerOutcome::Success);
    }

    // Admission preceded DNS and backend setup. Re-check immediately before
    // publishing the session so a registry/slice change during those awaits
    // cannot forward the retained first datagram under stale evidence.
    if let Some(source) = node_waypoint_source.as_ref()
        && let Err(refusal) = source.revalidate(source.ingress_ifindex, client_addr.ip())
    {
        lb_setup_failure.disarm();
        if let Some(dtls) = dtls_conn {
            dtls.close().await;
        }
        source
            .scoping
            .index
            .warn_refusal(proxy_id, client_ip.as_ref(), refusal);
        return Err(anyhow::anyhow!(
            "NodeWaypoint UDP source attribution changed during session setup ({})",
            refusal.as_str()
        ));
    }
    if let Some(destination) = node_waypoint_destination.as_ref()
        && let Err(refusal) = destination.revalidate()
    {
        lb_setup_failure.disarm();
        if let Some(dtls) = dtls_conn {
            dtls.close().await;
        }
        destination.router.warn_refusal(proxy_id, refusal);
        return Err(anyhow::anyhow!(
            "NodeWaypoint UDP destination ownership changed during session setup ({})",
            refusal.as_str()
        ));
    }

    let now = coarse_epoch_millis();
    let connected_wall_at = crate::time_compat::UtcTimestamp::now();
    let (consumer_username, principal_origin) = stream_ctx.summary_identity();
    let auth_method = stream_ctx.auth_method;
    let datagram_client_ip = Arc::clone(&client_ip);
    let datagram_proxy_id: Arc<str> = Arc::from(proxy_id);
    let datagram_proxy_name: Option<Arc<str>> = proxy_name.as_deref().map(Arc::from);
    let (metadata, correlation_ids) = stream_ctx.take_metadata_with_correlation_ids();
    let (hook_ingress_tx, hook_ingress_rx) = if datagram_plugins.is_empty() {
        (None, None)
    } else {
        let (tx, rx) = mpsc::channel(SESSION_HOOK_INGRESS_MAX_DATAGRAMS);
        (Some(tx), Some(rx))
    };
    let hook_ingress_queued_bytes = Arc::new(AtomicUsize::new(0));
    if crate::udp_amplification::factor_is_unlimited(proxy.udp_max_response_amplification_factor) {
        crate::udp_amplification::record_policy_unlimited();
    }
    let session = Arc::new(UdpSession {
        backend_socket: backend_socket.clone().map(UdpBackendSocket),
        dtls_conn: dtls_conn.clone(),
        last_activity: AtomicU64::new(now),
        created_at: AtomicU64::new(now),
        connected_wall_at,
        expired: std::sync::atomic::AtomicBool::new(false),
        bytes_sent: AtomicU64::new(0),
        bytes_received: crossbeam_utils::CachePadded::new(AtomicU64::new(0)),
        // Start without credit: the first datagram, like every follow-up, earns
        // its budget in forward_client_datagram_commit before the backend send.
        // Seeding it here as well would grant the first request twice.
        response_budget_remaining: crossbeam_utils::CachePadded::new(AtomicU64::new(0)),
        amplification_factor: proxy.udp_max_response_amplification_factor,
        backend_target: format!("{}:{}", backend_host, backend_port),
        route_target: Some(std::sync::Mutex::new(SessionTarget::new(
            epoch,
            proxy,
            &backend_host,
            backend_port,
        ))),
        backend_resolved_ip: resolved_ip.to_string(),
        sni_hostname: stream_ctx.sni_hostname.clone(),
        consumer_username,
        principal_origin,
        auth_method,
        metadata: std::sync::Mutex::new(metadata),
        plugin_trigger_decisions: stream_ctx.plugin_trigger_decisions(),
        correlation_ids,
        local_addr: std::sync::OnceLock::new(),
        node_waypoint_destination,
        node_waypoint_source,
        plugins: crate::proxy::relay_shards::DropArcOnMainRuntime::new(Arc::clone(&plugins)),
        datagram_plugins: Arc::clone(&datagram_plugins),
        datagram_policy_fence: Some(UdpDatagramPolicyFence::new(
            Arc::clone(request_epoch),
            epoch,
            &proxy_namespace,
            proxy_id,
            Arc::clone(&plugins),
        )),
        datagram_client_ip: Arc::clone(&datagram_client_ip),
        datagram_client_addr: udp_session_client_addr(identity.resolved()),
        forwarded_client: identity.forwarded,
        datagram_proxy_id: Arc::clone(&datagram_proxy_id),
        datagram_proxy_name: datagram_proxy_name.clone(),
        datagram_payload_kind: if is_passthrough {
            StreamBytesKind::EncryptedWire
        } else {
            StreamBytesKind::PlaintextWire
        },
        proxy_id: proxy_id.to_string(),
        proxy_name: proxy_name.clone(),
        proxy_lifecycle_generation: stream_ctx.proxy_lifecycle_generation,
        proxy_namespace: proxy_namespace.clone(),
        backend_scheme,
        listen_port,
        idle_timeout_ms: proxy.udp_idle_timeout_seconds.saturating_mul(1000),
        stop_reply_task: std::sync::atomic::AtomicBool::new(false),
        stop_notify: Arc::new(tokio::sync::Notify::new()),
        // Increment OverloadState.active_connections for each accepted UDP
        // session so per-session pressure shedding works the same as TCP/H3.
        // Decrements automatically on session drop (idle expiry, backend
        // disconnect, listener shutdown).
        overload_guard: std::sync::Mutex::new(Some(crate::overload::ConnectionGuard::new(
            overload,
        ))),
        lb_guard: std::sync::Mutex::new(Some(lb_guard)),
        per_ip_guard: std::sync::Mutex::new(per_ip_guard),
        hook_ingress_tx: std::sync::Mutex::new(hook_ingress_tx),
        hook_ingress_queued_bytes,
        hook_ingress_stop_notify: Arc::new(tokio::sync::Notify::new()),
        setup_stop_notify: tokio::sync::Notify::new(),
        egress_tx: std::sync::Mutex::new(None),
        egress_inflight: AtomicUsize::new(0),
        egress_queued_bytes: AtomicUsize::new(0),
        egress_closed: std::sync::atomic::AtomicBool::new(false),
        // The SAME latch the setup stages above used, so the setup phase, the
        // client→backend direction, and the backend reply task settle exactly
        // one termination between them.
        authorization: auth_deadline.map(|plan| UdpSessionAuthorization {
            plan,
            latch: auth_latch.clone(),
        }),
    });

    // Recheck the overload / stale-CP admission fence at the exact publication
    // boundary (before launching any hook worker or inserting into `sessions`)
    // so an async setup that crossed into overload or stale CP state cannot
    // publish a new session. Disarm `lb_setup_failure` because gateway
    // admission refusal is not a backend fault.
    if refuse_new_udp_source(overload) {
        lb_setup_failure.disarm();
        if let Some(dtls) = dtls_conn {
            dtls.close().await;
        }
        return Err(anyhow::anyhow!(
            "UDP session refused before publication: overload or stale configuration"
        ));
    }

    if let Some(rx) = hook_ingress_rx {
        spawn_session_hook_ingress_worker(
            Arc::clone(&session),
            rx,
            Arc::clone(metrics),
            client_addr,
        );
    }

    sessions.insert(session_key.clone(), session.clone());
    // Publication boundary. From here the session owns every summary for this
    // flow, including the error the spawned setup task may still observe, so
    // setup must never emit again even if the session is removed first.
    progress.mark_published();
    // Note: active_sessions is reserved by `process_new_session_datagram`
    // after admission, before it calls create_session, avoiding TOCTOU races.
    metrics.total_sessions.fetch_add(1, Ordering::Relaxed);

    debug!(
        proxy_id = %proxy_id,
        client = %udp_client_log_addr(client_addr),
        backend = %backend_addr,
        "New UDP session created"
    );

    // Spawn backend → client reply forwarder with batch recv optimization.
    let frontend = frontend_socket.clone();
    let reply_session = session.clone();
    let reply_proxy_id = proxy_id.to_string();
    let reply_metrics = metrics.clone();
    let reply_sessions = sessions.clone();
    let reply_dtls = dtls_conn;
    let reply_proxy_name = proxy_name.clone();
    let reply_proxy_namespace = proxy_namespace.clone();
    let reply_backend_scheme = backend_scheme;
    let reply_amplification_factor = proxy.udp_max_response_amplification_factor;
    let reply_adaptive_handle =
        adaptive_buffer.proxy_handle(&reply_proxy_namespace, &reply_proxy_id);
    let reply_dgram_client_ip = Arc::clone(&datagram_client_ip);
    let reply_dgram_proxy_id = Arc::clone(&datagram_proxy_id);
    let reply_dgram_proxy_name = datagram_proxy_name;
    let reply_listen_port = listen_port;
    let reply_stop_notify = Arc::clone(&session.stop_notify);
    // Absolute authorization plan for the backend→client direction. Armed once
    // below, never refreshed by relayed datagrams.
    let reply_authorization_plan = session
        .authorization
        .as_ref()
        .map(|authorization| authorization.plan);
    let mut reply_listener_shutdown = listener_shutdown.clone();
    let mut reply_global_shutdown = global_shutdown.cloned();
    let is_dtls = reply_dtls.is_some();
    #[cfg(target_os = "linux")]
    let reply_udp_gso = udp_gso_enabled;
    #[cfg(not(target_os = "linux"))]
    let _ = udp_gso_enabled;
    tokio::spawn(async move {
        // Authorization arm for the backend→client direction, armed ONCE here
        // rather than per receive, so no per-datagram timer is registered
        // (issue #3816). An unauthenticated session leaves the arm unpolled:
        // `reply_authorization_plan` is `None`, so
        // `udp_reply_recv_until_stop_or_expiry` takes the previous code path
        // verbatim. Boxed to keep the spawned task's frame small.
        let mut reply_authorization_deadline = Box::pin(tokio::time::sleep_until(
            reply_authorization_plan.map_or_else(tokio::time::Instant::now, |plan| plan.at),
        ));

        // Third tuple element carries the DisconnectCause so the final
        // metric-emitting branch preserves client-side vs backend-side
        // attribution (backend recv failures vs. client send failures both
        // terminate this task, and mislabeling them skews cause-based
        // alerting).
        let mut disconnect_error: Option<(
            String,
            crate::retry::ErrorClass,
            crate::plugins::DisconnectCause,
            crate::plugins::Direction,
        )> = None;

        #[cfg(target_os = "linux")]
        let handled_linux_plain_udp = !is_dtls && backend_socket.is_some();
        #[cfg(not(target_os = "linux"))]
        let handled_linux_plain_udp = false;

        #[cfg(target_os = "linux")]
        if handled_linux_plain_udp {
            let sock = backend_socket
                .as_ref()
                .expect("checked backend_socket.is_some()");
            use std::os::unix::io::AsRawFd;

            const BACKEND_RECV_INITIAL_SLOTS: usize = 2;
            const BACKEND_RECV_BURST_SLOTS: usize = 4;
            let backend_fd = sock.as_raw_fd();
            let frontend_fd = frontend.as_raw_fd();
            let mut backend_recv =
                super::udp_batch::BackendRecvBatch::new(BACKEND_RECV_INITIAL_SLOTS);
            // Prebuild destination sockaddr once for the session's lifetime.
            let (prebuilt_dest, prebuilt_dest_len) =
                super::udp_batch::std_to_sockaddr_storage(client_addr);
            let frontend_bind_ip = frontend
                .local_addr()
                .ok()
                .map(|a| a.ip())
                .filter(|ip| !ip.is_unspecified());
            // Cache whether IP(v6)_PKTINFO cmsg is needed on replies for this
            // session once `reply_session.local_addr` is populated. Always
            // preserve cmsg for NodeWaypoint sessions and wildcard-bound
            // non-canonical destinations (including secondary loopback aliases
            // like 127.0.0.2). Skip redundant cmsg — enabling direct
            // `sendto(2)` instead of `sendmsg(2)` + kernel `ip_cmsg_send` FIB
            // validation — when the socket is already bound to `local.ip` or
            // the flow is canonical loopback `(127.0.0.1, 127.0.0.1)` /
            // `(::1, ::1)`.
            let mut pktinfo_resolved = false;
            let mut session_local_ip: Option<crate::socket_opts::PktinfoLocal> = None;
            let mut prebuilt_cmsg: Option<crate::socket_opts::PrebuiltPktinfoCmsg> = None;
            // Lazily allocate GSO and sendmmsg batch buffers ONLY if this
            // session observes multi-packet backend reply bursts, avoiding
            // ~82 KiB of upfront working-set overhead per session.
            let mut send_batch: Option<super::udp_batch::SendMmsgBatch> = None;
            let mut gso_batch: Option<super::udp_batch::GsoBatchBuf> = None;
            let mut gso_failed = false;

            // Register per-session stop waiter and listener/global shutdown
            // cancellation ONCE outside `'reply_linux: loop`. Re-creating and
            // dropping `watch::Receiver::changed()` on every reply datagram
            // acquires the shared `watch::Notify` mutex twice per packet across
            // all concurrent reply tasks (~480k cross-core locks/sec at 120k RPS).
            let already_shutting_down = *reply_listener_shutdown.borrow()
                || reply_global_shutdown
                    .as_ref()
                    .is_some_and(|rx| *rx.borrow());

            if !already_shutting_down {
                let stop_notified = reply_stop_notify.notified();
                tokio::pin!(stop_notified);
                // Register before the stop-flag load (same register-then-check
                // discipline as `udp_reply_recv_until_stop`).
                stop_notified.as_mut().enable();

                let mut commit_listener_shutdown = reply_listener_shutdown.clone();
                let _ = commit_listener_shutdown.borrow_and_update();
                let mut commit_global_shutdown = reply_global_shutdown.clone();
                if let Some(ref mut rx) = commit_global_shutdown {
                    let _ = rx.borrow_and_update();
                }
                let shutdown_cancel = udp_reply_shutdown_cancel(
                    &mut reply_listener_shutdown,
                    &mut reply_global_shutdown,
                );
                tokio::pin!(shutdown_cancel);

                'reply_linux: loop {
                    if reply_session.stop_reply_task.load(Ordering::Acquire) {
                        break 'reply_linux;
                    }
                    if let Some(plan) = reply_authorization_plan
                        && tokio::time::Instant::now() >= plan.at
                    {
                        reply_session.settle_authorization_expiry(plan.termination);
                        if let Some(ref mut g) = gso_batch {
                            g.discard();
                        }
                        if let Some(ref mut s) = send_batch {
                            s.discard();
                        }
                        break 'reply_linux;
                    }

                    let ready_res: Result<tokio::io::Ready, std::io::Error> = tokio::select! {
                        biased;
                        () = reply_authorization_deadline.as_mut(), if reply_authorization_plan.is_some() => {
                            let plan = reply_authorization_plan.expect("guarded by if");
                            reply_session.settle_authorization_expiry(plan.termination);
                            if let Some(ref mut g) = gso_batch {
                                g.discard();
                            }
                            if let Some(ref mut s) = send_batch {
                                s.discard();
                            }
                            break 'reply_linux;
                        }
                        () = &mut stop_notified => break 'reply_linux,
                        () = &mut shutdown_cancel => break 'reply_linux,
                        ready = udp_poll!(
                            true,
                            sock.ready(
                                tokio::io::Interest::READABLE | tokio::io::Interest::ERROR
                            )
                        ) => ready,
                    };
                    let ready_flags = match ready_res {
                        Ok(r) => r,
                        Err(e) => {
                            debug!(
                                proxy_id = %reply_proxy_id,
                                client = %udp_client_log_addr(client_addr),
                                "UDP backend readable error: {}",
                                e
                            );
                            let error_message = e.to_string();
                            disconnect_error = Some((
                                error_message,
                                crate::retry::classify_boxed_error(&e),
                                crate::plugins::DisconnectCause::BackendError,
                                crate::plugins::Direction::BackendToClient,
                            ));
                            break 'reply_linux;
                        }
                    };

                    // Charge cooperative budget once per ready cycle before any
                    // drop/error/send branch so a continuously ready backend
                    // (including amplification- or hook-dropped bursts) can
                    // never monopolize a Tokio worker thread.
                    tokio::task::coop::consume_budget().await;

                    // Handle `EPOLLERR` explicitly BEFORE `try_io(READABLE)`:
                    // Tokio's `ERROR` readiness bit is sticky and `try_io(READABLE)`
                    // never clears it (returning `WouldBlock` without running the
                    // closure when `READABLE` is unset). Clearing `ERROR` via
                    // `try_io(ERROR)` and reading `SO_ERROR` via `take_error()`
                    // prevents infinite spins on ICMP errors (`ECONNREFUSED`) and
                    // immediately tears down unreachable backend sessions.
                    if ready_flags.is_error() {
                        let _ = sock.try_io(tokio::io::Interest::ERROR, || {
                            Err::<(), _>(std::io::Error::from(std::io::ErrorKind::WouldBlock))
                        });
                        match sock.take_error() {
                            Ok(Some(e)) | Err(e) => {
                                debug!(
                                    proxy_id = %reply_proxy_id,
                                    client = %udp_client_log_addr(client_addr),
                                    "UDP backend socket error: {}",
                                    e
                                );
                                disconnect_error = Some((
                                    e.to_string(),
                                    crate::retry::classify_boxed_error(&e),
                                    crate::plugins::DisconnectCause::BackendError,
                                    crate::plugins::Direction::BackendToClient,
                                ));
                                break 'reply_linux;
                            }
                            Ok(None) => {
                                if !ready_flags.is_readable() {
                                    continue 'reply_linux;
                                }
                            }
                        }
                    }

                    // Single recvmmsg(max=recv_max): when 0 < n < recv_max, the
                    // kernel drained the receive queue inside this syscall, so
                    // returning WouldBlock to `try_io(READABLE)` clears Tokio's
                    // cached READABLE bit without a trailing recv() syscall.
                    // Any concurrent ICMP error triggers `sk_error_report` ->
                    // `EPOLLERR` independently of `READABLE`, waking the next
                    // `ready(READABLE | ERROR)` iteration above.
                    let recv_max = backend_recv.capacity();
                    let mut received: usize = 0;
                    let mut drained_to_eagain = false;
                    let io_res = sock.try_io(tokio::io::Interest::READABLE, || match backend_recv
                        .recv(backend_fd, recv_max)
                    {
                        Ok(n) if n > 0 && n < recv_max => {
                            received = n;
                            drained_to_eagain = true;
                            Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))
                        }
                        Ok(n) => {
                            received = n;
                            Ok(())
                        }
                        Err(e) => Err(e),
                    });
                    if received == 0 {
                        match io_res {
                            Ok(()) => continue 'reply_linux,
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                continue 'reply_linux;
                            }
                            Err(e) => {
                                debug!(
                                    proxy_id = %reply_proxy_id,
                                    client = %udp_client_log_addr(client_addr),
                                    "UDP backend recv error: {}",
                                    e
                                );
                                let error_message = e.to_string();
                                disconnect_error = Some((
                                    error_message,
                                    crate::retry::classify_boxed_error(&e),
                                    crate::plugins::DisconnectCause::BackendError,
                                    crate::plugins::Direction::BackendToClient,
                                ));
                                break 'reply_linux;
                            }
                        }
                    }

                    // Refresh cached pktinfo once the listener captures a local
                    // destination address for this session.
                    if !pktinfo_resolved
                        && let Some(local) = reply_session.local_addr.get().copied()
                    {
                        pktinfo_resolved = true;
                        let is_node_waypoint = reply_session.node_waypoint_source.is_some()
                            || reply_session.node_waypoint_destination.is_some();
                        let is_bound_to_local = frontend_bind_ip == Some(local.ip);
                        let is_canonical_loopback = matches!(
                            (local.ip, client_addr.ip()),
                            (IpAddr::V4(l), IpAddr::V4(c))
                                if l == std::net::Ipv4Addr::LOCALHOST
                                    && c == std::net::Ipv4Addr::LOCALHOST
                        ) || matches!(
                            (local.ip, client_addr.ip()),
                            (IpAddr::V6(l), IpAddr::V6(c))
                                if l == std::net::Ipv6Addr::LOCALHOST
                                    && c == std::net::Ipv6Addr::LOCALHOST
                        );
                        if is_node_waypoint || (!is_bound_to_local && !is_canonical_loopback) {
                            session_local_ip = Some(local);
                            let matching = matches!(
                                (local.ip, client_addr),
                                (IpAddr::V4(_), SocketAddr::V4(_))
                                    | (IpAddr::V6(_), SocketAddr::V6(_))
                            );
                            if matching {
                                prebuilt_cmsg = crate::socket_opts::PrebuiltPktinfoCmsg::new(local);
                            }
                        }
                    }

                    // Fast path: single-datagram reply already drained to EAGAIN
                    // (100% of 1-for-1 request/response exchanges). Sends zero-copy
                    // directly from `backend_recv` without touching GSO/sendmmsg.
                    if received == 1 && drained_to_eagain {
                        let send_data = backend_recv.datagram(0);
                        let len = send_data.len();

                        if let Some(source) = reply_session.node_waypoint_source.as_ref()
                            && let Err(refusal) =
                                source.revalidate(source.ingress_ifindex, client_addr.ip())
                        {
                            source.scoping.index.warn_refusal(
                                &reply_proxy_id,
                                &udp_session_client_ip(client_addr),
                                refusal,
                            );
                            reply_session.expired.store(true, Ordering::Release);
                            disconnect_error = Some((
                                format!(
                                    "NodeWaypoint UDP source attribution no longer valid ({})",
                                    refusal.as_str()
                                ),
                                crate::retry::ErrorClass::DispatchPolicyRejected,
                                crate::plugins::DisconnectCause::RecvError,
                                crate::plugins::Direction::BackendToClient,
                            ));
                            break 'reply_linux;
                        }
                        if let Err(error) = reply_session.revalidate_destination() {
                            disconnect_error = Some((
                                error.to_string(),
                                crate::retry::ErrorClass::DispatchPolicyRejected,
                                crate::plugins::DisconnectCause::RecvError,
                                crate::plugins::Direction::BackendToClient,
                            ));
                            break 'reply_linux;
                        }
                        if let Some(termination) =
                            udp_reply_expired_at_commit(reply_authorization_plan)
                        {
                            reply_session.settle_authorization_expiry(termination);
                            break 'reply_linux;
                        }
                        if !admit_udp_response(
                            &reply_session.response_budget_remaining,
                            reply_amplification_factor,
                            len as u64,
                            &reply_proxy_id,
                            reply_listen_port,
                        ) {
                            continue 'reply_linux;
                        }
                        if !reply_session.datagram_plugins.is_empty() {
                            let ctx = UdpDatagramContext {
                                client_ip: reply_dgram_client_ip.clone(),
                                client_ip_addr: reply_session.datagram_client_addr,
                                proxy_id: reply_dgram_proxy_id.clone(),
                                proxy_name: reply_dgram_proxy_name.clone(),
                                listen_port: reply_listen_port,
                                datagram_size: len,
                                direction: UdpDatagramDirection::BackendToClient,
                                payload: send_data,
                                payload_kind: reply_session.datagram_payload_kind,
                                metadata_sink: Some(UdpMetadataSink::new(&reply_session.metadata)),
                                admission_datagram: false,
                            };
                            match udp_reply_commit_after_backend_hooks(
                                reply_session.datagram_plugins.as_ref(),
                                &ctx,
                                reply_authorization_plan,
                            )
                            .await
                            {
                                UdpReplyDatagramCommit::Drop => continue 'reply_linux,
                                UdpReplyDatagramCommit::AuthorizationExpired(termination) => {
                                    reply_session.settle_authorization_expiry(termination);
                                    break 'reply_linux;
                                }
                                UdpReplyDatagramCommit::Commit => {}
                            }
                            if let Some(source) = reply_session.node_waypoint_source.as_ref()
                                && let Err(refusal) =
                                    source.revalidate(source.ingress_ifindex, client_addr.ip())
                            {
                                source.scoping.index.warn_refusal(
                                    &reply_proxy_id,
                                    &udp_session_client_ip(client_addr),
                                    refusal,
                                );
                                reply_session.expired.store(true, Ordering::Release);
                                disconnect_error = Some((
                                    format!(
                                        "NodeWaypoint UDP source attribution changed while response \
                                     policy hooks ran ({})",
                                        refusal.as_str()
                                    ),
                                    crate::retry::ErrorClass::DispatchPolicyRejected,
                                    crate::plugins::DisconnectCause::RecvError,
                                    crate::plugins::Direction::BackendToClient,
                                ));
                                break 'reply_linux;
                            }
                            if let Err(error) = reply_session.revalidate_destination() {
                                disconnect_error = Some((
                                    error.to_string(),
                                    crate::retry::ErrorClass::DispatchPolicyRejected,
                                    crate::plugins::DisconnectCause::RecvError,
                                    crate::plugins::Direction::BackendToClient,
                                ));
                                break 'reply_linux;
                            }
                        }

                        // Final pre-send commit boundary: check stop, lock-free
                        // shutdown, and authorization expiry right before the
                        // syscall even after response hooks returned `Commit`
                        // (the timer wheel can lag under load).
                        if reply_session.stop_reply_task.load(Ordering::Acquire)
                            || shutdown_watch_triggered(&commit_listener_shutdown)
                            || commit_global_shutdown
                                .as_ref()
                                .is_some_and(shutdown_watch_triggered)
                        {
                            break 'reply_linux;
                        }
                        if let Some(termination) =
                            udp_reply_expired_at_commit(reply_authorization_plan)
                        {
                            reply_session.settle_authorization_expiry(termination);
                            break 'reply_linux;
                        }

                        let send_res = crate::socket_opts::send_with_prebuilt_pktinfo(
                            frontend_fd,
                            send_data,
                            &prebuilt_dest,
                            prebuilt_dest_len,
                            prebuilt_cmsg.as_ref(),
                        );
                        #[cfg(feature = "bench-udp-profile")]
                        {
                            crate::udp_profile::batch_count(
                                crate::udp_profile::Direction::Reply,
                                BatchField::DirectCalls,
                                1,
                            );
                            crate::udp_profile::direct_outcome(&send_res);
                        }
                        let mut sent_ok = true;
                        match send_res {
                            Ok(_) => {}
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                // Frontend backpressure retry: run the real send
                                // inside `try_io(WRITABLE)` so EAGAIN and Tokio's
                                // tick-guarded readiness clear share ONE atomic
                                // snapshot (never erasing an intervening EPOLLOUT),
                                // checking stop/shutdown/policy/expiry before every
                                // attempt and racing `writable()` against the
                                // single-armed deadline, stop, and shutdown.
                                'singleton_retry: loop {
                                    if reply_session.stop_reply_task.load(Ordering::Acquire)
                                        || shutdown_watch_triggered(&commit_listener_shutdown)
                                        || commit_global_shutdown
                                            .as_ref()
                                            .is_some_and(shutdown_watch_triggered)
                                    {
                                        break 'reply_linux;
                                    }
                                    if let Some(source) =
                                        reply_session.node_waypoint_source.as_ref()
                                        && let Err(refusal) = source
                                            .revalidate(source.ingress_ifindex, client_addr.ip())
                                    {
                                        source.scoping.index.warn_refusal(
                                            &reply_proxy_id,
                                            &udp_session_client_ip(client_addr),
                                            refusal,
                                        );
                                        reply_session.expired.store(true, Ordering::Release);
                                        disconnect_error = Some((
                                            format!(
                                                "NodeWaypoint UDP source attribution no longer valid ({})",
                                                refusal.as_str()
                                            ),
                                            crate::retry::ErrorClass::DispatchPolicyRejected,
                                            crate::plugins::DisconnectCause::RecvError,
                                            crate::plugins::Direction::BackendToClient,
                                        ));
                                        break 'reply_linux;
                                    }
                                    if let Err(error) = reply_session.revalidate_destination() {
                                        disconnect_error = Some((
                                            error.to_string(),
                                            crate::retry::ErrorClass::DispatchPolicyRejected,
                                            crate::plugins::DisconnectCause::RecvError,
                                            crate::plugins::Direction::BackendToClient,
                                        ));
                                        break 'reply_linux;
                                    }
                                    if let Some(termination) =
                                        udp_reply_expired_at_commit(reply_authorization_plan)
                                    {
                                        reply_session.settle_authorization_expiry(termination);
                                        break 'reply_linux;
                                    }
                                    let retry_res =
                                        frontend.try_io(tokio::io::Interest::WRITABLE, || {
                                            crate::socket_opts::send_with_prebuilt_pktinfo(
                                                frontend_fd,
                                                send_data,
                                                &prebuilt_dest,
                                                prebuilt_dest_len,
                                                prebuilt_cmsg.as_ref(),
                                            )
                                        });
                                    #[cfg(feature = "bench-udp-profile")]
                                    {
                                        crate::udp_profile::batch_count(
                                            crate::udp_profile::Direction::Reply,
                                            BatchField::DirectCalls,
                                            1,
                                        );
                                        crate::udp_profile::direct_outcome(&retry_res);
                                    }
                                    match retry_res {
                                        Ok(_) => break 'singleton_retry,
                                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                            let writable_res = tokio::select! {
                                                biased;
                                                () = reply_authorization_deadline.as_mut(), if reply_authorization_plan.is_some() => {
                                                    let plan = reply_authorization_plan.expect("guarded by if");
                                                    reply_session.settle_authorization_expiry(plan.termination);
                                                    break 'reply_linux;
                                                }
                                                () = &mut stop_notified => break 'reply_linux,
                                                () = &mut shutdown_cancel => break 'reply_linux,
                                                w = frontend.writable() => w,
                                            };
                                            if let Err(e) = writable_res {
                                                debug!(
                                                    proxy_id = %reply_proxy_id,
                                                    client = %udp_client_log_addr(client_addr),
                                                    "UDP frontend writable wait failed: {}",
                                                    e
                                                );
                                                sent_ok = false;
                                                disconnect_error = Some((
                                                    e.to_string(),
                                                    crate::retry::classify_boxed_error(&e),
                                                    crate::plugins::DisconnectCause::RecvError,
                                                    crate::plugins::Direction::BackendToClient,
                                                ));
                                                break 'singleton_retry;
                                            }
                                        }
                                        Err(e)
                                            if e.raw_os_error() == Some(libc::EMSGSIZE)
                                                || len > super::udp_batch::SEND_MMSG_SLOT_SIZE =>
                                        {
                                            if let Some(due) =
                                                reply_metrics.warnings.reply_send.on_event()
                                            {
                                                warn!(
                                                    proxy_id = %reply_proxy_id,
                                                    client = %udp_client_log_addr(client_addr),
                                                    size = len,
                                                    error = %e,
                                                    drops = due.total,
                                                    suppressed = due.suppressed,
                                                    "UDP singleton direct-send failed for oversized/EMSGSIZE reply; datagram lost"
                                                );
                                            }
                                            sent_ok = false;
                                            break 'singleton_retry;
                                        }
                                        Err(e) => {
                                            debug!(
                                                proxy_id = %reply_proxy_id,
                                                client = %udp_client_log_addr(client_addr),
                                                "UDP send to client failed: {}",
                                                e
                                            );
                                            sent_ok = false;
                                            disconnect_error = Some((
                                                e.to_string(),
                                                crate::retry::classify_boxed_error(&e),
                                                crate::plugins::DisconnectCause::RecvError,
                                                crate::plugins::Direction::BackendToClient,
                                            ));
                                            break 'singleton_retry;
                                        }
                                    }
                                }
                            }
                            Err(e)
                                if e.raw_os_error() == Some(libc::EMSGSIZE)
                                    || len > super::udp_batch::SEND_MMSG_SLOT_SIZE =>
                            {
                                if let Some(due) = reply_metrics.warnings.reply_send.on_event() {
                                    warn!(
                                        proxy_id = %reply_proxy_id,
                                        client = %udp_client_log_addr(client_addr),
                                        size = len,
                                        error = %e,
                                        drops = due.total,
                                        suppressed = due.suppressed,
                                        "UDP singleton direct-send failed for oversized/EMSGSIZE reply; datagram lost"
                                    );
                                }
                                sent_ok = false;
                            }
                            Err(e) => {
                                debug!(
                                    proxy_id = %reply_proxy_id,
                                    client = %udp_client_log_addr(client_addr),
                                    "UDP send to client failed: {}",
                                    e
                                );
                                sent_ok = false;
                                disconnect_error = Some((
                                    e.to_string(),
                                    crate::retry::classify_boxed_error(&e),
                                    crate::plugins::DisconnectCause::RecvError,
                                    crate::plugins::Direction::BackendToClient,
                                ));
                            }
                        }

                        reply_session
                            .bytes_received
                            .fetch_add(len as u64, Ordering::Relaxed);
                        if sent_ok {
                            let now = coarse_epoch_millis();
                            udp_count!(ReplyCounterUpdates, 4);
                            if reply_session.last_activity.load(Ordering::Relaxed) < now {
                                reply_session
                                    .last_activity
                                    .fetch_max(now, Ordering::Relaxed);
                            }
                            reply_metrics.record_datagrams_out(1, len as u64);
                        }
                        if disconnect_error.is_some() {
                            break 'reply_linux;
                        }
                        continue 'reply_linux;
                    }

                    // Multi-datagram burst path: lazily grow backend recv slots
                    // and allocate GSO / sendmmsg batch buffers on first burst.
                    if backend_recv.capacity() < BACKEND_RECV_BURST_SLOTS {
                        backend_recv.grow_to(BACKEND_RECV_BURST_SLOTS);
                    }
                    let send_batch_ref = send_batch.get_or_insert_with(|| {
                        #[cfg_attr(not(feature = "bench-udp-profile"), allow(unused_mut))]
                        let mut b = super::udp_batch::SendMmsgBatch::new(64);
                        #[cfg(feature = "bench-udp-profile")]
                        {
                            b.profile_direction = crate::udp_profile::Direction::Reply;
                        }
                        b
                    });
                    let gso_batch_ref = gso_batch.get_or_insert_with(|| {
                        #[cfg_attr(not(feature = "bench-udp-profile"), allow(unused_mut))]
                        let mut b = super::udp_batch::GsoBatchBuf::new(65535);
                        #[cfg(feature = "bench-udp-profile")]
                        {
                            b.profile_direction = crate::udp_profile::Direction::Reply;
                        }
                        b
                    });

                    let mut batch_dgrams: u64 = 0;
                    let mut batch_bytes: u64 = 0;
                    let mut batch_bytes_received: u64 = 0;
                    let mut send_drops = UdpReplySendDrops::default();
                    let batch_limit = reply_adaptive_handle.get_batch_limit();
                    let mut total_drained = received;
                    let mut cur_received = received;
                    let mut cur_drained_to_eagain = drained_to_eagain;

                    // Helper to discard unsent queued replies while still
                    // settling any datagrams already committed by mid-burst
                    // flushes before an early stop/policy/expiry exit.
                    let discard_and_settle_committed =
                        |gso_b: &mut super::udp_batch::GsoBatchBuf,
                         send_b: &mut super::udp_batch::SendMmsgBatch,
                         b_dgrams: u64,
                         b_bytes: u64,
                         b_bytes_recv: u64,
                         drops: &UdpReplySendDrops| {
                            let unsent_gso = gso_b.pending_stats();
                            let unsent_send = send_b.pending_stats();
                            gso_b.discard();
                            send_b.discard();
                            if b_bytes_recv > 0 {
                                reply_session
                                    .bytes_received
                                    .fetch_add(b_bytes_recv, Ordering::Relaxed);
                            }
                            let committed_dgrams = b_dgrams
                                .saturating_sub(unsent_gso.datagrams as u64)
                                .saturating_sub(unsent_send.datagrams as u64)
                                .saturating_sub(drops.datagrams);
                            let committed_bytes = b_bytes
                                .saturating_sub(unsent_gso.bytes as u64)
                                .saturating_sub(unsent_send.bytes as u64)
                                .saturating_sub(drops.bytes);
                            if committed_dgrams > 0 {
                                let now = coarse_epoch_millis();
                                if reply_session.last_activity.load(Ordering::Relaxed) < now {
                                    reply_session
                                        .last_activity
                                        .fetch_max(now, Ordering::Relaxed);
                                }
                                reply_metrics
                                    .record_datagrams_out(committed_dgrams, committed_bytes);
                            }
                        };

                    'burst: loop {
                        for slot_idx in 0..cur_received {
                            if let Some(termination) =
                                udp_reply_expired_at_commit(reply_authorization_plan)
                            {
                                reply_session.settle_authorization_expiry(termination);
                                discard_and_settle_committed(
                                    gso_batch_ref,
                                    send_batch_ref,
                                    batch_dgrams,
                                    batch_bytes,
                                    batch_bytes_received,
                                    &send_drops,
                                );
                                break 'reply_linux;
                            }
                            let send_data = backend_recv.datagram(slot_idx);
                            let len2 = send_data.len();

                            if let Some(source) = reply_session.node_waypoint_source.as_ref()
                                && let Err(refusal) =
                                    source.revalidate(source.ingress_ifindex, client_addr.ip())
                            {
                                source.scoping.index.warn_refusal(
                                    &reply_proxy_id,
                                    &udp_session_client_ip(client_addr),
                                    refusal,
                                );
                                reply_session.expired.store(true, Ordering::Release);
                                discard_and_settle_committed(
                                    gso_batch_ref,
                                    send_batch_ref,
                                    batch_dgrams,
                                    batch_bytes,
                                    batch_bytes_received,
                                    &send_drops,
                                );
                                disconnect_error = Some((
                                    format!(
                                        "NodeWaypoint UDP source attribution no longer valid ({})",
                                        refusal.as_str()
                                    ),
                                    crate::retry::ErrorClass::DispatchPolicyRejected,
                                    crate::plugins::DisconnectCause::RecvError,
                                    crate::plugins::Direction::BackendToClient,
                                ));
                                break 'reply_linux;
                            }
                            if let Err(error) = reply_session.revalidate_destination() {
                                discard_and_settle_committed(
                                    gso_batch_ref,
                                    send_batch_ref,
                                    batch_dgrams,
                                    batch_bytes,
                                    batch_bytes_received,
                                    &send_drops,
                                );
                                disconnect_error = Some((
                                    error.to_string(),
                                    crate::retry::ErrorClass::DispatchPolicyRejected,
                                    crate::plugins::DisconnectCause::RecvError,
                                    crate::plugins::Direction::BackendToClient,
                                ));
                                break 'reply_linux;
                            }
                            if !admit_udp_response(
                                &reply_session.response_budget_remaining,
                                reply_amplification_factor,
                                len2 as u64,
                                &reply_proxy_id,
                                reply_listen_port,
                            ) {
                                continue;
                            }
                            if !reply_session.datagram_plugins.is_empty() {
                                let ctx = UdpDatagramContext {
                                    client_ip: reply_dgram_client_ip.clone(),
                                    client_ip_addr: reply_session.datagram_client_addr,
                                    proxy_id: reply_dgram_proxy_id.clone(),
                                    proxy_name: reply_dgram_proxy_name.clone(),
                                    listen_port: reply_listen_port,
                                    datagram_size: len2,
                                    direction: UdpDatagramDirection::BackendToClient,
                                    payload: send_data,
                                    payload_kind: reply_session.datagram_payload_kind,
                                    metadata_sink: Some(UdpMetadataSink::new(
                                        &reply_session.metadata,
                                    )),
                                    admission_datagram: false,
                                };
                                match udp_reply_commit_after_backend_hooks(
                                    reply_session.datagram_plugins.as_ref(),
                                    &ctx,
                                    reply_authorization_plan,
                                )
                                .await
                                {
                                    UdpReplyDatagramCommit::Drop => continue,
                                    UdpReplyDatagramCommit::AuthorizationExpired(termination) => {
                                        reply_session.settle_authorization_expiry(termination);
                                        discard_and_settle_committed(
                                            gso_batch_ref,
                                            send_batch_ref,
                                            batch_dgrams,
                                            batch_bytes,
                                            batch_bytes_received,
                                            &send_drops,
                                        );
                                        break 'reply_linux;
                                    }
                                    UdpReplyDatagramCommit::Commit => {}
                                }
                                if let Some(source) = reply_session.node_waypoint_source.as_ref()
                                    && let Err(refusal) =
                                        source.revalidate(source.ingress_ifindex, client_addr.ip())
                                {
                                    source.scoping.index.warn_refusal(
                                        &reply_proxy_id,
                                        &udp_session_client_ip(client_addr),
                                        refusal,
                                    );
                                    reply_session.expired.store(true, Ordering::Release);
                                    discard_and_settle_committed(
                                        gso_batch_ref,
                                        send_batch_ref,
                                        batch_dgrams,
                                        batch_bytes,
                                        batch_bytes_received,
                                        &send_drops,
                                    );
                                    disconnect_error = Some((
                                        format!(
                                            "NodeWaypoint UDP source attribution changed while \
                                         response policy hooks ran ({})",
                                            refusal.as_str()
                                        ),
                                        crate::retry::ErrorClass::DispatchPolicyRejected,
                                        crate::plugins::DisconnectCause::RecvError,
                                        crate::plugins::Direction::BackendToClient,
                                    ));
                                    break 'reply_linux;
                                }
                                if let Err(error) = reply_session.revalidate_destination() {
                                    discard_and_settle_committed(
                                        gso_batch_ref,
                                        send_batch_ref,
                                        batch_dgrams,
                                        batch_bytes,
                                        batch_bytes_received,
                                        &send_drops,
                                    );
                                    disconnect_error = Some((
                                        error.to_string(),
                                        crate::retry::ErrorClass::DispatchPolicyRejected,
                                        crate::plugins::DisconnectCause::RecvError,
                                        crate::plugins::Direction::BackendToClient,
                                    ));
                                    break 'reply_linux;
                                }
                                if let Some(termination) =
                                    udp_reply_expired_at_commit(reply_authorization_plan)
                                {
                                    reply_session.settle_authorization_expiry(termination);
                                    discard_and_settle_committed(
                                        gso_batch_ref,
                                        send_batch_ref,
                                        batch_dgrams,
                                        batch_bytes,
                                        batch_bytes_received,
                                        &send_drops,
                                    );
                                    break 'reply_linux;
                                }
                            }

                            batch_bytes_received += len2 as u64;

                            let mut commit_guard = UdpReplyCommitGuard {
                                session: &reply_session,
                                metrics: &reply_metrics,
                                client_addr,
                                proxy_id: &reply_proxy_id,
                                authorization: reply_authorization_plan,
                                stop_notified: stop_notified.as_mut(),
                                listener_shutdown: &mut commit_listener_shutdown,
                                global_shutdown: &mut commit_global_shutdown,
                            };
                            let enqueue_stop = if reply_udp_gso && !gso_failed {
                                try_gso_send_or_fallback(
                                    gso_batch_ref,
                                    send_batch_ref,
                                    &frontend,
                                    client_addr,
                                    send_data,
                                    &mut gso_failed,
                                    &reply_proxy_id,
                                    session_local_ip,
                                    &mut send_drops,
                                    &mut commit_guard,
                                )
                                .await
                            } else {
                                enqueue_sendmmsg_or_direct(
                                    send_batch_ref,
                                    &frontend,
                                    client_addr,
                                    send_data,
                                    session_local_ip,
                                    &reply_proxy_id,
                                    &mut send_drops,
                                    &mut commit_guard,
                                )
                                .await
                            };
                            if let Some(stop) = enqueue_stop {
                                match stop {
                                    UdpReplyCommitStop::Stopped => {}
                                    UdpReplyCommitStop::AuthorizationExpired(termination) => {
                                        reply_session.settle_authorization_expiry(termination);
                                    }
                                    UdpReplyCommitStop::PolicyRejected(msg) => {
                                        disconnect_error = Some((
                                            msg,
                                            crate::retry::ErrorClass::DispatchPolicyRejected,
                                            crate::plugins::DisconnectCause::RecvError,
                                            crate::plugins::Direction::BackendToClient,
                                        ));
                                    }
                                }
                                discard_and_settle_committed(
                                    gso_batch_ref,
                                    send_batch_ref,
                                    batch_dgrams,
                                    batch_bytes,
                                    batch_bytes_received,
                                    &send_drops,
                                );
                                break 'reply_linux;
                            }
                            batch_dgrams += 1;
                            batch_bytes += len2 as u64;
                        }

                        if cur_drained_to_eagain || total_drained >= batch_limit {
                            break 'burst;
                        }
                        let max_this = (batch_limit - total_drained).min(backend_recv.capacity());
                        let mut next_n = 0usize;
                        let mut next_eagain = false;
                        let drain_res = sock.try_io(tokio::io::Interest::READABLE, || {
                            match backend_recv.recv(backend_fd, max_this) {
                                Ok(n) if n > 0 && n < max_this => {
                                    next_n = n;
                                    next_eagain = true;
                                    Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))
                                }
                                Ok(n) => {
                                    next_n = n;
                                    Ok(())
                                }
                                Err(e) => Err(e),
                            }
                        });
                        if next_n == 0 {
                            if let Err(e) = drain_res
                                && e.kind() != std::io::ErrorKind::WouldBlock
                            {
                                debug!(
                                    proxy_id = %reply_proxy_id,
                                    client = %udp_client_log_addr(client_addr),
                                    "UDP backend drain recv error: {}",
                                    e
                                );
                                disconnect_error = Some((
                                    e.to_string(),
                                    crate::retry::classify_boxed_error(&e),
                                    crate::plugins::DisconnectCause::BackendError,
                                    crate::plugins::Direction::BackendToClient,
                                ));
                            }
                            break 'burst;
                        }
                        total_drained += next_n;
                        cur_received = next_n;
                        cur_drained_to_eagain = next_eagain;
                    }

                    // Final revalidation + flush for the burst: enforce stop,
                    // lock-free shutdown, NodeWaypoint source + destination
                    // ownership, and authorization expiry right before emitting
                    // queued replies.
                    if reply_session.stop_reply_task.load(Ordering::Acquire)
                        || shutdown_watch_triggered(&commit_listener_shutdown)
                        || commit_global_shutdown
                            .as_ref()
                            .is_some_and(shutdown_watch_triggered)
                    {
                        discard_and_settle_committed(
                            gso_batch_ref,
                            send_batch_ref,
                            batch_dgrams,
                            batch_bytes,
                            batch_bytes_received,
                            &send_drops,
                        );
                        break 'reply_linux;
                    }
                    if let Some(source) = reply_session.node_waypoint_source.as_ref()
                        && let Err(refusal) =
                            source.revalidate(source.ingress_ifindex, client_addr.ip())
                    {
                        source.scoping.index.warn_refusal(
                            &reply_proxy_id,
                            &udp_session_client_ip(client_addr),
                            refusal,
                        );
                        reply_session.expired.store(true, Ordering::Release);
                        discard_and_settle_committed(
                            gso_batch_ref,
                            send_batch_ref,
                            batch_dgrams,
                            batch_bytes,
                            batch_bytes_received,
                            &send_drops,
                        );
                        disconnect_error = Some((
                            format!(
                                "NodeWaypoint UDP source attribution no longer valid ({})",
                                refusal.as_str()
                            ),
                            crate::retry::ErrorClass::DispatchPolicyRejected,
                            crate::plugins::DisconnectCause::RecvError,
                            crate::plugins::Direction::BackendToClient,
                        ));
                        break 'reply_linux;
                    }
                    if let Err(error) = reply_session.revalidate_destination() {
                        discard_and_settle_committed(
                            gso_batch_ref,
                            send_batch_ref,
                            batch_dgrams,
                            batch_bytes,
                            batch_bytes_received,
                            &send_drops,
                        );
                        disconnect_error = Some((
                            error.to_string(),
                            crate::retry::ErrorClass::DispatchPolicyRejected,
                            crate::plugins::DisconnectCause::RecvError,
                            crate::plugins::Direction::BackendToClient,
                        ));
                        break 'reply_linux;
                    }
                    if let Some(termination) = udp_reply_expired_at_commit(reply_authorization_plan)
                    {
                        reply_session.settle_authorization_expiry(termination);
                        discard_and_settle_committed(
                            gso_batch_ref,
                            send_batch_ref,
                            batch_dgrams,
                            batch_bytes,
                            batch_bytes_received,
                            &send_drops,
                        );
                        break 'reply_linux;
                    }
                    if reply_udp_gso && !gso_failed && !gso_batch_ref.is_empty() {
                        let flush_result = flush_gso_batch(
                            gso_batch_ref,
                            &frontend,
                            client_addr,
                            session_local_ip,
                        );
                        if let Err(e) = flush_result {
                            debug!(
                                proxy_id = %reply_proxy_id,
                                client = %udp_client_log_addr(client_addr),
                                "GSO flush failed ({}), falling back to sendmmsg",
                                e
                            );
                            gso_failed = true;
                            let mut commit_guard = UdpReplyCommitGuard {
                                session: &reply_session,
                                metrics: &reply_metrics,
                                client_addr,
                                proxy_id: &reply_proxy_id,
                                authorization: reply_authorization_plan,
                                stop_notified: stop_notified.as_mut(),
                                listener_shutdown: &mut commit_listener_shutdown,
                                global_shutdown: &mut commit_global_shutdown,
                            };
                            if let Some(stop) = drain_gso_to_sendmmsg_or_direct(
                                gso_batch_ref,
                                send_batch_ref,
                                &frontend,
                                client_addr,
                                session_local_ip,
                                &reply_proxy_id,
                                &mut send_drops,
                                &mut commit_guard,
                            )
                            .await
                            {
                                match stop {
                                    UdpReplyCommitStop::Stopped => {}
                                    UdpReplyCommitStop::AuthorizationExpired(termination) => {
                                        reply_session.settle_authorization_expiry(termination);
                                    }
                                    UdpReplyCommitStop::PolicyRejected(msg) => {
                                        disconnect_error = Some((
                                            msg,
                                            crate::retry::ErrorClass::DispatchPolicyRejected,
                                            crate::plugins::DisconnectCause::RecvError,
                                            crate::plugins::Direction::BackendToClient,
                                        ));
                                    }
                                }
                                discard_and_settle_committed(
                                    gso_batch_ref,
                                    send_batch_ref,
                                    batch_dgrams,
                                    batch_bytes,
                                    batch_bytes_received,
                                    &send_drops,
                                );
                                break 'reply_linux;
                            }
                        }
                    }
                    if !send_batch_ref.is_empty() {
                        loop {
                            if reply_session.stop_reply_task.load(Ordering::Acquire)
                                || shutdown_watch_triggered(&commit_listener_shutdown)
                                || commit_global_shutdown
                                    .as_ref()
                                    .is_some_and(shutdown_watch_triggered)
                            {
                                discard_and_settle_committed(
                                    gso_batch_ref,
                                    send_batch_ref,
                                    batch_dgrams,
                                    batch_bytes,
                                    batch_bytes_received,
                                    &send_drops,
                                );
                                break 'reply_linux;
                            }
                            if let Some(source) = reply_session.node_waypoint_source.as_ref()
                                && let Err(refusal) =
                                    source.revalidate(source.ingress_ifindex, client_addr.ip())
                            {
                                source.scoping.index.warn_refusal(
                                    &reply_proxy_id,
                                    &udp_session_client_ip(client_addr),
                                    refusal,
                                );
                                reply_session.expired.store(true, Ordering::Release);
                                discard_and_settle_committed(
                                    gso_batch_ref,
                                    send_batch_ref,
                                    batch_dgrams,
                                    batch_bytes,
                                    batch_bytes_received,
                                    &send_drops,
                                );
                                disconnect_error = Some((
                                    format!(
                                        "NodeWaypoint UDP source attribution no longer valid ({})",
                                        refusal.as_str()
                                    ),
                                    crate::retry::ErrorClass::DispatchPolicyRejected,
                                    crate::plugins::DisconnectCause::RecvError,
                                    crate::plugins::Direction::BackendToClient,
                                ));
                                break 'reply_linux;
                            }
                            if let Err(error) = reply_session.revalidate_destination() {
                                discard_and_settle_committed(
                                    gso_batch_ref,
                                    send_batch_ref,
                                    batch_dgrams,
                                    batch_bytes,
                                    batch_bytes_received,
                                    &send_drops,
                                );
                                disconnect_error = Some((
                                    error.to_string(),
                                    crate::retry::ErrorClass::DispatchPolicyRejected,
                                    crate::plugins::DisconnectCause::RecvError,
                                    crate::plugins::Direction::BackendToClient,
                                ));
                                break 'reply_linux;
                            }
                            if let Some(termination) =
                                udp_reply_expired_at_commit(reply_authorization_plan)
                            {
                                reply_session.settle_authorization_expiry(termination);
                                discard_and_settle_committed(
                                    gso_batch_ref,
                                    send_batch_ref,
                                    batch_dgrams,
                                    batch_bytes,
                                    batch_bytes_received,
                                    &send_drops,
                                );
                                break 'reply_linux;
                            }
                            match flush_sendmmsg_best_effort(
                                send_batch_ref,
                                frontend_fd,
                                &mut send_drops,
                            ) {
                                Ok(_) if send_batch_ref.is_empty() => break,
                                Ok(_) => continue,
                                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                                Err(e) if e.raw_os_error() == Some(libc::EMSGSIZE) => {
                                    if let Some(due) = reply_metrics.warnings.reply_send.on_event()
                                    {
                                        warn!(
                                            proxy_id = %reply_proxy_id,
                                            client = %udp_client_log_addr(client_addr),
                                            error = %e,
                                            drops = due.total,
                                            suppressed = due.suppressed,
                                            "UDP sendmmsg dropped oversized reply (EMSGSIZE); keeping session alive"
                                        );
                                    }
                                    break;
                                }
                                Err(e) => {
                                    debug!(
                                        proxy_id = %reply_proxy_id,
                                        client = %udp_client_log_addr(client_addr),
                                        "UDP sendmmsg to client failed: {}",
                                        e
                                    );
                                    disconnect_error = Some((
                                        e.to_string(),
                                        crate::retry::classify_boxed_error(&e),
                                        crate::plugins::DisconnectCause::RecvError,
                                        crate::plugins::Direction::BackendToClient,
                                    ));
                                    break;
                                }
                            }
                        }
                    }

                    if batch_bytes_received > 0 {
                        reply_session
                            .bytes_received
                            .fetch_add(batch_bytes_received, Ordering::Relaxed);
                    }
                    let settled_dgrams = batch_dgrams.saturating_sub(send_drops.datagrams);
                    let settled_bytes = batch_bytes.saturating_sub(send_drops.bytes);
                    if settled_dgrams > 0 {
                        let now = coarse_epoch_millis();
                        udp_count!(ReplyCounterUpdates, 4);
                        if reply_session.last_activity.load(Ordering::Relaxed) < now {
                            reply_session
                                .last_activity
                                .fetch_max(now, Ordering::Relaxed);
                        }
                        reply_metrics.record_datagrams_out(settled_dgrams, settled_bytes);
                    }
                    if disconnect_error.is_some() {
                        break 'reply_linux;
                    }
                }
            }
        }
        if !handled_linux_plain_udp {
            let mut buf = vec![0u8; MAX_UDP_DATAGRAM_SIZE];
            // Pre-allocate sendmmsg batch for batched client replies (Linux only).
            #[cfg(target_os = "linux")]
            let mut send_batch = super::udp_batch::SendMmsgBatch::new(64);
            #[cfg(all(target_os = "linux", feature = "bench-udp-profile"))]
            {
                send_batch.profile_direction = crate::udp_profile::Direction::Reply;
            }
            // Pre-allocate GSO batch buffer for concatenating same-size datagrams (Linux only).
            // GSO is preferred over sendmmsg when available — fewer syscalls for same-size bursts.
            #[cfg(target_os = "linux")]
            let mut gso_batch = super::udp_batch::GsoBatchBuf::new(65535);
            #[cfg(all(target_os = "linux", feature = "bench-udp-profile"))]
            {
                gso_batch.profile_direction = crate::udp_profile::Direction::Reply;
            }
            // Track whether GSO send has failed, to avoid retrying on kernels that don't support it.
            #[cfg(target_os = "linux")]
            let mut gso_failed = false;
            'reply: loop {
                // Listener/global shutdown may already be set. `borrow()` does not
                // mark the value seen: an already-`true` value breaks here, and an
                // unchanged one parks the cancel future in `changed()`.
                if *reply_listener_shutdown.borrow()
                    || reply_global_shutdown
                        .as_ref()
                        .is_some_and(|rx| *rx.borrow())
                {
                    break;
                }

                // Read from backend — via DTLS (channel-based) or raw UDP
                // (socket-based). Both paths share `udp_reply_recv_until_stop`
                // so the register-then-check stop ordering cannot drift from the
                // deterministic unit tests.
                let (data_slice, data_vec);
                let len;
                if let Some(ref dtls) = reply_dtls {
                    let recv_result = udp_reply_recv_until_stop_or_expiry(
                        &reply_session.stop_reply_task,
                        reply_stop_notify.as_ref(),
                        reply_authorization_plan,
                        &mut reply_authorization_deadline,
                        udp_poll!(true, dtls.recv()),
                        udp_reply_shutdown_cancel(
                            &mut reply_listener_shutdown,
                            &mut reply_global_shutdown,
                        ),
                    )
                    .await;
                    match recv_result {
                        UdpReplyRecvOutcome::Stopped => break,
                        UdpReplyRecvOutcome::AuthorizationExpired(termination) => {
                            // Settle once, discard any payload that never reached
                            // the client, then fall through to the shared exit
                            // path: it closes the backend connection, marks this
                            // generation expired, closes the hook-ingress channel,
                            // removes only this exact generation, and releases the
                            // overload guard and active-session count.
                            reply_session.settle_authorization_expiry(termination);
                            #[cfg(target_os = "linux")]
                            {
                                gso_batch.discard();
                                send_batch.discard();
                            }
                            break 'reply;
                        }
                        UdpReplyRecvOutcome::Received(Ok(d)) => {
                            len = d.len();
                            data_vec = Some(d);
                            data_slice = None;
                        }
                        UdpReplyRecvOutcome::Received(Err(e)) => {
                            debug!(
                                proxy_id = %reply_proxy_id,
                                client = %udp_client_log_addr(client_addr),
                                "UDP backend DTLS recv error: {}",
                                e
                            );
                            let error_message = e.to_string();
                            disconnect_error = Some((
                                error_message.clone(),
                                crate::retry::classify_boxed_error(e.as_ref()),
                                crate::plugins::DisconnectCause::BackendError,
                                crate::plugins::Direction::BackendToClient,
                            ));
                            break;
                        }
                    }
                } else if let Some(ref sock) = backend_socket {
                    let recv_result = udp_reply_recv_until_stop_or_expiry(
                        &reply_session.stop_reply_task,
                        reply_stop_notify.as_ref(),
                        reply_authorization_plan,
                        &mut reply_authorization_deadline,
                        udp_poll!(true, sock.recv(&mut buf)),
                        udp_reply_shutdown_cancel(
                            &mut reply_listener_shutdown,
                            &mut reply_global_shutdown,
                        ),
                    )
                    .await;
                    match recv_result {
                        UdpReplyRecvOutcome::Stopped => break,
                        UdpReplyRecvOutcome::AuthorizationExpired(termination) => {
                            // Same shared exit path as the DTLS-backend arm above.
                            reply_session.settle_authorization_expiry(termination);
                            #[cfg(target_os = "linux")]
                            {
                                gso_batch.discard();
                                send_batch.discard();
                            }
                            break 'reply;
                        }
                        UdpReplyRecvOutcome::Received(Ok(n)) => {
                            len = n;
                            data_vec = None;
                            data_slice = Some(&buf[..n]);
                        }
                        UdpReplyRecvOutcome::Received(Err(e)) => {
                            debug!(
                                proxy_id = %reply_proxy_id,
                                client = %udp_client_log_addr(client_addr),
                                "UDP backend recv error: {}",
                                e
                            );
                            let error_message = e.to_string();
                            disconnect_error = Some((
                                error_message.clone(),
                                crate::retry::classify_boxed_error(&e),
                                crate::plugins::DisconnectCause::BackendError,
                                crate::plugins::Direction::BackendToClient,
                            ));
                            break;
                        }
                    }
                } else {
                    break;
                };

                let send_data = if let Some(ref d) = data_vec {
                    d.as_slice()
                } else if let Some(d) = data_slice {
                    d
                } else {
                    break;
                };

                // A backend reply can outlive the client datagram that created the
                // session. Revalidate before EVERY reply so pod deletion, identity
                // rotation, or interface/address reuse cannot deliver stale-session
                // data to a new workload that inherited the peer tuple.
                if let Some(source) = reply_session.node_waypoint_source.as_ref()
                    && let Err(refusal) =
                        source.revalidate(source.ingress_ifindex, client_addr.ip())
                {
                    source.scoping.index.warn_refusal(
                        &reply_proxy_id,
                        &udp_session_client_ip(client_addr),
                        refusal,
                    );
                    reply_session.expired.store(true, Ordering::Release);
                    disconnect_error = Some((
                        format!(
                            "NodeWaypoint UDP source attribution no longer valid ({})",
                            refusal.as_str()
                        ),
                        crate::retry::ErrorClass::DispatchPolicyRejected,
                        crate::plugins::DisconnectCause::RecvError,
                        crate::plugins::Direction::BackendToClient,
                    ));
                    break;
                }
                if let Err(error) = reply_session.revalidate_destination() {
                    disconnect_error = Some((
                        error.to_string(),
                        crate::retry::ErrorClass::DispatchPolicyRejected,
                        crate::plugins::DisconnectCause::RecvError,
                        crate::plugins::Direction::BackendToClient,
                    ));
                    break;
                }
                // Recheck immediately after the receive returns, before any
                // processing or client send: a datagram that won the receive race
                // just before expiry must not be forwarded once the credential no
                // longer authorizes the session.
                if let Some(termination) = udp_reply_expired_at_commit(reply_authorization_plan) {
                    reply_session.settle_authorization_expiry(termination);
                    #[cfg(target_os = "linux")]
                    {
                        gso_batch.discard();
                        send_batch.discard();
                    }
                    break 'reply;
                }

                // Amplification factor check: drop backend responses that exceed
                // the remaining per-request byte budget (cumulative across replies).
                if !admit_udp_response(
                    &reply_session.response_budget_remaining,
                    reply_amplification_factor,
                    len as u64,
                    &reply_proxy_id,
                    reply_listen_port,
                ) {
                    continue; // Drop this response datagram, continue receiving
                }

                // Run backend→client per-datagram plugin hooks raced against the
                // same absolute plan. A hook that stays pending past the deadline
                // is cancelled immediately; the payload is not delivered.
                if !reply_session.datagram_plugins.is_empty() {
                    let ctx = UdpDatagramContext {
                        client_ip: reply_dgram_client_ip.clone(),
                        client_ip_addr: reply_session.datagram_client_addr,
                        proxy_id: reply_dgram_proxy_id.clone(),
                        proxy_name: reply_dgram_proxy_name.clone(),
                        listen_port: reply_listen_port,
                        datagram_size: len,
                        direction: UdpDatagramDirection::BackendToClient,
                        payload: send_data,
                        payload_kind: reply_session.datagram_payload_kind,
                        metadata_sink: Some(UdpMetadataSink::new(&reply_session.metadata)),
                        admission_datagram: false,
                    };
                    match udp_reply_commit_after_backend_hooks(
                        reply_session.datagram_plugins.as_ref(),
                        &ctx,
                        reply_authorization_plan,
                    )
                    .await
                    {
                        UdpReplyDatagramCommit::Drop => continue, // Silent drop
                        UdpReplyDatagramCommit::AuthorizationExpired(termination) => {
                            reply_session.settle_authorization_expiry(termination);
                            #[cfg(target_os = "linux")]
                            {
                                gso_batch.discard();
                                send_batch.discard();
                            }
                            break 'reply;
                        }
                        UdpReplyDatagramCommit::Commit => {}
                    }
                } else if let Some(termination) =
                    udp_reply_expired_at_commit(reply_authorization_plan)
                {
                    reply_session.settle_authorization_expiry(termination);
                    #[cfg(target_os = "linux")]
                    {
                        gso_batch.discard();
                        send_batch.discard();
                    }
                    break 'reply;
                }

                // Response hooks may await arbitrary I/O. Revalidate at the last
                // boundary before the client send so churn cannot deliver a stale
                // reply to a workload that inherited the peer tuple.
                if let Some(source) = reply_session.node_waypoint_source.as_ref()
                    && let Err(refusal) =
                        source.revalidate(source.ingress_ifindex, client_addr.ip())
                {
                    source.scoping.index.warn_refusal(
                        &reply_proxy_id,
                        &udp_session_client_ip(client_addr),
                        refusal,
                    );
                    reply_session.expired.store(true, Ordering::Release);
                    disconnect_error = Some((
                        format!(
                            "NodeWaypoint UDP source attribution changed while response policy hooks \
                         ran ({})",
                            refusal.as_str()
                        ),
                        crate::retry::ErrorClass::DispatchPolicyRejected,
                        crate::plugins::DisconnectCause::RecvError,
                        crate::plugins::Direction::BackendToClient,
                    ));
                    break;
                }
                if let Err(error) = reply_session.revalidate_destination() {
                    disconnect_error = Some((
                        error.to_string(),
                        crate::retry::ErrorClass::DispatchPolicyRejected,
                        crate::plugins::DisconnectCause::RecvError,
                        crate::plugins::Direction::BackendToClient,
                    ));
                    break;
                }

                // Batch-local counters for this recv burst.
                let mut batch_dgrams: u64 = 1;
                let mut batch_bytes: u64 = len as u64;
                let mut batch_bytes_received: u64 = len as u64;
                let now = coarse_epoch_millis();
                #[cfg(target_os = "linux")]
                let mut send_drops = UdpReplySendDrops::default();

                // --- Batched send path (Linux, plain UDP only) ---
                // When GSO is available, concatenate same-size datagrams into a single
                // sendmsg+UDP_SEGMENT call. Falls back to sendmmsg if GSO is disabled
                // or has failed on this socket.
                #[cfg(target_os = "linux")]
                let send_batched = !is_dtls;
                #[cfg(not(target_os = "linux"))]
                let send_batched = false;

                // Snapshot the session's captured local (reply-source) address —
                // cheap lock-free `OnceLock::get()` — so every sendmsg in this
                // iteration can attach it as IP(v6)_PKTINFO cmsg and skip the
                // routing lookup.
                #[cfg(target_os = "linux")]
                let session_local_ip: Option<crate::socket_opts::PktinfoLocal> =
                    reply_session.local_addr.get().copied();

                if send_batched {
                    #[cfg(target_os = "linux")]
                    {
                        let stop_notified = reply_stop_notify.notified();
                        tokio::pin!(stop_notified);
                        stop_notified.as_mut().enable();
                        let mut commit_guard = UdpReplyCommitGuard {
                            session: &reply_session,
                            metrics: &reply_metrics,
                            client_addr,
                            proxy_id: &reply_proxy_id,
                            authorization: reply_authorization_plan,
                            stop_notified: stop_notified.as_mut(),
                            listener_shutdown: &mut reply_listener_shutdown,
                            global_shutdown: &mut reply_global_shutdown,
                        };
                        let stop = if reply_udp_gso && !gso_failed {
                            try_gso_send_or_fallback(
                                &mut gso_batch,
                                &mut send_batch,
                                &frontend,
                                client_addr,
                                send_data,
                                &mut gso_failed,
                                &reply_proxy_id,
                                session_local_ip,
                                &mut send_drops,
                                &mut commit_guard,
                            )
                            .await
                        } else {
                            enqueue_sendmmsg_or_direct(
                                &mut send_batch,
                                &frontend,
                                client_addr,
                                send_data,
                                session_local_ip,
                                &reply_proxy_id,
                                &mut send_drops,
                                &mut commit_guard,
                            )
                            .await
                        };
                        if let Some(stop) = stop {
                            match stop {
                                UdpReplyCommitStop::Stopped => {}
                                UdpReplyCommitStop::AuthorizationExpired(termination) => {
                                    reply_session.settle_authorization_expiry(termination);
                                }
                                UdpReplyCommitStop::PolicyRejected(msg) => {
                                    disconnect_error = Some((
                                        msg,
                                        crate::retry::ErrorClass::DispatchPolicyRejected,
                                        crate::plugins::DisconnectCause::RecvError,
                                        crate::plugins::Direction::BackendToClient,
                                    ));
                                }
                            }
                            gso_batch.discard();
                            send_batch.discard();
                            break 'reply;
                        }
                    }
                } else {
                    // Non-batched path: Linux DTLS-backend replies, and every
                    // non-Linux frontend send. The send future is owned by the
                    // same absolute plan — a pre-send check cannot cover a
                    // pending `send_to`.
                    //
                    // A hook above can outlast the session. Its reply must not
                    // reach the client, which may already have a session on
                    // another backend.
                    let sent = udp_reply_send_unless_stopped(
                        &reply_session.stop_reply_task,
                        reply_stop_notify.as_ref(),
                        &mut reply_listener_shutdown,
                        &mut reply_global_shutdown,
                        udp_frontend_send_until_expiry(
                            reply_authorization_plan,
                            udp_direct!(frontend.send_to(send_data, client_addr)),
                        ),
                    )
                    .await;
                    let Some(sent) = sent else {
                        #[cfg(target_os = "linux")]
                        {
                            gso_batch.discard();
                            send_batch.discard();
                        }
                        break 'reply;
                    };
                    match sent {
                        UdpFrontendSendOutcome::AuthorizationExpired(termination) => {
                            reply_session.settle_authorization_expiry(termination);
                            #[cfg(target_os = "linux")]
                            {
                                gso_batch.discard();
                                send_batch.discard();
                            }
                            break 'reply;
                        }
                        UdpFrontendSendOutcome::Sent(Err(e)) => {
                            debug!(
                                proxy_id = %reply_proxy_id,
                                client = %udp_client_log_addr(client_addr),
                                "UDP send to client failed: {}",
                                e
                            );
                            let error_message = e.to_string();
                            // Client-facing send failure — the backend is healthy, so
                            // attribute the session teardown to the client recv path.
                            disconnect_error = Some((
                                error_message.clone(),
                                crate::retry::classify_boxed_error(&e),
                                crate::plugins::DisconnectCause::RecvError,
                                crate::plugins::Direction::BackendToClient,
                            ));
                            break;
                        }
                        UdpFrontendSendOutcome::Sent(Ok(_)) => {}
                    }
                }

                // For plain UDP, drain additional pending replies without yielding.
                // DTLS reads are channel-based (async only), so skip batching for DTLS backends.
                if !is_dtls {
                    let Some(ref sock) = backend_socket else {
                        break;
                    };
                    let batch_limit = reply_adaptive_handle.get_batch_limit();
                    for _ in 0..batch_limit {
                        // Expiry during/among try_recv processing must stop accepting
                        // further backend payloads; already-queued client datagrams
                        // are discarded rather than flushed.
                        if let Some(termination) =
                            udp_reply_expired_at_commit(reply_authorization_plan)
                        {
                            reply_session.settle_authorization_expiry(termination);
                            #[cfg(target_os = "linux")]
                            {
                                gso_batch.discard();
                                send_batch.discard();
                            }
                            break 'reply;
                        }
                        match udp_drain!(true, sock.try_recv(&mut buf)) {
                            Ok(len2) => {
                                if let Some(source) = reply_session.node_waypoint_source.as_ref()
                                    && let Err(refusal) =
                                        source.revalidate(source.ingress_ifindex, client_addr.ip())
                                {
                                    source.scoping.index.warn_refusal(
                                        &reply_proxy_id,
                                        &udp_session_client_ip(client_addr),
                                        refusal,
                                    );
                                    reply_session.expired.store(true, Ordering::Release);
                                    disconnect_error = Some((
                                        format!(
                                            "NodeWaypoint UDP source attribution no longer valid ({})",
                                            refusal.as_str()
                                        ),
                                        crate::retry::ErrorClass::DispatchPolicyRejected,
                                        crate::plugins::DisconnectCause::RecvError,
                                        crate::plugins::Direction::BackendToClient,
                                    ));
                                    break 'reply;
                                }
                                if let Err(error) = reply_session.revalidate_destination() {
                                    disconnect_error = Some((
                                        error.to_string(),
                                        crate::retry::ErrorClass::DispatchPolicyRejected,
                                        crate::plugins::DisconnectCause::RecvError,
                                        crate::plugins::Direction::BackendToClient,
                                    ));
                                    break 'reply;
                                }
                                // Amplification check on batched response datagram
                                if !admit_udp_response(
                                    &reply_session.response_budget_remaining,
                                    reply_amplification_factor,
                                    len2 as u64,
                                    &reply_proxy_id,
                                    reply_listen_port,
                                ) {
                                    continue; // Drop oversized / over-budget response
                                }
                                // Backend→client plugin hooks on batched datagram,
                                // raced against the same absolute plan.
                                if !reply_session.datagram_plugins.is_empty() {
                                    let ctx = UdpDatagramContext {
                                        client_ip: reply_dgram_client_ip.clone(),
                                        client_ip_addr: reply_session.datagram_client_addr,
                                        proxy_id: reply_dgram_proxy_id.clone(),
                                        proxy_name: reply_dgram_proxy_name.clone(),
                                        listen_port: reply_listen_port,
                                        datagram_size: len2,
                                        direction: UdpDatagramDirection::BackendToClient,
                                        payload: &buf[..len2],
                                        payload_kind: reply_session.datagram_payload_kind,
                                        metadata_sink: Some(UdpMetadataSink::new(
                                            &reply_session.metadata,
                                        )),
                                        admission_datagram: false,
                                    };
                                    match udp_reply_commit_after_backend_hooks(
                                        reply_session.datagram_plugins.as_ref(),
                                        &ctx,
                                        reply_authorization_plan,
                                    )
                                    .await
                                    {
                                        UdpReplyDatagramCommit::Drop => continue,
                                        UdpReplyDatagramCommit::AuthorizationExpired(
                                            termination,
                                        ) => {
                                            reply_session.settle_authorization_expiry(termination);
                                            #[cfg(target_os = "linux")]
                                            {
                                                gso_batch.discard();
                                                send_batch.discard();
                                            }
                                            break 'reply;
                                        }
                                        UdpReplyDatagramCommit::Commit => {}
                                    }
                                } else if let Some(termination) =
                                    udp_reply_expired_at_commit(reply_authorization_plan)
                                {
                                    reply_session.settle_authorization_expiry(termination);
                                    #[cfg(target_os = "linux")]
                                    {
                                        gso_batch.discard();
                                        send_batch.discard();
                                    }
                                    break 'reply;
                                }
                                if let Some(source) = reply_session.node_waypoint_source.as_ref()
                                    && let Err(refusal) =
                                        source.revalidate(source.ingress_ifindex, client_addr.ip())
                                {
                                    source.scoping.index.warn_refusal(
                                        &reply_proxy_id,
                                        &udp_session_client_ip(client_addr),
                                        refusal,
                                    );
                                    reply_session.expired.store(true, Ordering::Release);
                                    disconnect_error = Some((
                                        format!(
                                            "NodeWaypoint UDP source attribution changed while \
                                         response policy hooks ran ({})",
                                            refusal.as_str()
                                        ),
                                        crate::retry::ErrorClass::DispatchPolicyRejected,
                                        crate::plugins::DisconnectCause::RecvError,
                                        crate::plugins::Direction::BackendToClient,
                                    ));
                                    break 'reply;
                                }
                                if let Err(error) = reply_session.revalidate_destination() {
                                    disconnect_error = Some((
                                        error.to_string(),
                                        crate::retry::ErrorClass::DispatchPolicyRejected,
                                        crate::plugins::DisconnectCause::RecvError,
                                        crate::plugins::Direction::BackendToClient,
                                    ));
                                    break 'reply;
                                }

                                batch_dgrams += 1;
                                batch_bytes += len2 as u64;
                                batch_bytes_received += len2 as u64;

                                if send_batched {
                                    #[cfg(target_os = "linux")]
                                    {
                                        let stop_notified = reply_stop_notify.notified();
                                        tokio::pin!(stop_notified);
                                        stop_notified.as_mut().enable();
                                        let mut commit_guard = UdpReplyCommitGuard {
                                            session: &reply_session,
                                            metrics: &reply_metrics,
                                            client_addr,
                                            proxy_id: &reply_proxy_id,
                                            authorization: reply_authorization_plan,
                                            stop_notified: stop_notified.as_mut(),
                                            listener_shutdown: &mut reply_listener_shutdown,
                                            global_shutdown: &mut reply_global_shutdown,
                                        };
                                        let stop = if reply_udp_gso && !gso_failed {
                                            try_gso_send_or_fallback(
                                                &mut gso_batch,
                                                &mut send_batch,
                                                &frontend,
                                                client_addr,
                                                &buf[..len2],
                                                &mut gso_failed,
                                                &reply_proxy_id,
                                                session_local_ip,
                                                &mut send_drops,
                                                &mut commit_guard,
                                            )
                                            .await
                                        } else {
                                            enqueue_sendmmsg_or_direct(
                                                &mut send_batch,
                                                &frontend,
                                                client_addr,
                                                &buf[..len2],
                                                session_local_ip,
                                                &reply_proxy_id,
                                                &mut send_drops,
                                                &mut commit_guard,
                                            )
                                            .await
                                        };
                                        if let Some(stop) = stop {
                                            match stop {
                                                UdpReplyCommitStop::Stopped => {}
                                                UdpReplyCommitStop::AuthorizationExpired(
                                                    termination,
                                                ) => {
                                                    reply_session
                                                        .settle_authorization_expiry(termination);
                                                }
                                                UdpReplyCommitStop::PolicyRejected(msg) => {
                                                    disconnect_error = Some((
                                                        msg,
                                                        crate::retry::ErrorClass::DispatchPolicyRejected,
                                                        crate::plugins::DisconnectCause::RecvError,
                                                        crate::plugins::Direction::BackendToClient,
                                                    ));
                                                }
                                            }
                                            gso_batch.discard();
                                            send_batch.discard();
                                            break 'reply;
                                        }
                                    }
                                } else {
                                    let sent = udp_reply_send_unless_stopped(
                                        &reply_session.stop_reply_task,
                                        reply_stop_notify.as_ref(),
                                        &mut reply_listener_shutdown,
                                        &mut reply_global_shutdown,
                                        udp_frontend_send_until_expiry(
                                            reply_authorization_plan,
                                            udp_direct!(
                                                frontend.send_to(&buf[..len2], client_addr)
                                            ),
                                        ),
                                    )
                                    .await;
                                    let Some(sent) = sent else {
                                        #[cfg(target_os = "linux")]
                                        {
                                            gso_batch.discard();
                                            send_batch.discard();
                                        }
                                        break 'reply;
                                    };
                                    match sent {
                                        UdpFrontendSendOutcome::AuthorizationExpired(
                                            termination,
                                        ) => {
                                            reply_session.settle_authorization_expiry(termination);
                                            #[cfg(target_os = "linux")]
                                            {
                                                gso_batch.discard();
                                                send_batch.discard();
                                            }
                                            break 'reply;
                                        }
                                        UdpFrontendSendOutcome::Sent(Ok(_)) => {}
                                        UdpFrontendSendOutcome::Sent(Err(e)) => {
                                            debug!(
                                                proxy_id = %reply_proxy_id,
                                                client = %udp_client_log_addr(client_addr),
                                                "UDP send to client failed: {}",
                                                e
                                            );
                                            reply_session
                                                .last_activity
                                                .store(now, Ordering::Relaxed);
                                            reply_session
                                                .bytes_received
                                                .fetch_add(batch_bytes_received, Ordering::Relaxed);
                                            reply_metrics
                                                .record_datagrams_out(batch_dgrams, batch_bytes);
                                            if let Some(ref dtls) = reply_dtls {
                                                dtls.close().await;
                                            }
                                            // Mark expired BEFORE removal so the recv-loop's
                                            // `last_client` fast-path cache (which checks only
                                            // this flag) stops forwarding through the dead
                                            // session and re-creates one — otherwise a
                                            // single-client listener is blackholed: datagrams
                                            // keep flowing into a session whose reply task is
                                            // gone and which the idle cleaner can no longer
                                            // see (it is out of the map).
                                            reply_session
                                                .expired
                                                .store(true, std::sync::atomic::Ordering::Release);
                                            reply_session.close_hook_ingress();
                                            if reply_sessions
                                                .remove_if(&session_key, |_, v| {
                                                    Arc::ptr_eq(v, &reply_session)
                                                })
                                                .is_some()
                                            {
                                                reply_session.release_session_guards();
                                                reply_metrics
                                                    .active_sessions
                                                    .fetch_sub(1, Ordering::Relaxed);
                                                reply_metrics.note_session_evicted();
                                                let error_message = e.to_string();
                                                emit_udp_stream_disconnect(
                                                &reply_session.plugins,
                                                UdpDisconnectContext {
                                                    namespace: &reply_proxy_namespace,
                                                    proxy_id: &reply_proxy_id,
                                                    proxy_name: reply_proxy_name.as_deref(),
                                                    session: &reply_session,
                                                    backend_scheme: reply_backend_scheme,
                                                    listen_port: reply_listen_port,
                                                    disconnected_ms: now,
                                                    disconnected_wall_at: crate::time_compat::UtcTimestamp::now(),
                                                    connection_error: Some(error_message.clone()),
                                                    error_class: Some(
                                                        crate::retry::classify_boxed_error(&e),
                                                    ),
                                                    disconnect_direction: Some(
                                                        crate::plugins::Direction::BackendToClient,
                                                    ),
                                                    // frontend.send_to failure is a
                                                    // client-facing write — the backend
                                                    // is healthy, so label the cause as
                                                    // a client-side (RecvError) event
                                                    // rather than a backend outage.
                                                    disconnect_cause: Some(
                                                        crate::plugins::DisconnectCause::RecvError,
                                                    ),
                                                },
                                            )
                                            .await;
                                            }
                                            return;
                                        }
                                    }
                                }
                            }
                            Err(_) => break, // WouldBlock — socket drained
                        }
                    }
                }

                // Flush batched sends after draining all pending replies.
                #[cfg(target_os = "linux")]
                if send_batched {
                    // Buffered replies may have waited while hooks ran or the
                    // route/source tables were republished. Revalidate stop,
                    // NodeWaypoint source + destination, and authorization
                    // deadline at the final syscall boundary; discarding both
                    // batches ensures no queued reply crosses revocation.
                    if reply_session.stop_reply_task.load(Ordering::Acquire)
                        || shutdown_watch_triggered(&reply_listener_shutdown)
                        || reply_global_shutdown
                            .as_ref()
                            .is_some_and(shutdown_watch_triggered)
                    {
                        gso_batch.discard();
                        send_batch.discard();
                        break 'reply;
                    }
                    if let Some(source) = reply_session.node_waypoint_source.as_ref()
                        && let Err(refusal) =
                            source.revalidate(source.ingress_ifindex, client_addr.ip())
                    {
                        source.scoping.index.warn_refusal(
                            &reply_proxy_id,
                            &udp_session_client_ip(client_addr),
                            refusal,
                        );
                        reply_session.expired.store(true, Ordering::Release);
                        gso_batch.discard();
                        send_batch.discard();
                        disconnect_error = Some((
                            format!(
                                "NodeWaypoint UDP source attribution no longer valid ({})",
                                refusal.as_str()
                            ),
                            crate::retry::ErrorClass::DispatchPolicyRejected,
                            crate::plugins::DisconnectCause::RecvError,
                            crate::plugins::Direction::BackendToClient,
                        ));
                        break 'reply;
                    }
                    if let Err(error) = reply_session.revalidate_destination() {
                        gso_batch.discard();
                        send_batch.discard();
                        disconnect_error = Some((
                            error.to_string(),
                            crate::retry::ErrorClass::DispatchPolicyRejected,
                            crate::plugins::DisconnectCause::RecvError,
                            crate::plugins::Direction::BackendToClient,
                        ));
                        break 'reply;
                    }
                    // Recheck immediately before any GSO/sendmmsg flush so a payload
                    // queued before expiry is discarded rather than sent.
                    if let Some(termination) = udp_reply_expired_at_commit(reply_authorization_plan)
                    {
                        reply_session.settle_authorization_expiry(termination);
                        gso_batch.discard();
                        send_batch.discard();
                        break 'reply;
                    }
                    // Flush GSO batch first (if used).
                    if reply_udp_gso && !gso_failed && !gso_batch.is_empty() {
                        let flush_result = flush_gso_batch(
                            &mut gso_batch,
                            &frontend,
                            client_addr,
                            session_local_ip,
                        );
                        if let Err(e) = flush_result {
                            debug!(
                                proxy_id = %reply_proxy_id,
                                client = %udp_client_log_addr(client_addr),
                                "GSO flush failed ({}), falling back to sendmmsg",
                                e
                            );
                            gso_failed = true;
                            // Replay all buffered datagrams through sendmmsg /
                            // direct-send for segments that exceed the slot size.
                            let stop_notified = reply_stop_notify.notified();
                            tokio::pin!(stop_notified);
                            stop_notified.as_mut().enable();
                            let mut commit_guard = UdpReplyCommitGuard {
                                session: &reply_session,
                                metrics: &reply_metrics,
                                client_addr,
                                proxy_id: &reply_proxy_id,
                                authorization: reply_authorization_plan,
                                stop_notified: stop_notified.as_mut(),
                                listener_shutdown: &mut reply_listener_shutdown,
                                global_shutdown: &mut reply_global_shutdown,
                            };
                            if let Some(stop) = drain_gso_to_sendmmsg_or_direct(
                                &mut gso_batch,
                                &mut send_batch,
                                &frontend,
                                client_addr,
                                session_local_ip,
                                &reply_proxy_id,
                                &mut send_drops,
                                &mut commit_guard,
                            )
                            .await
                            {
                                match stop {
                                    UdpReplyCommitStop::Stopped => {}
                                    UdpReplyCommitStop::AuthorizationExpired(termination) => {
                                        reply_session.settle_authorization_expiry(termination);
                                    }
                                    UdpReplyCommitStop::PolicyRejected(msg) => {
                                        disconnect_error = Some((
                                            msg,
                                            crate::retry::ErrorClass::DispatchPolicyRejected,
                                            crate::plugins::DisconnectCause::RecvError,
                                            crate::plugins::Direction::BackendToClient,
                                        ));
                                    }
                                }
                                gso_batch.discard();
                                send_batch.discard();
                                break 'reply;
                            }
                        }
                    }
                    // Flush sendmmsg batch (used when GSO is disabled/failed, or GSO drain).
                    if !send_batch.is_empty() {
                        if let Some(termination) =
                            udp_reply_expired_at_commit(reply_authorization_plan)
                        {
                            reply_session.settle_authorization_expiry(termination);
                            gso_batch.discard();
                            send_batch.discard();
                            break 'reply;
                        }
                        use std::os::unix::io::AsRawFd;
                        let fd = frontend.as_raw_fd();
                        loop {
                            if let Some(termination) =
                                udp_reply_expired_at_commit(reply_authorization_plan)
                            {
                                reply_session.settle_authorization_expiry(termination);
                                gso_batch.discard();
                                send_batch.discard();
                                break 'reply;
                            }
                            match flush_sendmmsg_best_effort(&mut send_batch, fd, &mut send_drops) {
                                Ok(_) if send_batch.is_empty() => break,
                                Ok(_) => continue, // partial send — retry remaining
                                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break, // socket full, drop remainder (UDP best-effort)
                                Err(e) => {
                                    debug!(
                                        proxy_id = %reply_proxy_id,
                                        client = %udp_client_log_addr(client_addr),
                                        "UDP sendmmsg to client failed: {}",
                                        e
                                    );
                                    let error_message = e.to_string();
                                    // sendmmsg flush targets the frontend socket
                                    // (client), not the backend — client-side.
                                    disconnect_error = Some((
                                        error_message.clone(),
                                        crate::retry::classify_boxed_error(&e),
                                        crate::plugins::DisconnectCause::RecvError,
                                        crate::plugins::Direction::BackendToClient,
                                    ));
                                    break;
                                }
                            }
                        }
                    }
                    if disconnect_error.is_some() {
                        break;
                    }
                }

                // Flush batched metrics.
                udp_count!(ReplyCounterUpdates, 4);
                reply_session
                    .bytes_received
                    .fetch_add(batch_bytes_received, Ordering::Relaxed);
                #[cfg(target_os = "linux")]
                if send_batched {
                    batch_dgrams = batch_dgrams.saturating_sub(send_drops.datagrams);
                    batch_bytes = batch_bytes.saturating_sub(send_drops.bytes);
                }
                if batch_dgrams > 0 {
                    let activity_now = coarse_epoch_millis();
                    if reply_session.last_activity.load(Ordering::Relaxed) < activity_now {
                        reply_session
                            .last_activity
                            .fetch_max(activity_now, Ordering::Relaxed);
                    }
                    reply_metrics.record_datagrams_out(batch_dgrams, batch_bytes);
                }
            }
        }
        // Session's backend receiver exited — remove session.
        let disconnect_error = attribute_udp_reply_task_exit(&reply_session, disconnect_error);
        // Close DTLS connection if active
        if let Some(ref dtls) = reply_dtls {
            dtls.close().await;
        }
        if let Some((connection_error, error_class, disconnect_cause, disconnect_direction)) =
            settle_udp_reply_task_exit(
                &reply_sessions,
                &session_key,
                &reply_session,
                &reply_metrics,
                disconnect_error,
            )
        {
            let disconnected_ms = coarse_epoch_millis();
            let disconnected_wall_at = crate::time_compat::UtcTimestamp::now();
            emit_udp_stream_disconnect(
                &reply_session.plugins,
                UdpDisconnectContext {
                    namespace: &reply_proxy_namespace,
                    proxy_id: &reply_proxy_id,
                    proxy_name: reply_proxy_name.as_deref(),
                    session: &reply_session,
                    backend_scheme: reply_backend_scheme,
                    listen_port: reply_listen_port,
                    disconnected_ms,
                    disconnected_wall_at,
                    connection_error,
                    error_class,
                    disconnect_direction,
                    disconnect_cause,
                },
            )
            .await;
        }
    });

    // Committed: the session owns the connection guard and the reply task is
    // running, so no failed-attempt penalty is owed for this selection.
    lb_setup_failure.disarm();
    Ok(session)
}

/// Resolve the backend target — either direct from proxy config or via load balancer.
///
/// Returns a typed [`StreamSetupError`] (boxed into `anyhow::Error`) on
/// load-balancer failure so [`dtls_disconnect_cause`] /
/// [`dtls_disconnect_direction`] read the kind directly via
/// [`find_stream_setup_error`] rather than falling through to the
/// `RequestError` class fallback (which would attribute the disconnect to
/// the client-side `RecvError` instead of the correct backend-side
/// `BackendError`). Mirrors the TCP resolver in
/// [`crate::proxy::tcp_proxy::resolve_backend_target`].
///
/// Per-port DestinationRule LB/locality policy engages only when
/// `initial_dispatch_port_override` is non-zero (all targets on one port);
/// the HTTP path's `backend_port` fallback is deliberately not used (a
/// placeholder port must never pin a mixed-port upstream). Stream target
/// selection respects active health checks and passive ejection state recorded
/// by HTTP-family traffic.
///
/// When `destination` is a literal Service ClusterIP, destination address
/// family is an eligibility constraint *inside* that selector: dual-stack
/// NodeWaypoint upstreams publish every pod address, and UDP `connect()` to
/// the other family "succeeds" then ICMP-refuses (TIMEOUT, zero backend hits).
/// Family never bypasses health, locality, weights, or the configured algorithm.
///
/// A selected target that requires a transport other than a plain UDP socket is
/// refused ([`StreamSetupKind::TargetTransportRequired`]): its host and port must
/// not be dialed directly.
pub(crate) fn resolve_backend_target(
    proxy: &Proxy,
    lb_snapshot: &LoadBalancerCacheInner,
    health_checker: &HealthChecker,
    lb_hash_key: &str,
    destination: Option<IpAddr>,
) -> Result<(String, u16), anyhow::Error> {
    if let Some(upstream_id) = &proxy.upstream_id {
        // Engage the per-port LB lane only when every upstream target shares a
        // single dispatch port (non-zero `initial_dispatch_port_override`). The
        // HTTP path's `backend_port` fallback is deliberately not used: for a
        // stream proxy referencing an upstream, `backend_port` is a placeholder,
        // and a coincidental match with one overridden port of a mixed-port
        // upstream would silently pin selection to that port's targets.
        let override_port = LoadBalancerCache::initial_dispatch_port_override_from(
            lb_snapshot,
            &proxy.namespace,
            upstream_id,
        );
        let health_port_scope = crate::proxy::backend_dispatch::stream_health_port_scope(
            proxy,
            lb_snapshot,
            upstream_id,
            override_port,
        );
        // `upstream_subset` is a validation error on udp/dtls, so the shared
        // lane policy is consulted without a selection subset.
        let port_lane = crate::proxy::backend_dispatch::stream_port_lane(
            proxy,
            lb_snapshot,
            upstream_id,
            health_port_scope,
            None,
        )
        .map_err(|refusal| udp_port_lane_refusal(proxy, override_port, refusal))?;
        let health_ctx = crate::proxy::backend_dispatch::health_context_for_selection(
            proxy,
            health_checker,
            lb_snapshot,
            upstream_id,
            health_port_scope,
        );

        let selection = match (destination, port_lane) {
            (Some(destination), Some(port)) => {
                LoadBalancerCache::select_target_for_port_matching_family_from(
                    lb_snapshot,
                    &proxy.namespace,
                    upstream_id,
                    lb_hash_key,
                    port,
                    Some(&health_ctx),
                    destination,
                )
            }
            (Some(destination), None) => LoadBalancerCache::select_target_matching_family_from(
                lb_snapshot,
                &proxy.namespace,
                upstream_id,
                lb_hash_key,
                Some(&health_ctx),
                destination,
            ),
            (None, Some(port)) => LoadBalancerCache::select_target_for_port_from(
                lb_snapshot,
                &proxy.namespace,
                upstream_id,
                lb_hash_key,
                port,
                Some(&health_ctx),
            ),
            (None, None) => LoadBalancerCache::select_target_from(
                lb_snapshot,
                &proxy.namespace,
                upstream_id,
                lb_hash_key,
                Some(&health_ctx),
            ),
        }
        .ok_or_else(|| -> anyhow::Error {
            let family_gap = destination.is_some()
                && LoadBalancerCache::get_upstream_from(lb_snapshot, &proxy.namespace, upstream_id)
                    .is_some();
            let detail = if family_gap {
                format!("for upstream {upstream_id}: no backends in destination family")
            } else {
                format!("for upstream {upstream_id}")
            };
            StreamSetupError::new(StreamSetupKind::NoHealthyTargets, detail).into()
        })?;
        crate::proxy::backend_dispatch::admit_stream_target(upstream_id, &selection.target)?;
        Ok((selection.target.host.clone(), selection.target.port))
    } else {
        let host = proxy.backend_host.clone();
        if let Some(destination) = destination
            && !udp_backend_host_matches_destination_family(&host, destination)
        {
            return Err(StreamSetupError::new(
                StreamSetupKind::NoHealthyTargets,
                "no backends in destination family",
            )
            .into());
        }
        Ok((host, proxy.backend_port))
    }
}

/// Session-setup LB hash key. Destination-routed listeners include the
/// ClusterIP so one source socket addressing two same-port Services cannot
/// share a Round-Robin slot or consistent-hash bucket. Undestined listeners
/// keep the historical client-IP-only key.
pub(crate) fn udp_session_lb_hash_key(client: IpAddr, destination: Option<IpAddr>) -> String {
    let client = crate::util::client_identity::canonical_ip_string(client);
    let Some(destination) = destination else {
        return client;
    };
    let dest = crate::util::client_identity::canonical_ip_string(destination);
    let mut key = String::with_capacity(client.len() + dest.len() + 1);
    key.push_str(&client);
    key.push('|');
    key.push_str(&dest);
    key
}

fn udp_lb_hash_key_for_client_ip(ip: IpAddr) -> String {
    udp_session_lb_hash_key(ip, None)
}

/// Literal backend IPs must share the session destination family. Hostnames
/// are admitted here; [`crate::dns::ResolvedAddresses::matching_family`] filters
/// them after DNS. Upstream selection applies the same rule as an LB
/// eligibility constraint via [`crate::load_balancer::backend_host_matches_ip_family`].
pub(crate) fn udp_backend_host_matches_destination_family(host: &str, destination: IpAddr) -> bool {
    crate::load_balancer::backend_host_matches_ip_family(host, destination)
}

/// Map a refused per-port lane onto the UDP/DTLS stream-setup error surface.
///
/// The detail names the session's own scheme (`udp` or `dtls`), matching the
/// TCP mapper's `tcp` / `tcps` labels.
fn udp_port_lane_refusal(
    proxy: &Proxy,
    port: u16,
    refusal: crate::proxy::backend_dispatch::StreamPortLaneRefusal,
) -> anyhow::Error {
    use crate::proxy::backend_dispatch::StreamPortLaneRefusal;
    let protocol = proxy.effective_scheme();
    let detail = match refusal {
        StreamPortLaneRefusal::LeastLatency => format!(
            "for {protocol} port {port}: per-port LEAST_LATENCY requires stream latency \
             sampling on every dispatch path"
        ),
        StreamPortLaneRefusal::NonIpHashKey => format!(
            "for {protocol} port {port}: stream per-port consistent hashing supports only \
             source-IP hash keys"
        ),
    };
    StreamSetupError::new(StreamSetupKind::UnsupportedStreamPolicy, detail).into()
}

fn resolve_or_reuse_backend_target(
    preselected: Option<(String, u16)>,
    proxy: &Proxy,
    lb_snapshot: &LoadBalancerCacheInner,
    health_checker: &HealthChecker,
    lb_hash_key: &str,
    destination: Option<IpAddr>,
) -> Result<(String, u16), anyhow::Error> {
    match preselected {
        Some(target) => {
            if let Some(destination) = destination
                && !udp_backend_host_matches_destination_family(&target.0, destination)
            {
                return resolve_backend_target(
                    proxy,
                    lb_snapshot,
                    health_checker,
                    lb_hash_key,
                    Some(destination),
                );
            }
            Ok(target)
        }
        None => {
            resolve_backend_target(proxy, lb_snapshot, health_checker, lb_hash_key, destination)
        }
    }
}

/// Coarse-grained process-monotonic millisecond counter updated periodically.
/// Avoids calling `monotonic_now_ms()` on every datagram in the hot path.
/// Resolution is ~100ms which is more than sufficient for session idle timeout
/// tracking (timeouts are typically 60s+) while saving ~990 timer wakes/sec
/// compared to the previous 1ms resolution.
///
/// Backed by [`crate::socket_opts::monotonic_now_ms`] (Instant-based), never
/// `SystemTime`/UTC — wall-clock corrections must not freeze or prematurely
/// fire UDP/DTLS idle expiry, and must not distort `duration_ms`.
static COARSE_EPOCH_MS: AtomicU64 = AtomicU64::new(0);

/// Spawns periodic listener work on the main runtime. A plain-UDP listener runs
/// on a relay shard, and such work must neither take time from the datagrams
/// there nor wait behind them.
fn spawn_on_main_runtime(task: impl std::future::Future<Output = ()> + Send + 'static) {
    match crate::proxy::relay_shards::main_runtime_handle() {
        Some(main) => {
            main.spawn(task);
        }
        None => {
            tokio::spawn(task);
        }
    }
}

/// Start the background timer that updates `COARSE_EPOCH_MS` every 100ms.
/// Safe to call multiple times; only the first call spawns the task.
fn ensure_coarse_timer_started() {
    use std::sync::Once;
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        // Seed with the process-monotonic clock.
        COARSE_EPOCH_MS.store(mono_millis_precise(), Ordering::Relaxed);
        spawn_on_main_runtime(async {
            let mut interval = tokio::time::interval(Duration::from_millis(100));
            loop {
                interval.tick().await;
                COARSE_EPOCH_MS.store(mono_millis_precise(), Ordering::Relaxed);
            }
        });
    });
}

/// Get the coarse-grained cached monotonic timestamp (updated every ~100ms).
///
/// Shared with the frontend DTLS demuxer so both datagram paths rate-limit
/// their client-address metadata diagnostics on one clock without adding a
/// per-datagram `Instant::now()`. Every DTLS listener calls
/// [`ensure_coarse_timer_started`] before its recv loop runs, so the value is
/// live wherever the gate can refuse anything.
#[inline(always)]
pub(crate) fn coarse_epoch_millis() -> u64 {
    COARSE_EPOCH_MS.load(Ordering::Relaxed)
}

/// Precise monotonic millis — used for timer updates and initial seeding.
fn mono_millis_precise() -> u64 {
    crate::socket_opts::monotonic_now_ms()
}

/// External-test seam for the plain-UDP authorization lifetime (issue #3816).
///
/// Builds a REAL [`UdpSession`] — the same struct the listener creates — with a
/// real connected backend socket, a real [`crate::overload::ConnectionGuard`],
/// and a real hook-ingress channel, and drives the production datagram paths
/// (`forward_client_datagram_to_backend`, `enqueue_session_hook_datagram`,
/// `spawn_session_hook_ingress_worker`) rather than a restatement of them. It
/// exists so the coverage under `tests/` can be external instead of inline.
#[allow(dead_code)] // Library test seam
pub struct UdpAuthorizationSessionProbe {
    session: Arc<UdpSession>,
    metrics: Arc<UdpProxyMetrics>,
    overload: Arc<crate::overload::OverloadState>,
    sessions: SessionMap,
    client_addr: SocketAddr,
    session_key: UdpSessionKey,
    hook_ingress_rx: std::sync::Mutex<Option<mpsc::Receiver<Bytes>>>,
    /// The peer the session's backend socket is connected to. Kept bound so
    /// "no datagram was forwarded after expiry" is observable, not inferred.
    backend_peer: Arc<UdpSocket>,
}

#[allow(dead_code)] // Library test seam; see the type-level note.
impl UdpAuthorizationSessionProbe {
    /// Build one probe session. `plan`/`latch` mirror exactly what
    /// `create_session` stores; `with_datagram_hooks` decides whether the
    /// bounded hook-ingress channel exists (the inline-forward path has none).
    pub async fn new(
        plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
        latch: crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
        with_datagram_hooks: bool,
    ) -> Result<Self, String> {
        Self::assemble(latch, with_datagram_hooks, || plan).await
    }

    /// Bind the probe sockets, then anchor `remaining` from that instant.
    ///
    /// Loopback bind/connect are real awaits. Under a paused test clock the
    /// hosted coverage scheduler can auto-advance to a plan captured *before*
    /// those awaits, so the first production forward already sees an elapsed
    /// lifetime. Setup-expiry is covered by the dedicated setup-stage tests;
    /// this constructor is for post-commit relay contracts that need a live
    /// remaining budget that starts after fixture I/O has finished.
    pub async fn with_lifetime_after_setup(
        remaining: Duration,
        termination: crate::proxy::auth_lifetime::StreamAuthTermination,
        latch: crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
        with_datagram_hooks: bool,
    ) -> Result<Self, String> {
        Self::assemble(latch, with_datagram_hooks, || {
            Some(crate::proxy::auth_lifetime::StreamAuthDeadline {
                at: tokio::time::Instant::now() + remaining,
                termination,
            })
        })
        .await
    }

    async fn assemble(
        latch: crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
        with_datagram_hooks: bool,
        plan: impl FnOnce() -> Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
    ) -> Result<Self, String> {
        let backend_peer = Arc::new(
            UdpSocket::bind("127.0.0.1:0")
                .await
                .map_err(|e| format!("probe backend bind failed: {e}"))?,
        );
        let backend_addr = backend_peer
            .local_addr()
            .map_err(|e| format!("probe backend addr failed: {e}"))?;
        let backend_socket = UdpSocket::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("probe session socket bind failed: {e}"))?;
        backend_socket
            .connect(backend_addr)
            .await
            .map_err(|e| format!("probe session socket connect failed: {e}"))?;

        let metrics = Arc::new(UdpProxyMetrics::default());
        let overload = Arc::new(crate::overload::OverloadState::default());
        let (hook_ingress_tx, hook_ingress_rx) = if with_datagram_hooks {
            let (tx, rx) = mpsc::channel(SESSION_HOOK_INGRESS_MAX_DATAGRAMS);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let now = coarse_epoch_millis();
        let client_addr: SocketAddr = "127.0.0.1:34567"
            .parse()
            .map_err(|e| format!("probe client addr: {e}"))?;
        let session = Arc::new(UdpSession {
            backend_socket: Some(UdpBackendSocket(Arc::new(backend_socket))),
            dtls_conn: None,
            last_activity: AtomicU64::new(now),
            created_at: AtomicU64::new(now),
            connected_wall_at: crate::time_compat::UtcTimestamp::now(),
            expired: std::sync::atomic::AtomicBool::new(false),
            bytes_sent: AtomicU64::new(0),
            bytes_received: crossbeam_utils::CachePadded::new(AtomicU64::new(0)),
            response_budget_remaining: crossbeam_utils::CachePadded::new(AtomicU64::new(0)),
            amplification_factor: None,
            backend_target: backend_addr.to_string(),
            route_target: None,
            backend_resolved_ip: backend_addr.ip().to_string(),
            sni_hostname: None,
            consumer_username: Some("probe-consumer".to_string()),
            principal_origin: Some(crate::plugins::utils::principal::PrincipalOrigin::Consumer),
            auth_method: Some("key_auth"),
            metadata: std::sync::Mutex::new(crate::plugins::MetadataMap::default()),
            plugin_trigger_decisions: Default::default(),
            correlation_ids: Default::default(),
            local_addr: std::sync::OnceLock::new(),
            node_waypoint_destination: None,
            node_waypoint_source: None,
            plugins: crate::proxy::relay_shards::DropArcOnMainRuntime::new(Arc::new(Vec::new())),
            datagram_plugins: Arc::from([]),
            datagram_policy_fence: None,
            datagram_client_ip: Arc::from("127.0.0.1"),
            datagram_client_addr: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            forwarded_client: None,
            datagram_proxy_id: Arc::from("udp-proxy"),
            datagram_proxy_name: Some(Arc::from("UDP Proxy")),
            datagram_payload_kind: StreamBytesKind::PlaintextWire,
            proxy_id: "udp-proxy".to_string(),
            proxy_name: Some("UDP Proxy".to_string()),
            proxy_lifecycle_generation: None,
            proxy_namespace: "ferrum".to_string(),
            backend_scheme: BackendScheme::Udp,
            listen_port: 5300,
            idle_timeout_ms: 60_000,
            stop_reply_task: std::sync::atomic::AtomicBool::new(false),
            stop_notify: Arc::new(tokio::sync::Notify::new()),
            overload_guard: std::sync::Mutex::new(Some(crate::overload::ConnectionGuard::new(
                &overload,
            ))),
            lb_guard: std::sync::Mutex::new(None),
            per_ip_guard: std::sync::Mutex::new(None),
            hook_ingress_tx: std::sync::Mutex::new(hook_ingress_tx),
            hook_ingress_queued_bytes: Arc::new(AtomicUsize::new(0)),
            hook_ingress_stop_notify: Arc::new(tokio::sync::Notify::new()),
            setup_stop_notify: tokio::sync::Notify::new(),
            egress_tx: std::sync::Mutex::new(None),
            egress_inflight: AtomicUsize::new(0),
            egress_queued_bytes: AtomicUsize::new(0),
            egress_closed: std::sync::atomic::AtomicBool::new(false),
            authorization: plan().map(|plan| UdpSessionAuthorization { plan, latch }),
        });
        let sessions: SessionMap = Arc::new(DashMap::with_hasher_and_shard_amount(
            ahash::RandomState::new(),
            udp_session_shard_amount(0),
        ));
        let session_key = UdpSessionKey::undestined(client_addr, 0);
        sessions.insert(session_key.clone(), Arc::clone(&session));
        metrics.active_sessions.fetch_add(1, Ordering::Relaxed);
        Ok(Self {
            session,
            metrics,
            overload,
            sessions,
            client_addr,
            session_key,
            hook_ingress_rx: std::sync::Mutex::new(hook_ingress_rx),
            backend_peer,
        })
    }

    /// Drive the production client→backend forward for one datagram.
    pub async fn forward(&self, data: &[u8]) -> Result<(), String> {
        forward_client_datagram_to_backend(&self.session, data)
            .await
            .map_err(|e| e.to_string())
    }

    /// Drive the production client→backend commit with a caller-owned send
    /// future in place of the socket syscall. Used to park the send on
    /// writability without sleeping: expiry must drop the future before it
    /// can emit a backend datagram.
    pub async fn forward_commit_with<F>(&self, data: &[u8], send: F) -> Result<(), String>
    where
        F: std::future::Future<Output = Result<usize, std::io::Error>>,
    {
        forward_client_datagram_commit(&self.session, data, send, true)
            .await
            .map_err(|e| e.to_string())
    }

    /// Drive the production bounded hook-ingress admission for one datagram.
    pub fn enqueue_hook_datagram(&self, data: &[u8]) -> bool {
        enqueue_session_hook_datagram(&self.session, data, &self.metrics)
    }

    /// Spawn the real per-session hook-ingress worker. Returns `false` when the
    /// probe was built without hooks, or when the worker was already spawned.
    pub fn spawn_hook_ingress_worker(&self) -> bool {
        let rx = self
            .hook_ingress_rx
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        let Some(rx) = rx else {
            return false;
        };
        spawn_session_hook_ingress_worker(
            Arc::clone(&self.session),
            rx,
            Arc::clone(&self.metrics),
            self.client_addr,
        );
        true
    }

    /// Await one datagram at the backend peer. Used only where the caller has
    /// already established that a datagram was sent.
    pub async fn backend_recv(&self) -> Result<Vec<u8>, String> {
        let mut buf = vec![0u8; MAX_UDP_DATAGRAM_SIZE];
        let n = self
            .backend_peer
            .recv(&mut buf)
            .await
            .map_err(|e| format!("probe backend recv failed: {e}"))?;
        Ok(buf[..n].to_vec())
    }

    /// Non-blocking read of whatever actually reached the backend peer.
    pub fn backend_received(&self) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; MAX_UDP_DATAGRAM_SIZE];
        match self.backend_peer.try_recv(&mut buf) {
            Ok(n) => Some(buf[..n].to_vec()),
            Err(_) => None,
        }
    }

    /// The bounded class settled for this session, if any.
    pub fn observed_termination(
        &self,
    ) -> Option<crate::proxy::auth_lifetime::StreamAuthTermination> {
        self.session.observed_authorization_termination()
    }

    /// The session metadata the disconnect summary is built from.
    pub fn metadata(&self) -> crate::plugins::MetadataMap {
        self.session
            .metadata
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Whether the bounded hook-ingress sender is still installed. Teardown
    /// takes it (`close_hook_ingress`), which is the per-session worker's
    /// cancellation / idle-wake path.
    pub fn hook_ingress_sender_present(&self) -> bool {
        self.session
            .hook_ingress_tx
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some()
    }

    /// Whether the backend reply task has been asked to stop.
    pub fn reply_task_stop_requested(&self) -> bool {
        let flag = &self.session.stop_reply_task;
        flag.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Whether the recv-loop `last_client` cache still resolves this exact
    /// generation, using the production cache helper.
    ///
    /// Returns `(resolved_a_live_generation, cache_entry_retained)`; the two
    /// must agree, which is what the external coverage asserts.
    pub fn cached_generation_is_live(&self) -> (bool, bool) {
        let mut cache = Some((self.session_key.clone(), Arc::clone(&self.session)));
        let live = take_udp_last_client_if_live(&mut cache, &self.session_key, |cached| {
            cached.expired.load(std::sync::atomic::Ordering::Acquire)
        })
        .is_some();
        (live, cache.is_some())
    }

    /// Run the production teardown the backend reply task performs at exit
    /// ([`attribute_udp_reply_task_exit`] + [`settle_udp_reply_task_exit`]; a
    /// probe session has no DTLS connection to close in between). Returns the
    /// disconnect summary when this call owned the removal.
    pub fn run_reply_task_exit_teardown(&self) -> Option<crate::plugins::StreamTransactionSummary> {
        let disconnect_error = attribute_udp_reply_task_exit(&self.session, None);
        let (connection_error, error_class, disconnect_cause, disconnect_direction) =
            settle_udp_reply_task_exit(
                &self.sessions,
                &self.session_key,
                &self.session,
                &self.metrics,
                disconnect_error,
            )?;
        Some(build_udp_stream_summary(UdpDisconnectContext {
            namespace: &self.session.proxy_namespace,
            proxy_id: &self.session.proxy_id,
            proxy_name: self.session.proxy_name.as_deref(),
            session: &self.session,
            backend_scheme: self.session.backend_scheme,
            listen_port: self.session.listen_port,
            disconnected_ms: coarse_epoch_millis(),
            disconnected_wall_at: crate::time_compat::UtcTimestamp::now(),
            connection_error,
            error_class,
            disconnect_direction,
            disconnect_cause,
        }))
    }

    /// Remove this generation the way the idle-cleanup task does
    /// ([`remove_idle_udp_session`] + [`release_idle_udp_session`]), so a
    /// simultaneous idle expiry and authorization expiry can be raced.
    pub fn run_idle_cleanup_removal(&self) -> bool {
        let Some(session) =
            remove_idle_udp_session(&self.sessions, &self.session_key, &self.session)
        else {
            return false;
        };
        release_idle_udp_session(&session, &self.metrics);
        true
    }

    /// Live `OverloadState.active_connections` this session contributes to.
    pub fn overload_active_connections(&self) -> u64 {
        let counter = &self.overload.active_connections;
        counter.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Live listener `active_sessions` gauge.
    pub fn active_sessions(&self) -> u64 {
        self.metrics.active_sessions.load(Ordering::Relaxed)
    }

    /// Client→backend bytes actually accounted to this session.
    pub fn bytes_sent(&self) -> u64 {
        self.session.bytes_sent.load(Ordering::Relaxed)
    }

    /// Hook-ingress drops (gateway backpressure), which a policy refusal must
    /// never move.
    pub fn hook_ingress_drops(&self) -> u64 {
        self.metrics.hook_ingress_drops.load(Ordering::Relaxed)
    }

    /// Whether the session is still resolvable in the listener session map.
    pub fn session_map_contains(&self) -> bool {
        self.sessions.contains_key(&self.session_key)
    }
}

/// The verdict [`UdpEgressWriterProbe`] observed for one client→backend
/// datagram, mirroring the private [`UdpEgressAdmission`].
#[derive(Debug, PartialEq, Eq)]
pub enum UdpEgressAdmissionForTest {
    /// Written straight from the borrowed receive buffer.
    Sent,
    /// Handed to the session's bounded writer. Not a wire commit.
    Queued,
    /// Refused by an item/byte budget or by a session being retired.
    Dropped,
    /// A terminal per-datagram error, carrying its message.
    Failed(String),
}

/// Controls the injected backend send used by [`UdpEgressWriterProbe`].
///
/// Parking is a flag plus a `Notify`, never a sleep, so "the healthy session
/// progressed while the other was blocked" is a scheduling fact the test
/// decides rather than a timing race.
#[allow(dead_code)] // Library test seam
struct UdpEgressSendGate {
    /// Payloads the writer actually committed, in the order it sent them.
    committed: std::sync::Mutex<Vec<Vec<u8>>>,
    /// Sends that have been polled at least once.
    started: AtomicUsize,
    /// While set, the injected send parks instead of completing.
    parked: std::sync::atomic::AtomicBool,
    release: tokio::sync::Notify,
    /// When set, a released send fails instead of succeeding.
    fail: std::sync::atomic::AtomicBool,
}

#[allow(dead_code)] // Library test seam; see the type-level note.
impl UdpEgressSendGate {
    fn new() -> Self {
        Self {
            committed: std::sync::Mutex::new(Vec::new()),
            started: AtomicUsize::new(0),
            parked: std::sync::atomic::AtomicBool::new(false),
            release: tokio::sync::Notify::new(),
            fail: std::sync::atomic::AtomicBool::new(false),
        }
    }

    async fn send(gate: Arc<Self>, data: Bytes) -> Result<usize, std::io::Error> {
        gate.started.fetch_add(1, Ordering::SeqCst);
        loop {
            // Register before the flag load so a concurrent store + wake cannot
            // land between the check and the await.
            let notified = gate.release.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !gate.parked.load(Ordering::Acquire) {
                break;
            }
            notified.await;
        }
        if gate.fail.load(Ordering::Acquire) {
            return Err(std::io::Error::other("injected backend send failure"));
        }
        gate.committed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(data.to_vec());
        Ok(data.len())
    }
}

/// External-test seam for the per-session backend-send writer (issue #5045).
///
/// Builds a REAL [`UdpSession`] with a real connected backend socket and drives
/// the production admission ([`forward_client_datagram_without_blocking`]), the
/// production bounded handoff ([`enqueue_egress_datagram`]) and the production
/// writer ([`spawn_session_egress_writer`]) — never a restatement of them. Only
/// the backend send itself is injectable, so a parked send stands in for a
/// socket waiting on writability or a DTLS driver round trip without a sleep.
#[allow(dead_code)] // Library test seam
pub struct UdpEgressWriterProbe {
    session: Arc<UdpSession>,
    metrics: Arc<UdpProxyMetrics>,
    client_addr: SocketAddr,
    /// The peer the session's backend socket is connected to, so "the fast path
    /// really wrote to the socket" is observable rather than inferred.
    backend_peer: Arc<UdpSocket>,
    gate: Arc<UdpEgressSendGate>,
}

#[allow(dead_code)] // Library test seam; see the type-level note.
impl UdpEgressWriterProbe {
    /// Build one probe session with its writer already installed against the
    /// injected send. Production `ensure_egress_writer` then reuses that
    /// installed sender instead of spawning a second worker.
    pub async fn new() -> Result<Self, String> {
        Self::build(None, Arc::new(UdpProxyMetrics::default())).await
    }

    /// As [`Self::new`], with an amplification guard so the response budget the
    /// datagram path publishes is observable.
    pub async fn with_amplification_factor(factor: Option<f32>) -> Result<Self, String> {
        Self::build(factor, Arc::new(UdpProxyMetrics::default())).await
    }

    /// A second session on the SAME listener, sharing one [`UdpProxyMetrics`],
    /// so "one session parked while another progresses" is observable on one
    /// listener's counters rather than on two unrelated ones.
    pub async fn joining_listener_of(other: &Self) -> Result<Self, String> {
        Self::build(None, Arc::clone(&other.metrics)).await
    }

    async fn build(factor: Option<f32>, metrics: Arc<UdpProxyMetrics>) -> Result<Self, String> {
        let backend_peer = Arc::new(
            UdpSocket::bind("127.0.0.1:0")
                .await
                .map_err(|e| format!("probe backend bind failed: {e}"))?,
        );
        let backend_addr = backend_peer
            .local_addr()
            .map_err(|e| format!("probe backend addr failed: {e}"))?;
        let backend_socket = UdpSocket::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("probe session socket bind failed: {e}"))?;
        backend_socket
            .connect(backend_addr)
            .await
            .map_err(|e| format!("probe session socket connect failed: {e}"))?;
        // Reproduce the state the production fast path always meets. A session
        // socket is created during setup, whose FIRST client datagram goes out
        // through the AWAITED `forward_client_datagram_to_backend`; only later
        // datagrams reach `forward_client_datagram_without_blocking`. That
        // awaited send leaves tokio's cached readiness for this socket
        // writable, and `try_send` answers `WouldBlock` WITHOUT a syscall while
        // that cache is empty (`Registration::try_io` refuses to attempt an
        // operation on a resource the I/O driver has not yet reported ready).
        // A probe socket that was never driven would therefore report gateway
        // congestion that the kernel never signalled.
        backend_socket
            .writable()
            .await
            .map_err(|e| format!("probe session socket writability failed: {e}"))?;

        let client_addr: SocketAddr = "127.0.0.1:34567"
            .parse()
            .map_err(|e| format!("probe client addr: {e}"))?;
        let now = coarse_epoch_millis();
        let session = Arc::new(UdpSession {
            backend_socket: Some(UdpBackendSocket(Arc::new(backend_socket))),
            dtls_conn: None,
            last_activity: AtomicU64::new(now),
            created_at: AtomicU64::new(now),
            connected_wall_at: crate::time_compat::UtcTimestamp::now(),
            expired: std::sync::atomic::AtomicBool::new(false),
            bytes_sent: AtomicU64::new(0),
            bytes_received: crossbeam_utils::CachePadded::new(AtomicU64::new(0)),
            response_budget_remaining: crossbeam_utils::CachePadded::new(AtomicU64::new(0)),
            amplification_factor: factor,
            backend_target: backend_addr.to_string(),
            route_target: None,
            backend_resolved_ip: backend_addr.ip().to_string(),
            sni_hostname: None,
            consumer_username: None,
            principal_origin: None,
            auth_method: None,
            metadata: std::sync::Mutex::new(crate::plugins::MetadataMap::default()),
            plugin_trigger_decisions: Default::default(),
            correlation_ids: Default::default(),
            local_addr: std::sync::OnceLock::new(),
            node_waypoint_destination: None,
            node_waypoint_source: None,
            plugins: crate::proxy::relay_shards::DropArcOnMainRuntime::new(Arc::new(Vec::new())),
            datagram_plugins: Arc::from([]),
            datagram_policy_fence: None,
            datagram_client_ip: Arc::from("127.0.0.1"),
            datagram_client_addr: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            forwarded_client: None,
            datagram_proxy_id: Arc::from("udp-proxy"),
            datagram_proxy_name: Some(Arc::from("UDP Proxy")),
            datagram_payload_kind: StreamBytesKind::PlaintextWire,
            proxy_id: "udp-proxy".to_string(),
            proxy_name: Some("UDP Proxy".to_string()),
            proxy_lifecycle_generation: None,
            proxy_namespace: "ferrum".to_string(),
            backend_scheme: BackendScheme::Udp,
            listen_port: 5300,
            idle_timeout_ms: 60_000,
            stop_reply_task: std::sync::atomic::AtomicBool::new(false),
            stop_notify: Arc::new(tokio::sync::Notify::new()),
            overload_guard: std::sync::Mutex::new(None),
            lb_guard: std::sync::Mutex::new(None),
            per_ip_guard: std::sync::Mutex::new(None),
            hook_ingress_tx: std::sync::Mutex::new(None),
            hook_ingress_queued_bytes: Arc::new(AtomicUsize::new(0)),
            hook_ingress_stop_notify: Arc::new(tokio::sync::Notify::new()),
            setup_stop_notify: tokio::sync::Notify::new(),
            egress_tx: std::sync::Mutex::new(None),
            egress_inflight: AtomicUsize::new(0),
            egress_queued_bytes: AtomicUsize::new(0),
            egress_closed: std::sync::atomic::AtomicBool::new(false),
            authorization: None,
        });

        let gate = Arc::new(UdpEgressSendGate::new());
        let (tx, rx) = mpsc::channel(SESSION_EGRESS_MAX_QUEUED_DATAGRAMS);
        let mut installed = session
            .egress_tx
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *installed = Some(tx);
        drop(installed);
        let send_gate = Arc::clone(&gate);
        spawn_session_egress_writer(
            Arc::clone(&session),
            rx,
            Arc::clone(&metrics),
            client_addr,
            move |_session, data| UdpEgressSendGate::send(Arc::clone(&send_gate), data),
        );

        Ok(Self {
            session,
            metrics,
            client_addr,
            backend_peer,
            gate,
        })
    }

    /// Park every injected backend send until [`Self::release_backend_sends`].
    pub fn park_backend_sends(&self) {
        self.gate.parked.store(true, Ordering::Release);
    }

    /// Release parked sends and let every later one complete immediately.
    pub fn release_backend_sends(&self) {
        self.gate.parked.store(false, Ordering::Release);
        self.gate.release.notify_waiters();
    }

    /// Make released sends fail, so writer error accounting is observable.
    pub fn fail_backend_sends(&self) {
        self.gate.fail.store(true, Ordering::Release);
    }

    /// Drive the production non-blocking admission for one datagram — the exact
    /// call the shared listener's no-hook branch makes.
    pub fn forward_without_blocking(&self, data: &[u8]) -> UdpEgressAdmissionForTest {
        Self::map(forward_client_datagram_without_blocking(
            &self.session,
            data,
            &self.metrics,
            self.client_addr,
            coarse_epoch_millis(),
        ))
    }

    /// Drive the production bounded handoff for one datagram — the exact path a
    /// `WouldBlock` on the connected socket, or DTLS origination, takes.
    pub fn hand_off_to_writer(&self, data: &[u8]) -> UdpEgressAdmissionForTest {
        Self::map(enqueue_egress_datagram(
            &self.session,
            data,
            false,
            &self.metrics,
            self.client_addr,
        ))
    }

    fn map(admission: UdpEgressAdmission) -> UdpEgressAdmissionForTest {
        match admission {
            UdpEgressAdmission::Sent => UdpEgressAdmissionForTest::Sent,
            UdpEgressAdmission::Queued => UdpEgressAdmissionForTest::Queued,
            UdpEgressAdmission::Dropped => UdpEgressAdmissionForTest::Dropped,
            UdpEgressAdmission::Failed(error) => {
                UdpEgressAdmissionForTest::Failed(error.to_string())
            }
        }
    }

    /// Datagrams the writer currently owns (queued plus in flight) — the FIFO
    /// fence the fast path reads.
    pub fn queued_datagrams(&self) -> usize {
        self.session.egress_inflight.load(Ordering::Acquire)
    }

    /// Payload bytes charged to this session's writer.
    pub fn queued_bytes(&self) -> usize {
        self.session.egress_queued_bytes.load(Ordering::Relaxed)
    }

    /// Payload bytes charged to the listener-wide writer budget.
    pub fn listener_queued_bytes(&self) -> usize {
        self.metrics.egress_queued_bytes.load(Ordering::Relaxed)
    }

    /// Datagrams refused by the writer's budgets (gateway backpressure).
    pub fn queue_drops(&self) -> u64 {
        self.metrics.egress_queue_drops.load(Ordering::Relaxed)
    }

    /// Sends handed off to the writer rather than written inline.
    pub fn handoffs(&self) -> u64 {
        self.metrics.egress_handoffs.load(Ordering::Relaxed)
    }

    /// Backend send failures the writer observed.
    pub fn send_errors(&self) -> u64 {
        self.metrics.egress_send_errors.load(Ordering::Relaxed)
    }

    /// Listener `datagrams_out`, moved only by a settled send.
    pub fn datagrams_out(&self) -> u64 {
        self.metrics.datagrams_out()
    }

    /// Listener `bytes_out`, moved only by a settled send.
    pub fn bytes_out(&self) -> u64 {
        self.metrics.bytes_out()
    }

    /// Client→backend bytes accounted to this session.
    pub fn bytes_sent(&self) -> u64 {
        self.session.bytes_sent.load(Ordering::Relaxed)
    }

    /// Remaining backend→client amplification budget.
    pub fn response_budget(&self) -> u64 {
        self.session
            .response_budget_remaining
            .load(Ordering::Relaxed)
    }

    /// Payloads the injected backend send committed, in wire order.
    pub fn committed_sends(&self) -> Vec<Vec<u8>> {
        self.gate
            .committed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Injected sends that have been polled at least once.
    pub fn started_sends(&self) -> usize {
        self.gate.started.load(Ordering::SeqCst)
    }

    /// Await one datagram at the backend peer. Used only where the caller has
    /// already established that the inline fast path accepted a send.
    pub async fn backend_peer_recv(&self) -> Result<Vec<u8>, String> {
        let mut buf = vec![0u8; MAX_UDP_DATAGRAM_SIZE];
        let n = self
            .backend_peer
            .recv(&mut buf)
            .await
            .map_err(|e| format!("probe backend recv failed: {e}"))?;
        Ok(buf[..n].to_vec())
    }

    /// Whatever actually reached the connected backend peer, if anything. Only
    /// the inline fast path writes to that socket; the injected writer send
    /// does not, which is what makes overtaking observable.
    pub fn backend_peer_received(&self) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; MAX_UDP_DATAGRAM_SIZE];
        match self.backend_peer.try_recv(&mut buf) {
            Ok(n) => Some(buf[..n].to_vec()),
            Err(_) => None,
        }
    }

    /// Whether the egress-writer sender is still installed. Teardown takes it.
    pub fn writer_installed(&self) -> bool {
        self.session
            .egress_tx
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some()
    }

    /// Run the production teardown the idle-cleanup task performs: mark this
    /// generation expired, wake the reply task, and close the per-session
    /// client→backend workers through the ONE production call.
    pub fn retire_session(&self) {
        let session = self.session.as_ref();
        session.expired.store(true, Ordering::Release);
        signal_udp_reply_task_stop(&session.stop_reply_task, session.stop_notify.as_ref());
        session.close_hook_ingress();
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BackendDtlsConfigCache, BackendDtlsConfigCacheState, DtlsDisconnectContext,
        STREAM_ERR_BACKEND_DTLS_HANDSHAKE_FAILED, StreamSetupKind, UdpDisconnectContext,
        UdpSession, build_dtls_stream_summary, build_udp_stream_summary,
        cached_backend_dtls_config, dtls_disconnect_cause, dtls_disconnect_direction,
        emit_udp_stream_disconnect, find_stream_setup_error, forward_client_datagram_to_backend,
        reserve_udp_session_slot, resolve_or_reuse_backend_target, stream_duration_ms_from_mono,
        udp_idle_expired, udp_session_shard_amount,
    };
    use crate::config::types::{BackendScheme, BackendTlsConfig, Proxy};
    use crate::health_check::HealthChecker;
    use crate::load_balancer::LoadBalancerCache;
    use crate::plugins::{
        Plugin, StreamTransactionSummary, UdpDatagramContext, UdpDatagramVerdict,
    };
    use crate::proxy::GatewayConfig;
    use async_trait::async_trait;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Mutex, MutexGuard};
    use std::time::Duration;
    use tokio::net::UdpSocket;
    use tokio::sync::oneshot;

    fn shift_wall(
        wall: crate::time_compat::UtcTimestamp,
        by: ::time::SignedDuration,
    ) -> crate::time_compat::UtcTimestamp {
        wall.checked_add(by).expect("test wall time stays in range")
    }

    fn make_udp_session() -> UdpSession {
        UdpSession {
            plugin_trigger_decisions: Default::default(),
            backend_socket: None,
            dtls_conn: None,
            last_activity: AtomicU64::new(1_710_000_000_500),
            created_at: AtomicU64::new(1_710_000_000_000),
            connected_wall_at: crate::time_compat::UtcTimestamp::from_unix_timestamp_millis(
                1_710_000_000_000,
            )
            .expect("fixed test wall connect time"),
            expired: std::sync::atomic::AtomicBool::new(false),
            bytes_sent: AtomicU64::new(128),
            bytes_received: crossbeam_utils::CachePadded::new(AtomicU64::new(256)),
            response_budget_remaining: crossbeam_utils::CachePadded::new(AtomicU64::new(0)),
            amplification_factor: None,
            backend_target: "10.0.0.50:5353".to_string(),
            route_target: None,
            backend_resolved_ip: "10.0.0.50".to_string(),
            sni_hostname: None,
            consumer_username: None,
            principal_origin: None,
            auth_method: None,
            metadata: std::sync::Mutex::new(crate::plugins::MetadataMap::from_iter([(
                "request_id".to_string(),
                "stream-123".to_string(),
            )])),
            correlation_ids: Default::default(),
            local_addr: std::sync::OnceLock::new(),
            node_waypoint_destination: None,
            node_waypoint_source: None,
            plugins: crate::proxy::relay_shards::DropArcOnMainRuntime::new(Arc::new(Vec::new())),
            datagram_plugins: Arc::from([]),
            datagram_policy_fence: None,
            datagram_client_ip: Arc::from("127.0.0.1"),
            datagram_client_addr: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            forwarded_client: None,
            datagram_proxy_id: Arc::from("udp-proxy"),
            datagram_proxy_name: Some(Arc::from("UDP Proxy")),
            datagram_payload_kind: crate::plugins::StreamBytesKind::PlaintextWire,
            proxy_id: "udp-proxy".to_string(),
            proxy_name: Some("UDP Proxy".to_string()),
            proxy_lifecycle_generation: None,
            proxy_namespace: "ferrum".to_string(),
            backend_scheme: BackendScheme::Udp,
            listen_port: 5300,
            idle_timeout_ms: 60_000,
            stop_reply_task: std::sync::atomic::AtomicBool::new(false),
            stop_notify: Arc::new(tokio::sync::Notify::new()),
            // Tests build sessions without an overload state; the guard slot
            // stays empty for unit tests that exercise summary emission only.
            overload_guard: std::sync::Mutex::new(None),
            lb_guard: std::sync::Mutex::new(None),
            per_ip_guard: std::sync::Mutex::new(None),
            hook_ingress_tx: std::sync::Mutex::new(None),
            hook_ingress_queued_bytes: Arc::new(AtomicUsize::new(0)),
            hook_ingress_stop_notify: Arc::new(tokio::sync::Notify::new()),
            setup_stop_notify: tokio::sync::Notify::new(),
            egress_tx: std::sync::Mutex::new(None),
            egress_inflight: AtomicUsize::new(0),
            egress_queued_bytes: AtomicUsize::new(0),
            egress_closed: std::sync::atomic::AtomicBool::new(false),
            // Unauthenticated by default: the authorization contract does not
            // bound a session that admitted no principal.
            authorization: None,
        }
    }

    #[tokio::test]
    async fn failed_backend_forward_preserves_activity_and_response_budget() {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let mut raw_session = make_udp_session();
        raw_session.backend_socket = Some(super::UdpBackendSocket(socket));
        // A guarded session is what makes the "publish before send" invariant
        // observable: the remaining budget is what the backend→client path
        // charges.
        raw_session.amplification_factor = Some(2.0);
        raw_session
            .last_activity
            .store(1_710_000_000_500, Ordering::Relaxed);
        let session = Arc::new(raw_session);
        super::COARSE_EPOCH_MS.store(1_710_000_001_000, Ordering::Relaxed);

        let err = forward_client_datagram_to_backend(&session, b"payload")
            .await
            .unwrap_err();

        assert!(
            err.to_string().contains("send to backend failed"),
            "expected unconnected UDP socket send failure, got {err}"
        );
        assert_eq!(
            session.last_activity.load(Ordering::Relaxed),
            1_710_000_000_500,
            "failed client-to-backend forwards must not refresh idle activity"
        );
        assert_eq!(
            session.bytes_sent.load(Ordering::Relaxed),
            128,
            "failed sends must not increment bytes_sent"
        );
        assert_eq!(
            session.response_budget_remaining.load(Ordering::Acquire),
            b"payload".len() as u64 * 2,
            "a failed send must still leave the earned response budget"
        );
    }

    fn test_dtls_proxy() -> Proxy {
        let mut proxy: Proxy = serde_yaml::from_str(
            r#"
id: dtls-proxy
backend_scheme: dtls
backend_host: localhost
backend_port: 8443
listen_port: 9443
backend_tls_verify_server_cert: false
"#,
        )
        .unwrap();
        proxy.resolved_tls = BackendTlsConfig::from_proxy(&proxy);
        proxy
    }

    #[test]
    fn backend_dtls_config_cache_reuses_ephemeral_certificate() {
        let proxy = test_dtls_proxy();
        let cache: BackendDtlsConfigCache = Arc::new(BackendDtlsConfigCacheState::new(
            Arc::new(AtomicU64::new(0)),
            None,
        ));
        let crls = Arc::new(Vec::new());

        let first =
            cached_backend_dtls_config(&cache, &proxy, "localhost", true, &crls, None).unwrap();
        let second =
            cached_backend_dtls_config(&cache, &proxy, "localhost", true, &crls, None).unwrap();

        assert_eq!(cache.entries.len(), 1);
        assert_eq!(
            first.certificate.certificates(),
            second.certificate.certificates(),
            "cached DTLS params should reuse the generated ephemeral certificate"
        );
    }

    #[test]
    fn backend_dtls_config_cache_isolates_same_id_across_namespaces() {
        let proxy = test_dtls_proxy();
        let mut other_namespace = proxy.clone();
        other_namespace.namespace = "tenant-b".to_string();
        let cache: BackendDtlsConfigCache = Arc::new(BackendDtlsConfigCacheState::new(
            Arc::new(AtomicU64::new(0)),
            None,
        ));
        let crls = Arc::new(Vec::new());

        let first =
            cached_backend_dtls_config(&cache, &proxy, "localhost", true, &crls, None).unwrap();
        let second =
            cached_backend_dtls_config(&cache, &other_namespace, "localhost", true, &crls, None)
                .unwrap();

        assert_eq!(
            cache.entries.len(),
            2,
            "same-ID proxies in different namespaces need distinct DTLS cache entries"
        );
        assert_ne!(
            first.certificate.certificates(),
            second.certificate.certificates(),
            "one namespace must not reuse another namespace's generated DTLS client identity"
        );
    }

    #[test]
    fn backend_dtls_config_cache_rebuilds_after_reload_epoch_bump() {
        let proxy = test_dtls_proxy();
        let reload_epoch = Arc::new(AtomicU64::new(0));
        let cache: BackendDtlsConfigCache =
            Arc::new(BackendDtlsConfigCacheState::new(reload_epoch.clone(), None));
        let crls = Arc::new(Vec::new());

        let first =
            cached_backend_dtls_config(&cache, &proxy, "localhost", true, &crls, None).unwrap();
        assert_eq!(cache.entries.len(), 1);

        // Backend TLS live reload observed rotated bytes on disk and bumped
        // the shared epoch: the next session must rebuild instead of serving
        // the stale params, and the stale entry must be garbage-collected.
        reload_epoch.fetch_add(1, Ordering::AcqRel);
        let second =
            cached_backend_dtls_config(&cache, &proxy, "localhost", true, &crls, None).unwrap();

        assert_eq!(
            cache.entries.len(),
            1,
            "pre-reload entry should be cleared, leaving only the rebuilt one"
        );
        assert_ne!(
            first.certificate.certificates(),
            second.certificate.certificates(),
            "a reload epoch bump must rebuild DTLS params (fresh ephemeral cert)"
        );

        // Stable epoch afterwards: the rebuilt entry is reused again.
        let third =
            cached_backend_dtls_config(&cache, &proxy, "localhost", true, &crls, None).unwrap();
        assert_eq!(
            second.certificate.certificates(),
            third.certificate.certificates(),
            "without another reload the rebuilt params are served from cache"
        );
    }

    #[test]
    fn test_build_dtls_stream_summary_preserves_bytes_error_and_metadata() {
        let client_addr: SocketAddr = "127.0.0.1:54000".parse().unwrap();
        // Wall timestamps deliberately disagree with the monotonic duration to
        // prove duration_ms is not derived from civil-clock subtraction.
        let connected_at = shift_wall(
            crate::time_compat::UtcTimestamp::now(),
            ::time::SignedDuration::hours(-2),
        );
        let disconnected_at = shift_wall(
            crate::time_compat::UtcTimestamp::now(),
            ::time::SignedDuration::hours(-3),
        );
        let metadata = crate::plugins::MetadataMap::from_iter([(
            "request_id".to_string(),
            "dtls-123".to_string(),
        )]);
        let correlation_ids = Default::default();

        let summary = build_dtls_stream_summary(DtlsDisconnectContext {
            plugin_trigger_decisions: Default::default(),
            namespace: "ferrum",
            proxy_id: "dtls-proxy",
            proxy_name: Some("DTLS Proxy"),
            proxy_lifecycle_generation: None,
            resolved_client: client_addr,
            consumer_username: Some("alice".to_string()),
            principal_origin: Some(crate::plugins::utils::principal::PrincipalOrigin::Consumer),
            auth_method: None,
            backend_target: "10.0.0.60:7443",
            backend_resolved_ip: Some("10.0.0.60"),
            backend_scheme: BackendScheme::Dtls,
            listen_port: 7443,
            connected_at,
            disconnected_at,
            duration_ms: 750.0,
            bytes_sent: 321,
            bytes_received: 654,
            connection_error: Some("tls alert".to_string()),
            error_class: Some(crate::retry::ErrorClass::TlsError),
            disconnect_direction: None,
            disconnect_cause: Some(crate::plugins::DisconnectCause::RecvError),
            sni_hostname: None,
            metadata: &metadata,
            correlation_ids: &correlation_ids,
        });

        assert_eq!(summary.proxy_id, "dtls-proxy");
        assert_eq!(summary.proxy_name.as_deref(), Some("DTLS Proxy"));
        assert_eq!(summary.client_ip, "127.0.0.1");
        assert_eq!(summary.consumer_username.as_deref(), Some("alice"));
        assert_eq!(summary.backend_target, "10.0.0.60:7443");
        assert_eq!(summary.backend_resolved_ip.as_deref(), Some("10.0.0.60"));
        assert_eq!(summary.protocol, "dtls");
        assert_eq!(summary.listen_port, 7443);
        assert_eq!(summary.bytes_sent, 321);
        assert_eq!(summary.bytes_received, 654);
        assert_eq!(summary.connection_error.as_deref(), Some("tls alert"));
        assert_eq!(
            summary.error_class,
            Some(crate::retry::ErrorClass::TlsError)
        );
        assert_eq!(summary.sni_hostname, None);
        assert_eq!(
            summary
                .metadata
                .get(crate::plugins::REQUEST_ID_METADATA_KEY)
                .map(String::as_str),
            Some("dtls-123")
        );
        assert_eq!(summary.duration_ms, 750.0);
        assert_eq!(summary.timestamp_connected, connected_at.to_rfc3339());
        assert_eq!(summary.timestamp_disconnected, disconnected_at.to_rfc3339());
    }

    #[test]
    fn test_build_dtls_stream_summary_preserves_terminating_sni() {
        // Terminating DTLS extracts ClientHello SNI into the accepted connection
        // and StreamConnectionContext; the disconnect summary must keep the same
        // value for logging sinks (issue #2531).
        let client_addr: SocketAddr = "127.0.0.1:54000".parse().unwrap();
        let connected_at = crate::time_compat::UtcTimestamp::now();
        let disconnected_at = shift_wall(connected_at, ::time::SignedDuration::milliseconds(42));
        let metadata = crate::plugins::MetadataMap::default();
        let correlation_ids = Default::default();
        let sni = Some("device.example".to_string());

        let summary = build_dtls_stream_summary(DtlsDisconnectContext {
            plugin_trigger_decisions: Default::default(),
            namespace: "ferrum",
            proxy_id: "dtls-proxy",
            proxy_name: Some("DTLS Proxy"),
            proxy_lifecycle_generation: None,
            resolved_client: client_addr,
            consumer_username: Some("alice".to_string()),
            principal_origin: Some(crate::plugins::utils::principal::PrincipalOrigin::Consumer),
            auth_method: Some("mtls_auth"),
            backend_target: "10.0.0.60:7443",
            backend_resolved_ip: Some("10.0.0.60"),
            backend_scheme: BackendScheme::Dtls,
            listen_port: 7443,
            connected_at,
            disconnected_at,
            duration_ms: 42.0,
            bytes_sent: 16,
            bytes_received: 32,
            connection_error: None,
            error_class: None,
            disconnect_direction: None,
            disconnect_cause: Some(crate::plugins::DisconnectCause::GracefulShutdown),
            sni_hostname: sni.clone(),
            metadata: &metadata,
            correlation_ids: &correlation_ids,
        });

        assert_eq!(summary.sni_hostname.as_deref(), Some("device.example"));
        assert_eq!(summary.consumer_username.as_deref(), Some("alice"));
        assert_eq!(summary.auth_method, Some("mtls_auth"));
        assert_eq!(
            summary.sni_hostname, sni,
            "disconnect SNI must match the connect-time value"
        );
        let json = serde_json::to_value(&summary).expect("stream summary serializes");
        assert_eq!(json["sni_hostname"], "device.example");
    }

    struct CapturePlugin {
        summaries: Arc<Mutex<Vec<StreamTransactionSummary>>>,
    }

    #[async_trait]
    impl Plugin for CapturePlugin {
        fn name(&self) -> &str {
            "capture"
        }

        async fn on_stream_disconnect(&self, summary: &StreamTransactionSummary) {
            lock(&self.summaries).push(summary.clone());
        }
    }

    fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
        mutex.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn test_build_udp_stream_summary_preserves_bytes_error_and_metadata() {
        let session = make_udp_session();
        let disconnected_wall_at =
            crate::time_compat::UtcTimestamp::from_unix_timestamp_millis(1_710_000_001_500)
                .unwrap();

        let summary = build_udp_stream_summary(UdpDisconnectContext {
            namespace: "ferrum",
            proxy_id: "udp-proxy",
            proxy_name: Some("UDP Proxy"),
            session: &session,
            backend_scheme: BackendScheme::Udp,
            listen_port: 5353,
            disconnected_ms: 1_710_000_001_500,
            disconnected_wall_at,
            connection_error: Some("connection reset by peer".to_string()),
            error_class: Some(crate::retry::ErrorClass::ConnectionReset),
            disconnect_direction: Some(crate::plugins::Direction::BackendToClient),
            disconnect_cause: Some(crate::plugins::DisconnectCause::BackendError),
        });

        assert_eq!(summary.proxy_id, "udp-proxy");
        assert_eq!(summary.proxy_name.as_deref(), Some("UDP Proxy"));
        assert_eq!(summary.client_ip, "127.0.0.1");
        assert_eq!(summary.backend_target, "10.0.0.50:5353");
        assert_eq!(summary.backend_resolved_ip.as_deref(), Some("10.0.0.50"));
        assert_eq!(summary.protocol, "udp");
        assert_eq!(summary.listen_port, 5353);
        assert_eq!(summary.duration_ms, 1500.0);
        assert_eq!(summary.bytes_sent, 128);
        assert_eq!(summary.bytes_received, 256);
        assert_eq!(
            summary.connection_error.as_deref(),
            Some("connection reset by peer")
        );
        assert_eq!(
            summary.error_class,
            Some(crate::retry::ErrorClass::ConnectionReset)
        );
        assert_eq!(
            summary
                .metadata
                .get(crate::plugins::REQUEST_ID_METADATA_KEY)
                .map(String::as_str),
            Some("stream-123")
        );
        assert_eq!(
            summary.timestamp_connected,
            session.connected_wall_at.to_rfc3339()
        );
        assert_eq!(
            summary.timestamp_disconnected,
            disconnected_wall_at.to_rfc3339()
        );
        assert_eq!(summary.sni_hostname, None);
    }

    #[test]
    fn test_build_udp_stream_summary_preserves_passthrough_sni() {
        // UDP/DTLS passthrough peeks ClientHello SNI into UdpSession and must
        // surface it on the disconnect summary (parity with terminating DTLS).
        let mut session = make_udp_session();
        session.sni_hostname = Some("passthrough.example".to_string());
        let disconnected_wall_at =
            crate::time_compat::UtcTimestamp::from_unix_timestamp_millis(1_710_000_001_500)
                .unwrap();

        let summary = build_udp_stream_summary(UdpDisconnectContext {
            namespace: "ferrum",
            proxy_id: "udp-proxy",
            proxy_name: Some("UDP Proxy"),
            session: &session,
            backend_scheme: BackendScheme::Udp,
            listen_port: 5353,
            disconnected_ms: 1_710_000_001_500,
            disconnected_wall_at,
            connection_error: None,
            error_class: None,
            disconnect_direction: None,
            disconnect_cause: Some(crate::plugins::DisconnectCause::GracefulShutdown),
        });

        assert_eq!(summary.sni_hostname.as_deref(), Some("passthrough.example"));
        let json = serde_json::to_value(&summary).expect("udp summary serializes");
        assert_eq!(json["sni_hostname"], "passthrough.example");
    }

    #[test]
    fn udp_duration_and_idle_use_monotonic_clock_not_wall() {
        // Injected mono endpoints: 1500 ms elapsed even when wall jumps
        // backward (disconnect wall before connect wall).
        assert_eq!(
            stream_duration_ms_from_mono(1_000, 2_500),
            1_500.0,
            "normal mono advance"
        );
        assert_eq!(
            stream_duration_ms_from_mono(2_500, 1_000),
            0.0,
            "saturating_sub must not go negative on mono inversion"
        );

        let session = make_udp_session();
        // Wall disconnect is an hour *before* connect — the old wall-delta
        // path would clamp toward zero / go negative. Mono endpoints still
        // report the real 1500 ms session.
        let wall_disconnect =
            shift_wall(session.connected_wall_at, ::time::SignedDuration::hours(-1));
        let summary = build_udp_stream_summary(UdpDisconnectContext {
            namespace: "ferrum",
            proxy_id: "udp-proxy",
            proxy_name: Some("UDP Proxy"),
            session: &session,
            backend_scheme: BackendScheme::Udp,
            listen_port: 5353,
            disconnected_ms: 1_710_000_001_500,
            disconnected_wall_at: wall_disconnect,
            connection_error: None,
            error_class: None,
            disconnect_direction: None,
            disconnect_cause: Some(crate::plugins::DisconnectCause::GracefulShutdown),
        });
        assert_eq!(summary.duration_ms, 1_500.0);
        assert_eq!(summary.timestamp_disconnected, wall_disconnect.to_rfc3339());

        // Idle expiry follows injected mono, independent of wall.
        assert!(
            !udp_idle_expired(1_000, 1_000, 60_000),
            "fresh activity must not expire"
        );
        assert!(
            !udp_idle_expired(61_000, 1_000, 60_000),
            "exactly at timeout is still alive (strict >)"
        );
        assert!(
            udp_idle_expired(61_001, 1_000, 60_000),
            "mono advance past timeout must expire"
        );
        assert!(
            !udp_idle_expired(500, 1_000, 60_000),
            "mono going \"backward\" saturates to zero elapsed — never freezes forever"
        );

        // Forward wall jump without mono advance: duration stays at the mono
        // delta (not inflated by civil-clock skew).
        let forward_wall = shift_wall(session.connected_wall_at, ::time::SignedDuration::hours(5));
        let forward_summary = build_udp_stream_summary(UdpDisconnectContext {
            namespace: "ferrum",
            proxy_id: "udp-proxy",
            proxy_name: None,
            session: &session,
            backend_scheme: BackendScheme::Udp,
            listen_port: 5353,
            disconnected_ms: 1_710_000_000_250,
            disconnected_wall_at: forward_wall,
            connection_error: None,
            error_class: None,
            disconnect_direction: None,
            disconnect_cause: None,
        });
        assert_eq!(forward_summary.duration_ms, 250.0);
    }

    #[test]
    fn dtls_summary_duration_ignores_wall_clock_rollback() {
        let connected_at = crate::time_compat::UtcTimestamp::now();
        // Wall jumped backward an hour while the Instant-derived duration is 900 ms.
        let disconnected_at = shift_wall(connected_at, ::time::SignedDuration::hours(-1));
        let correlation_ids = Default::default();
        let metadata = crate::plugins::MetadataMap::default();
        let summary = build_dtls_stream_summary(DtlsDisconnectContext {
            plugin_trigger_decisions: Default::default(),
            namespace: "ferrum",
            proxy_id: "dtls-proxy",
            proxy_name: None,
            proxy_lifecycle_generation: None,
            resolved_client: "127.0.0.1:54000".parse().unwrap(),
            consumer_username: None,
            principal_origin: None,
            auth_method: None,
            backend_target: "10.0.0.60:7443",
            backend_resolved_ip: None,
            backend_scheme: BackendScheme::Dtls,
            listen_port: 7443,
            connected_at,
            disconnected_at,
            duration_ms: 900.0,
            bytes_sent: 0,
            bytes_received: 0,
            connection_error: None,
            error_class: None,
            disconnect_direction: None,
            disconnect_cause: Some(crate::plugins::DisconnectCause::IdleTimeout),
            sni_hostname: None,
            metadata: &metadata,
            correlation_ids: &correlation_ids,
        });
        assert_eq!(summary.duration_ms, 900.0);
        assert!(
            (disconnected_at - connected_at).whole_milliseconds() < 0,
            "fixture must keep a negative wall delta"
        );
    }

    #[test]
    fn dtls_frontend_duration_and_idle_use_monotonic_clock() {
        // Mirrors the frontend DTLS handler: Instant for duration_ms, wall
        // clocks only for rendering, idle via the same udp_idle_expired
        // predicate as `dtls_shared_idle_watchdog`.
        use std::time::Instant;

        let connected_mono = Instant::now();
        let connected_wall = crate::time_compat::UtcTimestamp::now();
        let disconnected_wall_rollback =
            shift_wall(connected_wall, ::time::SignedDuration::hours(-1));
        let correlation_ids = Default::default();
        let metadata = crate::plugins::MetadataMap::default();

        // Production pattern: duration_ms = connected_mono.elapsed(), never
        // (disconnected_wall - connected_wall).
        let duration_ms = connected_mono.elapsed().as_millis() as f64;
        let summary = build_dtls_stream_summary(DtlsDisconnectContext {
            plugin_trigger_decisions: Default::default(),
            namespace: "ferrum",
            proxy_id: "dtls-proxy",
            proxy_name: Some("DTLS Frontend"),
            proxy_lifecycle_generation: None,
            resolved_client: "127.0.0.1:54000".parse().unwrap(),
            consumer_username: None,
            principal_origin: None,
            auth_method: None,
            backend_target: "10.0.0.60:7443",
            backend_resolved_ip: Some("10.0.0.60"),
            backend_scheme: BackendScheme::Dtls,
            listen_port: 7443,
            connected_at: connected_wall,
            disconnected_at: disconnected_wall_rollback,
            duration_ms,
            bytes_sent: 16,
            bytes_received: 32,
            connection_error: None,
            error_class: None,
            disconnect_direction: None,
            disconnect_cause: Some(crate::plugins::DisconnectCause::IdleTimeout),
            sni_hostname: None,
            metadata: &metadata,
            correlation_ids: &correlation_ids,
        });
        assert!(
            summary.duration_ms < 5_000.0,
            "Instant elapsed must ignore hour wall rollback; got {}",
            summary.duration_ms
        );
        assert!(
            (disconnected_wall_rollback - connected_wall).whole_milliseconds() < 0,
            "fixture must keep a negative wall delta"
        );
        assert_eq!(
            summary.timestamp_connected,
            connected_wall.to_rfc3339(),
            "wall connect preserved for rendering"
        );
        assert_eq!(
            summary.timestamp_disconnected,
            disconnected_wall_rollback.to_rfc3339(),
            "wall disconnect preserved for rendering"
        );

        // Forward civil-clock step: duration still Instant-based (not inflated).
        let disconnected_wall_forward =
            shift_wall(connected_wall, ::time::SignedDuration::hours(5));
        let duration_forward = connected_mono.elapsed().as_millis() as f64;
        let forward_summary = build_dtls_stream_summary(DtlsDisconnectContext {
            plugin_trigger_decisions: Default::default(),
            namespace: "ferrum",
            proxy_id: "dtls-proxy",
            proxy_name: None,
            proxy_lifecycle_generation: None,
            resolved_client: "127.0.0.1:54000".parse().unwrap(),
            consumer_username: None,
            principal_origin: None,
            auth_method: None,
            backend_target: "10.0.0.60:7443",
            backend_resolved_ip: None,
            backend_scheme: BackendScheme::Dtls,
            listen_port: 7443,
            connected_at: connected_wall,
            disconnected_at: disconnected_wall_forward,
            duration_ms: duration_forward,
            bytes_sent: 0,
            bytes_received: 0,
            connection_error: None,
            error_class: None,
            disconnect_direction: None,
            disconnect_cause: None,
            sni_hostname: None,
            metadata: &metadata,
            correlation_ids: &correlation_ids,
        });
        assert!(
            forward_summary.duration_ms < 5_000.0,
            "Instant elapsed must ignore forward wall jump; got {}",
            forward_summary.duration_ms
        );
        assert_eq!(
            forward_summary.timestamp_disconnected,
            disconnected_wall_forward.to_rfc3339()
        );

        // DTLS idle watchdog: injected mono endpoints, independent of wall.
        // Forward wall would have expired an epoch-based watchdog immediately;
        // mono without advance must keep the session alive.
        assert!(
            !udp_idle_expired(1_000, 1_000, 60_000),
            "DTLS idle: no mono advance → not expired"
        );
        assert!(
            !udp_idle_expired(61_000, 1_000, 60_000),
            "DTLS idle: exactly at timeout still alive (strict >)"
        );
        assert!(
            udp_idle_expired(61_001, 1_000, 60_000),
            "DTLS idle: mono past timeout must expire"
        );
        assert!(
            !udp_idle_expired(500, 1_000, 60_000),
            "DTLS idle: mono \"rollback\" saturates — must not freeze forever"
        );
    }

    #[tokio::test]
    async fn test_emit_udp_stream_disconnect_notifies_plugins() {
        let session = make_udp_session();
        session.bytes_sent.store(512, Ordering::Relaxed);
        session.bytes_received.store(1024, Ordering::Relaxed);

        let captured = Arc::new(Mutex::new(Vec::new()));
        let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(CapturePlugin {
            summaries: Arc::clone(&captured),
        })];

        emit_udp_stream_disconnect(
            &plugins,
            UdpDisconnectContext {
                namespace: "ferrum",
                proxy_id: "udp-proxy",
                proxy_name: Some("UDP Proxy"),
                session: &session,
                backend_scheme: BackendScheme::Dtls,
                listen_port: 7443,
                disconnected_ms: 1_710_000_002_000,
                disconnected_wall_at: crate::time_compat::UtcTimestamp::now(),
                connection_error: Some(STREAM_ERR_BACKEND_DTLS_HANDSHAKE_FAILED.to_string()),
                error_class: Some(crate::retry::ErrorClass::TlsError),
                disconnect_direction: Some(crate::plugins::Direction::BackendToClient),
                disconnect_cause: Some(crate::plugins::DisconnectCause::BackendError),
            },
        )
        .await;

        let summaries = lock(&captured);
        assert_eq!(summaries.len(), 1);
        let summary = &summaries[0];
        assert_eq!(summary.protocol, "dtls");
        assert_eq!(summary.bytes_sent, 512);
        assert_eq!(summary.bytes_received, 1024);
        assert_eq!(summary.listen_port, 7443);
        assert_eq!(
            summary.connection_error.as_deref(),
            Some(STREAM_ERR_BACKEND_DTLS_HANDSHAKE_FAILED)
        );
        assert_eq!(
            summary.error_class,
            Some(crate::retry::ErrorClass::TlsError)
        );
    }

    // --- typed cause/direction tests for DTLS sessions (Gap 2 + Gap 4) ---

    #[test]
    fn typed_dtls_kind_drives_cause_and_direction() {
        use crate::plugins::{Direction, DisconnectCause};
        use crate::proxy::stream_error::{StreamSetupError, StreamSetupKind};
        use crate::retry::ErrorClass;

        // Backend DTLS handshake = backend-side, b2c direction.
        let e: anyhow::Error =
            StreamSetupError::new(StreamSetupKind::BackendDtlsHandshake, ": handshake failed")
                .into();
        assert_eq!(
            dtls_disconnect_cause(&e, &ErrorClass::TlsError),
            DisconnectCause::BackendError
        );
        assert_eq!(
            dtls_disconnect_direction(&e, &ErrorClass::TlsError),
            Direction::BackendToClient
        );
    }

    #[test]
    fn untyped_dtls_session_falls_back_to_class() {
        use crate::plugins::{Direction, DisconnectCause};
        use crate::retry::ErrorClass;

        // Generic recv error from the DTLS session — no typed kind in chain.
        // Falls back to class: ConnectionReset → backend-side / b2c.
        let e: anyhow::Error = anyhow::anyhow!("decrypt error mid-session");
        assert_eq!(
            dtls_disconnect_cause(&e, &ErrorClass::ConnectionReset),
            DisconnectCause::BackendError
        );
        assert_eq!(
            dtls_disconnect_direction(&e, &ErrorClass::ConnectionReset),
            Direction::BackendToClient
        );
    }

    #[test]
    fn typed_kind_overrides_class_for_dtls_too() {
        use crate::plugins::{Direction, DisconnectCause};
        use crate::proxy::stream_error::{StreamSetupError, StreamSetupKind};
        use crate::retry::ErrorClass;

        // RejectedByPlugin (client-side) classified misleadingly as
        // ConnectionReset (which the class fallback calls backend-side).
        // Typed kind must win.
        let e: anyhow::Error =
            StreamSetupError::new(StreamSetupKind::RejectedByPlugin, "(UDP session)").into();
        assert_eq!(
            dtls_disconnect_cause(&e, &ErrorClass::ConnectionReset),
            DisconnectCause::RecvError
        );
        assert_eq!(
            dtls_disconnect_direction(&e, &ErrorClass::ConnectionReset),
            Direction::ClientToBackend
        );
    }

    #[test]
    fn udp_dtls_idle_timeout_maps_to_idle_cause() {
        use crate::plugins::{Direction, DisconnectCause};
        use crate::retry::ErrorClass;

        let e: anyhow::Error = super::UdpDtlsIdleTimeout.into();
        assert_eq!(
            dtls_disconnect_cause(&e, &ErrorClass::ReadWriteTimeout),
            DisconnectCause::IdleTimeout
        );
        assert_eq!(
            dtls_disconnect_direction(&e, &ErrorClass::ReadWriteTimeout),
            Direction::Unknown
        );
    }

    fn test_pending_map() -> super::PendingSessionMap {
        Arc::new(super::PendingSessionTable::with_shard_amount(4))
    }

    /// Open a pending gate through the production insert path.
    fn open_test_gate(pending: &super::PendingSessionMap, key: &super::UdpSessionKey) {
        assert!(
            super::try_insert_pending_session_gate(pending, key, usize::MAX, None)
                .expect("gate below cap"),
            "gate must be newly inserted"
        );
    }

    fn test_client_addr() -> std::net::SocketAddr {
        "127.0.0.1:40000".parse().expect("valid addr")
    }

    fn test_session_key() -> super::UdpSessionKey {
        super::UdpSessionKey::undestined(test_client_addr(), 1)
    }

    #[test]
    fn pending_datagram_queue_preserves_order_and_enforces_caps() {
        let mut queue = super::PendingDatagramQueue::default();

        // Zero-length datagrams are valid UDP and must be queued.
        assert!(queue.push_bounded(&[], Some(7)));
        assert!(queue.push_bounded(&[1], Some(8)));
        assert!(queue.push_bounded(&[2, 2], None));
        assert_eq!(
            queue.datagrams,
            vec![
                super::PendingDatagram {
                    data: Vec::new(),
                    ingress_ifindex: Some(7),
                },
                super::PendingDatagram {
                    data: vec![1],
                    ingress_ifindex: Some(8),
                },
                super::PendingDatagram {
                    data: vec![2, 2],
                    ingress_ifindex: None,
                },
            ],
            "queue must preserve arrival order and authorization evidence"
        );
        assert_eq!(queue.queued_bytes, 3);

        // Byte cap: a datagram that would exceed the total byte budget is
        // tail-dropped without touching the queue.
        let oversize = vec![0u8; super::PENDING_SESSION_MAX_QUEUED_BYTES];
        assert!(!queue.push_bounded(&oversize, Some(9)));
        assert_eq!(queue.datagrams.len(), 3);
        assert_eq!(queue.queued_bytes, 3);

        // Datagram-count cap: beyond the max entry count everything is
        // tail-dropped, even zero-length datagrams.
        for _ in queue.datagrams.len()..super::PENDING_SESSION_MAX_QUEUED_DATAGRAMS {
            assert!(queue.push_bounded(&[7], Some(7)));
        }
        assert!(!queue.push_bounded(&[8], Some(8)));
        assert!(!queue.push_bounded(&[], None));
        assert_eq!(
            queue.datagrams.len(),
            super::PENDING_SESSION_MAX_QUEUED_DATAGRAMS
        );
    }

    #[tokio::test]
    async fn session_hook_ingress_enqueue_enforces_byte_and_count_caps() {
        let metrics = Arc::new(super::UdpProxyMetrics::default());
        let (tx, mut rx) = tokio::sync::mpsc::channel(super::SESSION_HOOK_INGRESS_MAX_DATAGRAMS);
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        let mut session = make_udp_session();
        session.hook_ingress_tx = std::sync::Mutex::new(Some(tx));
        session.hook_ingress_queued_bytes = Arc::clone(&queued_bytes);

        assert!(super::enqueue_session_hook_datagram(
            &session,
            b"one",
            metrics.as_ref()
        ));
        assert_eq!(queued_bytes.load(Ordering::Relaxed), 3);
        assert_eq!(metrics.hook_ingress_drops.load(Ordering::Relaxed), 0);

        // Byte cap: refuse a datagram that would exceed the retained-byte bound.
        let oversize = vec![0u8; super::SESSION_HOOK_INGRESS_MAX_QUEUED_BYTES];
        assert!(!super::enqueue_session_hook_datagram(
            &session,
            &oversize,
            metrics.as_ref()
        ));
        assert_eq!(queued_bytes.load(Ordering::Relaxed), 3);
        assert_eq!(metrics.hook_ingress_drops.load(Ordering::Relaxed), 1);

        // Listener cap: refuse payload even when this session has capacity.
        metrics.hook_ingress_queued_bytes.store(
            super::LISTENER_HOOK_INGRESS_MAX_QUEUED_BYTES - 1,
            Ordering::Relaxed,
        );
        assert!(!super::enqueue_session_hook_datagram(
            &session,
            b"two",
            metrics.as_ref()
        ));
        assert_eq!(queued_bytes.load(Ordering::Relaxed), 3);
        metrics
            .hook_ingress_queued_bytes
            .store(3, Ordering::Relaxed);

        // Drain the admitted payload so the channel is empty for the count test.
        let first = rx.recv().await.expect("admitted datagram");
        assert_eq!(&first[..], b"one");
        queued_bytes.fetch_sub(first.len(), Ordering::Relaxed);
        metrics
            .hook_ingress_queued_bytes
            .fetch_sub(first.len(), Ordering::Relaxed);

        // Fill to the datagram-count bound, then the next must fail closed.
        for i in 0..super::SESSION_HOOK_INGRESS_MAX_DATAGRAMS {
            assert!(
                super::enqueue_session_hook_datagram(&session, &[i as u8], metrics.as_ref()),
                "datagram {i} must fit under the count cap"
            );
        }
        assert!(!super::enqueue_session_hook_datagram(
            &session,
            b"overflow",
            metrics.as_ref()
        ));
        assert_eq!(metrics.hook_ingress_drops.load(Ordering::Relaxed), 3);

        // Closing the sender fails closed (worker gone / session torn down).
        session.close_hook_ingress();
        assert!(!super::enqueue_session_hook_datagram(
            &session,
            b"after-close",
            metrics.as_ref()
        ));
        assert_eq!(metrics.hook_ingress_drops.load(Ordering::Relaxed), 4);
    }

    /// The hook-ingress worker must not wait on `stop_notify`: that Notify's
    /// `notify_one` permit is dedicated to the backend reply task. Cleanup
    /// wakes the idle hook worker via sender close instead.
    #[tokio::test(start_paused = true)]
    async fn hook_ingress_worker_does_not_consume_reply_stop_notify() {
        let metrics = Arc::new(super::UdpProxyMetrics::default());
        let (tx, rx) = tokio::sync::mpsc::channel(super::SESSION_HOOK_INGRESS_MAX_DATAGRAMS);
        let mut raw = make_udp_session();
        raw.hook_ingress_tx = std::sync::Mutex::new(Some(tx));
        let session = Arc::new(raw);
        let client_addr: SocketAddr = "127.0.0.1:53000".parse().unwrap();

        super::spawn_session_hook_ingress_worker(
            Arc::clone(&session),
            rx,
            Arc::clone(&metrics),
            client_addr,
        );

        let waiter = {
            let session = Arc::clone(&session);
            tokio::spawn(async move {
                super::udp_reply_recv_until_stop(
                    &session.stop_reply_task,
                    session.stop_notify.as_ref(),
                    std::future::pending::<()>(),
                    std::future::pending::<()>(),
                )
                .await
            })
        };

        // Park the reply waiter on Notify (hook worker must stay on channel recv).
        tokio::task::yield_now().await;

        super::signal_udp_reply_task_stop(&session.stop_reply_task, session.stop_notify.as_ref());

        let outcome = tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("reply stop notify must wake the reply waiter, not the hook worker")
            .expect("reply waiter task panicked");
        assert!(
            outcome.is_none(),
            "reply-task stop branch must win over pending backend recv"
        );

        // Idle hook worker wakes from sender closure (not from stop_notify).
        session.close_hook_ingress();
        tokio::task::yield_now().await;
        assert_eq!(
            session.hook_ingress_queued_bytes.load(Ordering::Relaxed),
            0,
            "idle stop must leave queued-byte accounting clean"
        );
    }

    /// Gated plugin: hold the first hook, queue residuals, then expire/stop
    /// before release. The in-flight datagram must not forward after the hook
    /// returns, and residuals must drain without further hook invocations.
    #[tokio::test(start_paused = true)]
    async fn hook_ingress_worker_skips_forward_and_residual_hooks_after_stop() {
        let (entered_tx, entered_rx) = oneshot::channel::<()>();
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let hook_calls = Arc::new(AtomicUsize::new(0));
        let plugin = Arc::new(GatedHookIngressPlugin {
            entered: std::sync::Mutex::new(Some(entered_tx)),
            release: tokio::sync::Mutex::new(Some(release_rx)),
            calls: Arc::clone(&hook_calls),
        });

        let backend = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let session_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        session_sock
            .connect(backend.local_addr().unwrap())
            .await
            .unwrap();

        let metrics = Arc::new(super::UdpProxyMetrics::default());
        let (tx, rx) = tokio::sync::mpsc::channel(super::SESSION_HOOK_INGRESS_MAX_DATAGRAMS);
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        let mut raw = make_udp_session();
        raw.backend_socket = Some(super::UdpBackendSocket(session_sock));
        raw.datagram_plugins = Arc::from([plugin as Arc<dyn Plugin>]);
        raw.hook_ingress_tx = std::sync::Mutex::new(Some(tx));
        raw.hook_ingress_queued_bytes = Arc::clone(&queued_bytes);
        let session = Arc::new(raw);
        let client_addr: SocketAddr = "127.0.0.1:53000".parse().unwrap();

        super::spawn_session_hook_ingress_worker(
            Arc::clone(&session),
            rx,
            Arc::clone(&metrics),
            client_addr,
        );

        assert!(super::enqueue_session_hook_datagram(
            &session,
            b"first",
            metrics.as_ref()
        ));
        tokio::time::timeout(Duration::from_secs(1), entered_rx)
            .await
            .expect("worker must enter the gated hook")
            .expect("entered oneshot dropped");

        // Residuals arrive while the first hook is still awaiting.
        assert!(super::enqueue_session_hook_datagram(
            &session,
            b"second",
            metrics.as_ref()
        ));
        assert!(super::enqueue_session_hook_datagram(
            &session,
            b"third",
            metrics.as_ref()
        ));
        assert_eq!(
            queued_bytes.load(Ordering::Relaxed),
            b"first".len() + b"second".len() + b"third".len(),
            "the in-flight hook payload must remain charged with queued residuals"
        );
        assert_eq!(
            metrics.hook_ingress_queued_bytes.load(Ordering::Relaxed),
            b"first".len() + b"second".len() + b"third".len(),
            "listener admission must include the in-flight hook payload"
        );

        session
            .expired
            .store(true, std::sync::atomic::Ordering::Release);
        super::signal_udp_reply_task_stop(&session.stop_reply_task, session.stop_notify.as_ref());
        session.close_hook_ingress();

        for _ in 0..64 {
            if queued_bytes.load(Ordering::Relaxed) == 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(
            queued_bytes.load(Ordering::Relaxed),
            0,
            "stopped worker must drain residual queued-byte accounting"
        );

        assert_eq!(
            hook_calls.load(Ordering::Relaxed),
            1,
            "residuals after stop must not run hooks"
        );
        assert!(
            release_tx.send(()).is_err(),
            "stopping the session must cancel the in-flight hook future"
        );
        assert_eq!(
            metrics.hook_ingress_queued_bytes.load(Ordering::Relaxed),
            0,
            "stopped worker must release the listener-wide byte budget"
        );
        assert_eq!(
            metrics.datagrams_out(),
            0,
            "expired/stopped session must not forward post-hook or residual datagrams"
        );
        assert_eq!(metrics.bytes_out(), 0, "no backend bytes after stop");

        let mut buf = [0u8; 64];
        assert!(
            matches!(
                backend.try_recv(&mut buf),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock
            ),
            "backend must not observe a late forward after stop"
        );
    }

    /// Holds the first `on_udp_datagram` until `release` fires (after signaling
    /// `entered`). Counts hook invocations for residual-skip assertions.
    struct GatedHookIngressPlugin {
        entered: std::sync::Mutex<Option<oneshot::Sender<()>>>,
        release: tokio::sync::Mutex<Option<oneshot::Receiver<()>>>,
        calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl Plugin for GatedHookIngressPlugin {
        fn name(&self) -> &str {
            "test_gated_hook_ingress"
        }

        fn requires_udp_datagram_hooks(&self) -> bool {
            true
        }

        async fn on_udp_datagram(&self, _ctx: &UdpDatagramContext<'_>) -> UdpDatagramVerdict {
            self.calls.fetch_add(1, Ordering::Relaxed);
            if let Some(tx) = self
                .entered
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take()
            {
                let _ = tx.send(());
            }
            if let Some(release) = self.release.lock().await.take() {
                let _ = release.await;
            }
            UdpDatagramVerdict::Forward
        }
    }

    #[test]
    fn take_pending_datagrams_drains_in_order_then_removes_gate() {
        let pending = test_pending_map();
        let addr = test_session_key();

        // Absent entry: nothing to drain, nothing inserted.
        assert!(super::take_pending_datagrams(&pending, &addr).is_none());
        assert!(!pending.map.contains_key(&addr));

        open_test_gate(&pending, &addr);
        {
            let mut entry = pending.get_mut(&addr).expect("gate present");
            assert!(entry.push_bounded(&[1], Some(7)));
            assert!(entry.push_bounded(&[2], Some(8)));
        }

        // First take hands off the queued batch in arrival order and leaves
        // the gate in place so concurrent arrivals keep queueing.
        let batch = super::take_pending_datagrams(&pending, &addr).expect("queued batch");
        assert_eq!(
            batch,
            vec![
                super::PendingDatagram {
                    data: vec![1],
                    ingress_ifindex: Some(7),
                },
                super::PendingDatagram {
                    data: vec![2],
                    ingress_ifindex: Some(8),
                },
            ]
        );
        assert!(
            pending.map.contains_key(&addr),
            "gate must survive a non-empty take"
        );

        // A datagram that "arrived during the drain" is returned by the next
        // take, byte accounting reset in between.
        {
            let mut entry = pending.get_mut(&addr).expect("gate present");
            assert_eq!(entry.queued_bytes, 0, "take must reset byte accounting");
            assert!(entry.push_bounded(&[3], None));
        }
        let batch = super::take_pending_datagrams(&pending, &addr).expect("late batch");
        assert_eq!(
            batch,
            vec![super::PendingDatagram {
                data: vec![3],
                ingress_ifindex: None,
            }]
        );

        // Empty queue: the gate is removed atomically and the drain ends.
        assert!(super::take_pending_datagrams(&pending, &addr).is_none());
        assert!(
            !pending.map.contains_key(&addr),
            "empty take must remove the pending gate"
        );
    }

    #[test]
    fn pending_session_gate_drops_queue_unless_disarmed() {
        let pending = test_pending_map();
        let addr = test_session_key();

        // Armed gate (setup failure path): entry and queued datagrams removed.
        open_test_gate(&pending, &addr);
        {
            let _gate = super::PendingSessionGate {
                pending_sessions: Arc::clone(&pending),
                session_key: addr.clone(),
                armed: true,
            };
        }
        assert!(
            !pending.map.contains_key(&addr),
            "armed gate must remove the pending entry on drop"
        );

        // Disarmed gate (successful handoff): entry left alone.
        open_test_gate(&pending, &addr);
        {
            let mut gate = super::PendingSessionGate {
                pending_sessions: Arc::clone(&pending),
                session_key: addr.clone(),
                armed: true,
            };
            gate.disarm();
        }
        assert!(
            pending.map.contains_key(&addr),
            "disarmed gate must not touch the map"
        );
    }

    #[test]
    fn pending_gate_count_tracks_every_insert_and_removal_path() {
        let pending = test_pending_map();
        let max = 8;
        let keys: Vec<super::UdpSessionKey> = (0..32u16)
            .map(|i| {
                super::UdpSessionKey::undestined(SocketAddr::from(([127, 0, 0, 1], 41_000 + i)), 1)
            })
            .collect();

        // Flood: only `max` distinct sources get a gate, the rest hit the cap.
        let mut admitted = Vec::new();
        for key in &keys {
            match super::try_insert_pending_session_gate(&pending, key, max, None) {
                Ok(true) => admitted.push(key.clone()),
                Ok(false) => panic!("a fresh source must not be reported as an existing gate"),
                Err(err) => assert!(
                    err.to_string()
                        .contains("UDP pending session limit reached"),
                    "unexpected error: {err}"
                ),
            }
        }
        assert_eq!(admitted.len(), max);
        assert_eq!(pending.len(), max);
        assert_eq!(pending.len(), pending.map.len());

        // A datagram for an existing gate does not count it twice.
        assert!(
            !super::try_insert_pending_session_gate(&pending, &admitted[0], usize::MAX, None)
                .expect("existing gate below cap")
        );
        assert_eq!(pending.len(), max);

        // Drain through both production removal paths.
        let (by_take, by_abort) = admitted.split_at(max / 2);
        for key in by_take {
            assert!(super::take_pending_datagrams(&pending, key).is_none());
        }
        for key in by_abort {
            drop(super::PendingSessionGate {
                pending_sessions: Arc::clone(&pending),
                session_key: key.clone(),
                armed: true,
            });
        }
        assert_eq!(
            pending.len(),
            0,
            "every removal path must release its count"
        );
        assert_eq!(pending.map.len(), 0);

        // Removing an absent gate must not underflow the count.
        assert!(pending.remove(&keys[0]).is_none());
        assert!(super::take_pending_datagrams(&pending, &keys[0]).is_none());
        assert_eq!(pending.len(), 0);

        // Capacity is available again once the flood drained.
        assert!(
            super::try_insert_pending_session_gate(&pending, &keys[max], max, None)
                .expect("cap released")
        );
        assert_eq!(pending.len(), 1);
    }

    #[test]
    fn pending_gate_count_stays_exact_under_concurrent_churn() {
        let pending = test_pending_map();
        std::thread::scope(|scope| {
            // Workers share one key space, so inserts and removals of the
            // same gate race across threads.
            for worker in 0..4u16 {
                let pending = &pending;
                scope.spawn(move || {
                    for round in 0..200u16 {
                        let key = super::UdpSessionKey::undestined(
                            SocketAddr::from(([127, 0, 0, 1], 20_000 + (round + worker) % 50)),
                            1,
                        );
                        let _ =
                            super::try_insert_pending_session_gate(pending, &key, usize::MAX, None);
                        if round % 2 == 0 {
                            let _ = super::take_pending_datagrams(pending, &key);
                        } else {
                            let _ = pending.remove(&key);
                        }
                    }
                });
            }
        });
        assert_eq!(pending.len(), pending.map.len());
        assert_eq!(pending.len(), 0);
    }

    #[test]
    fn pending_session_gate_limit_does_not_consume_active_session_slots() {
        let pending = test_pending_map();
        let metrics = Arc::new(super::UdpProxyMetrics::default());
        let first = test_session_key();
        let second = super::UdpSessionKey::undestined(
            "127.0.0.1:40001".parse::<SocketAddr>().expect("valid addr"),
            1,
        );

        assert!(super::try_insert_pending_session_gate(&pending, &first, 1, None).unwrap());
        let err = super::try_insert_pending_session_gate(&pending, &second, 1, None)
            .expect_err("second pending gate should hit pending limit");

        assert!(
            err.to_string()
                .contains("UDP pending session limit reached"),
            "unexpected error: {err}"
        );
        assert_eq!(
            metrics.active_sessions.load(Ordering::Relaxed),
            0,
            "pending gates must not consume active session capacity before policy checks pass"
        );
    }

    #[test]
    fn active_session_cap_reached_short_circuits_before_pending_gate() {
        let metrics = Arc::new(super::UdpProxyMetrics::default());

        // Below the cap: capacity is available.
        assert!(!super::udp_active_session_cap_reached(&metrics, 1));

        // At the cap: a new source must be reported as over-capacity so the recv
        // loop drops it before creating a pending gate or running policy.
        let reservation = reserve_udp_session_slot(&metrics, 1, "198.51.100.1", "p", 9000).unwrap();
        assert_eq!(metrics.active_sessions.load(Ordering::Relaxed), 1);
        assert!(
            super::udp_active_session_cap_reached(&metrics, 1),
            "a maxed-out listener must report the active-session cap as reached"
        );

        // The check itself is non-consuming — it neither reserves nor releases.
        assert_eq!(
            metrics.active_sessions.load(Ordering::Relaxed),
            1,
            "the active-cap check must not mutate the active-session count"
        );

        drop(reservation);
        assert!(
            !super::udp_active_session_cap_reached(&metrics, 1),
            "freeing the slot must reopen capacity for new sessions"
        );
    }

    #[test]
    fn udp_session_slot_reservation_releases_unclaimed_slot_on_drop() {
        let metrics = Arc::new(super::UdpProxyMetrics::default());

        {
            let _reservation =
                reserve_udp_session_slot(&metrics, 1, "198.51.100.1", "p", 9000).unwrap();
            assert_eq!(metrics.active_sessions.load(Ordering::Relaxed), 1);
        }

        assert_eq!(
            metrics.active_sessions.load(Ordering::Relaxed),
            0,
            "dropping an unclaimed UDP session reservation must release the active slot"
        );
    }

    /// GHSA-wfg6-vhp9-hj45: both admission refusals are client/policy noise,
    /// so a source flooding new flows past its cap is logged at `debug!`, not
    /// one unsampled WARN (with its address) per refused datagram.
    #[test]
    fn udp_session_admission_refusals_are_client_or_policy_drops() {
        let listener_full = Arc::new(super::UdpProxyMetrics::default());
        let _held = reserve_udp_session_slot(&listener_full, 1, "198.51.100.1", "p", 9000).unwrap();
        let Err(listener_refusal) =
            reserve_udp_session_slot(&listener_full, 1, "198.51.100.2", "p", 9000)
        else {
            panic!("a full listener must refuse a new session");
        };
        assert!(super::is_client_or_policy_udp_setup_drop(&listener_refusal));

        let per_source = Arc::new(super::UdpProxyMetrics::with_per_ip_admission(
            crate::proxy::PerIpStreamAdmission {
                counts: Some(Arc::new(dashmap::DashMap::new())),
                max: 1,
                ipv6_prefix: 64,
            },
        ));
        let _first = reserve_udp_session_slot(&per_source, 8, "198.51.100.1", "p", 9000).unwrap();
        let Err(per_source_refusal) =
            reserve_udp_session_slot(&per_source, 8, "198.51.100.1", "p", 9000)
        else {
            panic!("a source over its cap must be refused");
        };
        assert!(
            per_source_refusal
                .to_string()
                .starts_with("UDP per-source session limit reached (1)")
        );
        assert!(super::is_client_or_policy_udp_setup_drop(
            &per_source_refusal.context("UDP session setup")
        ));
        assert_eq!(per_source.per_ip_rejections.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn udp_session_slot_reservation_disarm_transfers_slot_to_session() {
        let metrics = Arc::new(super::UdpProxyMetrics::default());
        let mut reservation =
            reserve_udp_session_slot(&metrics, 1, "198.51.100.1", "p", 9000).unwrap();
        reservation.disarm();
        drop(reservation);

        assert_eq!(
            metrics.active_sessions.load(Ordering::Relaxed),
            1,
            "disarmed reservations are owned by the created session lifecycle"
        );
        metrics.active_sessions.fetch_sub(1, Ordering::Relaxed);
    }

    // --- OverloadState.active_connections parity (UDP <-> TCP/H3) ---

    /// Build a `UdpSession` that holds a real `ConnectionGuard` against
    /// `state`. Mirrors the production construction in `create_session()` —
    /// every field except the guard is filler. This is the smallest faithful
    /// reproduction of the production code path that exercises the guard
    /// lifecycle without spinning up a UDP listener.
    fn make_udp_session_with_overload(state: &Arc<crate::overload::OverloadState>) -> UdpSession {
        UdpSession {
            plugin_trigger_decisions: Default::default(),
            backend_socket: None,
            dtls_conn: None,
            last_activity: AtomicU64::new(0),
            created_at: AtomicU64::new(0),
            connected_wall_at: crate::time_compat::UtcTimestamp::now(),
            expired: std::sync::atomic::AtomicBool::new(false),
            bytes_sent: AtomicU64::new(0),
            bytes_received: crossbeam_utils::CachePadded::new(AtomicU64::new(0)),
            response_budget_remaining: crossbeam_utils::CachePadded::new(AtomicU64::new(0)),
            amplification_factor: None,
            backend_target: "10.0.0.50:5353".to_string(),
            route_target: None,
            backend_resolved_ip: "10.0.0.50".to_string(),
            sni_hostname: None,
            consumer_username: None,
            principal_origin: None,
            auth_method: None,
            metadata: std::sync::Mutex::new(crate::plugins::MetadataMap::default()),
            correlation_ids: Default::default(),
            local_addr: std::sync::OnceLock::new(),
            node_waypoint_destination: None,
            node_waypoint_source: None,
            plugins: crate::proxy::relay_shards::DropArcOnMainRuntime::new(Arc::new(Vec::new())),
            datagram_plugins: Arc::from([]),
            datagram_policy_fence: None,
            datagram_client_ip: Arc::from("127.0.0.1"),
            datagram_client_addr: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            forwarded_client: None,
            datagram_proxy_id: Arc::from("udp-proxy"),
            datagram_proxy_name: Some(Arc::from("UDP Proxy")),
            datagram_payload_kind: crate::plugins::StreamBytesKind::PlaintextWire,
            proxy_id: "udp-proxy".to_string(),
            proxy_name: Some("UDP Proxy".to_string()),
            proxy_lifecycle_generation: None,
            proxy_namespace: "ferrum".to_string(),
            backend_scheme: BackendScheme::Udp,
            listen_port: 5300,
            idle_timeout_ms: 60_000,
            stop_reply_task: std::sync::atomic::AtomicBool::new(false),
            stop_notify: Arc::new(tokio::sync::Notify::new()),
            overload_guard: std::sync::Mutex::new(Some(crate::overload::ConnectionGuard::new(
                state,
            ))),
            lb_guard: std::sync::Mutex::new(None),
            per_ip_guard: std::sync::Mutex::new(None),
            hook_ingress_tx: std::sync::Mutex::new(None),
            hook_ingress_queued_bytes: Arc::new(AtomicUsize::new(0)),
            hook_ingress_stop_notify: Arc::new(tokio::sync::Notify::new()),
            setup_stop_notify: tokio::sync::Notify::new(),
            egress_tx: std::sync::Mutex::new(None),
            egress_inflight: AtomicUsize::new(0),
            egress_queued_bytes: AtomicUsize::new(0),
            egress_closed: std::sync::atomic::AtomicBool::new(false),
            // Unauthenticated by default: the authorization contract does not
            // bound a session that admitted no principal.
            authorization: None,
        }
    }

    #[test]
    fn udp_session_overload_guard_can_release_before_last_arc_drop() {
        let state = Arc::new(crate::overload::OverloadState::new());
        let session = Arc::new(make_udp_session_with_overload(&state));
        let cached = Arc::clone(&session);
        assert_eq!(state.active_connections.load(Ordering::Relaxed), 1);

        session.release_session_guards();
        assert_eq!(
            state.active_connections.load(Ordering::Relaxed),
            0,
            "session expiry must release overload pressure even if a cache still holds an Arc"
        );

        cached.release_session_guards();
        drop(session);
        drop(cached);
        assert_eq!(
            state.active_connections.load(Ordering::Relaxed),
            0,
            "early release must be idempotent and not double-decrement on drop"
        );
    }

    #[test]
    fn udp_session_shard_amount_uses_pool_sharding_helper() {
        assert_eq!(udp_session_shard_amount(3), 4);
        assert_eq!(
            udp_session_shard_amount(0),
            crate::util::sharding::pool_shard_amount(0)
        );
    }

    #[test]
    fn preselected_udp_backend_target_is_reused() {
        let config = GatewayConfig::default();
        let cache = LoadBalancerCache::new(&config);
        let snapshot = cache.load();
        let proxy: Proxy = serde_yaml::from_str(
            r#"
id: udp-proxy
backend_scheme: udp
backend_host: direct.local
backend_port: 5353
listen_port: 5300
"#,
        )
        .unwrap();

        let (host, port) = resolve_or_reuse_backend_target(
            Some(("admitted.local".to_string(), 5354)),
            &proxy,
            &snapshot,
            &HealthChecker::new(),
            "127.0.0.1",
            None,
        )
        .unwrap();

        assert_eq!(host, "admitted.local");
        assert_eq!(port, 5354);
    }

    #[test]
    fn resolve_udp_backend_target_hashes_port_lane_by_client_key() {
        let mut config: GatewayConfig = serde_json::from_value(serde_json::json!({
            "version": "1",
            "proxies": [{
                "id": "udp-proxy",
                "backend_scheme": "udp",
                "backend_host": "unused.local",
                "backend_port": 0,
                "listen_port": 5300,
                "upstream_id": "dns",
            }],
            "consumers": [],
            "plugin_configs": [],
            "upstreams": [{
                "id": "dns",
                "algorithm": "round_robin",
                "targets": [
                    { "host": "a.local", "port": 5353 },
                    { "host": "b.local", "port": 5353 }
                ],
                "port_overrides": {
                    "5353": { "algorithm": "consistent_hashing" }
                }
            }]
        }))
        .expect("gateway config should deserialize");
        config.resolve_dispatch_port_overrides();
        let proxy = config.proxies[0].clone();
        let cache = LoadBalancerCache::new(&config);
        let snapshot = cache.load();

        let mut hosts = std::collections::HashSet::new();
        for i in 1..=64 {
            let key = format!("192.0.2.{i}");
            let (host, port) =
                super::resolve_backend_target(&proxy, &snapshot, &HealthChecker::new(), &key, None)
                    .expect("target selected");
            assert_eq!(port, 5353);
            hosts.insert(host);
        }

        assert!(
            hosts.contains("a.local") && hosts.contains("b.local"),
            "per-port UDP consistent hashing must use the session key, not a constant proxy id: {hosts:?}"
        );
    }

    #[test]
    fn a_selected_udp_target_with_a_transport_of_its_own_is_refused() {
        use crate::proxy::stream_error::{StreamSetupKind, find_stream_setup_error};
        use crate::proxy::{hbone_pool, mesh_mtls_pool, unix_backend};

        for (tag, value) in [
            (hbone_pool::HBONE_TARGET_TAG, "true"),
            (mesh_mtls_pool::MESH_MTLS_TARGET_TAG, "true"),
            (mesh_mtls_pool::MESH_CROSS_CLUSTER_TAG, "true"),
            (unix_backend::MESH_UNIX_SOCKET_TAG, "/run/app.sock"),
        ] {
            let config: GatewayConfig = serde_json::from_value(serde_json::json!({
                "version": "1",
                "proxies": [{
                    "id": "udp-proxy",
                    "backend_scheme": "udp",
                    "backend_host": "unused.local",
                    "backend_port": 0,
                    "listen_port": 5300,
                    "upstream_id": "dns",
                }],
                "consumers": [],
                "plugin_configs": [],
                "upstreams": [{
                    "id": "dns",
                    "targets": [{ "host": "a.local", "port": 5353, "tags": { tag: value } }]
                }]
            }))
            .expect("gateway config should deserialize");
            let cache = LoadBalancerCache::new(&config);

            let refused = super::resolve_backend_target(
                &config.proxies[0],
                &cache.load(),
                &HealthChecker::new(),
                "192.0.2.10",
                None,
            )
            .expect_err("a UDP proxy must not dial this target");

            let setup = find_stream_setup_error(&refused).expect("typed stream setup error");
            assert_eq!(
                setup.kind,
                StreamSetupKind::TargetTransportRequired,
                "{tag}"
            );
            assert!(
                refused
                    .to_string()
                    .starts_with("Backend target refused: a.local:5353 of upstream dns: "),
                "{refused}"
            );
        }
    }

    #[test]
    fn udp_lb_hash_key_canonicalizes_ipv4_mapped_clients() {
        let mapped: std::net::IpAddr = "::ffff:192.0.2.10".parse().expect("mapped IPv4");
        let plain: std::net::IpAddr = "192.0.2.10".parse().expect("plain IPv4");
        let v6: std::net::IpAddr = "2001:db8::10".parse().expect("plain IPv6");

        assert_eq!(
            super::udp_lb_hash_key_for_client_ip(mapped),
            super::udp_lb_hash_key_for_client_ip(plain),
            "IPv4-mapped UDP clients must hash like their plain IPv4 form"
        );
        assert_eq!(super::udp_lb_hash_key_for_client_ip(v6), "2001:db8::10");
    }

    #[test]
    fn resolve_udp_backend_target_engages_port_lane_for_least_connections() {
        let mut config: GatewayConfig = serde_json::from_value(serde_json::json!({
            "version": "1",
            "proxies": [{
                "id": "udp-proxy",
                "backend_scheme": "udp",
                "backend_host": "unused.local",
                "backend_port": 0,
                "listen_port": 5300,
                "upstream_id": "dns",
            }],
            "consumers": [],
            "plugin_configs": [],
            "upstreams": [{
                "id": "dns",
                "algorithm": "round_robin",
                "targets": [
                    { "host": "a.local", "port": 5353 },
                    { "host": "b.local", "port": 5353 }
                ],
                "port_overrides": {
                    "5353": { "algorithm": "least_connections" }
                }
            }]
        }))
        .expect("gateway config should deserialize");
        config.resolve_dispatch_port_overrides();
        let proxy = config.proxies[0].clone();
        let cache = LoadBalancerCache::new(&config);
        let snapshot = cache.load();

        let (host, port) = super::resolve_backend_target(
            &proxy,
            &snapshot,
            &HealthChecker::new(),
            "192.0.2.10",
            None,
        )
        .expect("per-port LEAST_CONN is supported once stream accounting exists");
        assert_eq!(port, 5353);
        assert!(
            host == "a.local" || host == "b.local",
            "selection must stay inside the port lane: {host}"
        );
        assert_eq!(
            crate::proxy::backend_dispatch::stream_port_lane(
                &proxy,
                &snapshot,
                "dns",
                Some(5353),
                None
            )
            .expect("per-port LEAST_CONN must no longer be refused"),
            Some(5353),
            "per-port LEAST_CONN must engage the port lane now that UDP sessions feed \
             the balancer's active-connection counters (issue #4514)"
        );
    }

    #[test]
    fn resolve_udp_backend_target_rejects_port_lane_for_least_latency() {
        let mut config: GatewayConfig = serde_json::from_value(serde_json::json!({
            "version": "1",
            "proxies": [{
                "id": "udp-proxy",
                "backend_scheme": "udp",
                "backend_host": "unused.local",
                "backend_port": 0,
                "listen_port": 5300,
                "upstream_id": "dns",
            }],
            "consumers": [],
            "plugin_configs": [],
            "upstreams": [{
                "id": "dns",
                "algorithm": "round_robin",
                "targets": [
                    { "host": "a.local", "port": 5353 },
                    { "host": "b.local", "port": 5353 }
                ],
                "port_overrides": {
                    "5353": { "algorithm": "least_latency" }
                }
            }]
        }))
        .expect("gateway config should deserialize");
        config.resolve_dispatch_port_overrides();
        let proxy = config.proxies[0].clone();
        let cache = LoadBalancerCache::new(&config);
        let snapshot = cache.load();

        let err = super::resolve_backend_target(
            &proxy,
            &snapshot,
            &HealthChecker::new(),
            "192.0.2.10",
            None,
        )
        .expect_err("per-port LEAST_LATENCY must be rejected explicitly");
        let setup = find_stream_setup_error(&err).expect("typed stream setup error");

        assert_eq!(setup.kind, StreamSetupKind::UnsupportedStreamPolicy);
        assert!(
            setup
                .message
                .contains("per-port LEAST_LATENCY requires stream latency sampling"),
            "error should make the unsupported policy explicit: {}",
            setup.message
        );
    }

    /// Issue #7072: both refusal arms name the session's own scheme, so a
    /// DTLS session is never reported as plain UDP.
    #[test]
    fn resolve_udp_backend_target_port_lane_refusals_name_the_session_scheme() {
        let refusing_overrides = [
            (
                serde_json::json!({ "algorithm": "least_latency" }),
                "per-port LEAST_LATENCY requires stream latency sampling",
            ),
            (
                serde_json::json!({
                    "algorithm": "consistent_hashing",
                    "hash_on": "cookie:ferrum-affinity"
                }),
                "supports only source-IP hash keys",
            ),
        ];
        for scheme in ["udp", "dtls"] {
            for (port_override, reason) in &refusing_overrides {
                let mut config: GatewayConfig = serde_json::from_value(serde_json::json!({
                    "version": "1",
                    "proxies": [{
                        "id": "udp-proxy",
                        "backend_scheme": scheme,
                        "backend_host": "unused.local",
                        "backend_port": 0,
                        "listen_port": 5300,
                        "upstream_id": "dns",
                    }],
                    "consumers": [],
                    "plugin_configs": [],
                    "upstreams": [{
                        "id": "dns",
                        "algorithm": "round_robin",
                        "targets": [
                            { "host": "a.local", "port": 5353 },
                            { "host": "b.local", "port": 5353 }
                        ],
                        "port_overrides": { "5353": port_override }
                    }]
                }))
                .expect("gateway config should deserialize");
                config.resolve_dispatch_port_overrides();
                let proxy = config.proxies[0].clone();
                let cache = LoadBalancerCache::new(&config);
                let snapshot = cache.load();

                let err = super::resolve_backend_target(
                    &proxy,
                    &snapshot,
                    &HealthChecker::new(),
                    "192.0.2.10",
                    None,
                )
                .expect_err("refusing per-port policy must fail setup");
                let setup = find_stream_setup_error(&err).expect("typed stream setup error");

                assert_eq!(setup.kind, StreamSetupKind::UnsupportedStreamPolicy);
                assert!(
                    setup.message.contains(&format!("for {scheme} port 5353:")),
                    "{scheme}: refusal must name the session scheme: {}",
                    setup.message
                );
                assert!(
                    setup.message.contains(reason),
                    "{scheme}: refusal must keep its reason: {}",
                    setup.message
                );
            }
        }
    }

    #[test]
    fn resolve_udp_backend_target_rejects_port_lane_for_non_ip_hash_on() {
        let mut config: GatewayConfig = serde_json::from_value(serde_json::json!({
            "version": "1",
            "proxies": [{
                "id": "udp-proxy",
                "backend_scheme": "udp",
                "backend_host": "unused.local",
                "backend_port": 0,
                "listen_port": 5300,
                "upstream_id": "dns",
            }],
            "consumers": [],
            "plugin_configs": [],
            "upstreams": [{
                "id": "dns",
                "algorithm": "round_robin",
                "targets": [
                    { "host": "a.local", "port": 5353 },
                    { "host": "b.local", "port": 5353 }
                ],
                "port_overrides": {
                    "5353": {
                        "algorithm": "consistent_hashing",
                        "hash_on": "cookie:ferrum-affinity"
                    }
                }
            }]
        }))
        .expect("gateway config should deserialize");
        config.resolve_dispatch_port_overrides();
        let proxy = config.proxies[0].clone();
        let cache = LoadBalancerCache::new(&config);
        let snapshot = cache.load();

        let err = super::resolve_backend_target(
            &proxy,
            &snapshot,
            &HealthChecker::new(),
            "192.0.2.10",
            None,
        )
        .expect_err("stream hash_on cookie must be rejected explicitly");
        let setup = find_stream_setup_error(&err).expect("typed stream setup error");

        assert_eq!(setup.kind, StreamSetupKind::UnsupportedStreamPolicy);
        assert!(
            setup.message.contains("source-IP hash keys"),
            "error should make the unsupported hash key explicit: {}",
            setup.message
        );
    }

    #[test]
    fn resolve_udp_backend_target_rejects_port_lane_for_inherited_non_ip_hash_on() {
        let mut config: GatewayConfig = serde_json::from_value(serde_json::json!({
            "version": "1",
            "proxies": [{
                "id": "udp-proxy",
                "backend_scheme": "udp",
                "backend_host": "unused.local",
                "backend_port": 0,
                "listen_port": 5300,
                "upstream_id": "dns",
            }],
            "consumers": [],
            "plugin_configs": [],
            "upstreams": [{
                "id": "dns",
                "algorithm": "round_robin",
                "hash_on": "header:x-user-id",
                "targets": [
                    { "host": "a.local", "port": 5353 },
                    { "host": "b.local", "port": 5353 }
                ],
                "port_overrides": {
                    "5353": { "algorithm": "consistent_hashing" }
                }
            }]
        }))
        .expect("gateway config should deserialize");
        config.resolve_dispatch_port_overrides();
        let proxy = config.proxies[0].clone();
        let cache = LoadBalancerCache::new(&config);
        let snapshot = cache.load();

        let err = super::resolve_backend_target(
            &proxy,
            &snapshot,
            &HealthChecker::new(),
            "192.0.2.10",
            None,
        )
        .expect_err("inherited stream hash_on header must be rejected explicitly");
        let setup = find_stream_setup_error(&err).expect("typed stream setup error");

        assert_eq!(setup.kind, StreamSetupKind::UnsupportedStreamPolicy);
        assert!(
            setup.message.contains("source-IP hash keys"),
            "error should make the inherited unsupported hash key explicit: {}",
            setup.message
        );
    }
}
