//! Raw TCP stream proxy with optional TLS termination (frontend) and origination (backend).
//!
//! Each TCP proxy binds its own dedicated port. Incoming connections are
//! forwarded bidirectionally to the configured backend using the fastest
//! relay path available for the configured protocol and timeout policy.

use std::cell::RefCell;
use std::future::poll_fn;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::Poll;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
#[cfg(target_os = "linux")]
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::{debug, error, info, warn};

use crate::backend_conn_limit::{
    BackendConnectionGuard, BackendConnectionLimitExceeded, BackendConnectionLimiter,
};
use crate::circuit_breaker::{BreakerOutcome, CircuitBreakerCache};
use crate::config::db_backend::NamespacedResourceId;
use crate::tls::TlsPolicy;
use crate::tls::backend::BackendTlsConfigBuilder;

use crate::config::types::{BackendScheme, GatewayConfig, Proxy};
use crate::consumer_index::ConsumerIndex;
use crate::dns::DnsCache;
use crate::health_check::HealthChecker;
use crate::load_balancer::{LoadBalancerCache, LoadBalancerCacheInner, RetryCandidateFilter};
use crate::modes::mesh::outbound_enforcement::{
    Decision, MeshOutboundEnforcement, PROTOCOL_TCP, PROTOCOL_TCP_TLS,
};
use crate::plugins::{
    Direction, Plugin, PluginResult, ProxyProtocol, StreamBytesKind, StreamConnectionContext,
    StreamTransactionSummary,
};
use crate::proxy::stream_error::{
    StreamSetupError, StreamSetupKind, TargetTransportRefusals, find_stream_setup_error,
    stream_dns_setup_error,
};
use crate::proxy::{HalfOpenProbeGuard, LoadBalancerConnectionGuard, stream_lb_accounting_target};
use crate::request_epoch::{RequestEpoch, RequestEpochStore};
use crate::retry::ErrorClass;

pub(crate) fn classify_stream_error(error: &anyhow::Error) -> crate::retry::ErrorClass {
    crate::retry::classify_boxed_error(error.as_ref())
}

/// Classify a stream failure raised **before** any byte was relayed — DNS,
/// the backend dial, the backend TLS/DTLS handshake, a plugin reject.
///
/// The connect phase is knowledge the CALL SITE has and the error value does
/// not (issue #4536), so this hands `phase_is_connect = true` to the shared
/// classifier. That keeps a raw-TCP `ECONNREFUSED` / connect RST / dial
/// `EADDRNOTAVAIL` / backend-TLS rustls failure pre-wire — nothing reached the
/// backend's application layer, so `retry_on_connect_failure` may replay and
/// the disconnect cause stays a connect failure. Every other
/// `classify_stream_error` call site is inside the copy loop, where the same
/// signals are genuinely ambiguous and must stay post-wire.
pub(crate) fn classify_stream_setup_error(error: &anyhow::Error) -> crate::retry::ErrorClass {
    crate::retry::classify_boxed_setup_error(error.as_ref())
}

const NODE_WAYPOINT_IDENTITY_WARN_WINDOW_MS: u64 = 60_000;
const NODE_WAYPOINT_IDENTITY_WARN_UNSET_MS: u64 = u64::MAX;

struct NodeWaypointIdentityWarnBucket {
    last_ms: AtomicU64,
    suppressed: AtomicU64,
}

impl NodeWaypointIdentityWarnBucket {
    fn new() -> Self {
        Self {
            last_ms: AtomicU64::new(NODE_WAYPOINT_IDENTITY_WARN_UNSET_MS),
            suppressed: AtomicU64::new(0),
        }
    }
}

#[derive(Clone, Copy)]
enum NodeWaypointIdentityErrorKind {
    SocketCookieUnavailable,
    UnknownCookie,
    MissingPodUid,
    MissingWorkloadHash,
    UnknownPod,
    WorkloadHashMismatch,
    PodUidMismatch,
}

impl NodeWaypointIdentityErrorKind {
    const COUNT: usize = 7;

    fn index(self) -> usize {
        match self {
            Self::SocketCookieUnavailable => 0,
            Self::UnknownCookie => 1,
            Self::MissingPodUid => 2,
            Self::MissingWorkloadHash => 3,
            Self::UnknownPod => 4,
            Self::WorkloadHashMismatch => 5,
            Self::PodUidMismatch => 6,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::SocketCookieUnavailable => "socket_cookie_unavailable",
            Self::UnknownCookie => "unknown_cookie",
            Self::MissingPodUid => "missing_pod_uid",
            Self::MissingWorkloadHash => "missing_workload_hash",
            Self::UnknownPod => "unknown_pod",
            Self::WorkloadHashMismatch => "workload_hash_mismatch",
            Self::PodUidMismatch => "pod_uid_mismatch",
        }
    }
}

struct NodeWaypointIdentityWarnLimiter {
    buckets: [NodeWaypointIdentityWarnBucket; NodeWaypointIdentityErrorKind::COUNT],
}

impl NodeWaypointIdentityWarnLimiter {
    fn new() -> Self {
        Self {
            buckets: std::array::from_fn(|_| NodeWaypointIdentityWarnBucket::new()),
        }
    }

    fn bucket(&self, kind: NodeWaypointIdentityErrorKind) -> &NodeWaypointIdentityWarnBucket {
        &self.buckets[kind.index()]
    }
}

/// Resolve a node-waypoint TCP connection's source pod identity to a per-pod
/// authorization scope, mirroring the HTTP/HBONE admit path in
/// `src/proxy/mod.rs`.
///
/// Returns `(policy_scope, peer_spiffe_id, orig_dst, refused)`:
/// - `policy_scope` is stamped onto `StreamConnectionContext.node_waypoint_policy_scope`
///   so `mesh_authz` enforces Namespace/WorkloadSelector-scoped policies for the
///   resolved source pod rather than treating every stream as mesh-wide.
/// - `peer_spiffe_id` is the resolved pod's SPIFFE ID, stamped into stream
///   metadata as the authenticated source principal (parity with
///   `RequestContext.peer_spiffe_id`).
/// - `orig_dst` is the eBPF-captured original destination.
/// - `refused` is `Some(error)` when a capture record was found but the live
///   slice does not vouch the identity; the accept loop refuses the stream.
///
/// Behavior:
/// - `resolver` is `None` outside `NodeWaypoint` topology and for non-mesh TCP
///   proxies → returns `(None, None, None, None)`; no per-pod scope is consulted
///   (unchanged pre-fix behavior).
/// - When the connection carries no capture record (GAP-2M tuple miss,
///   non-Linux, unknown cookie, cookie unavailable), returns
///   `(None, None, None, None)` and stamps `mesh_authz.scope_missing`.
///   `mesh_authz` then **fails closed** (rejects the stream, 403) when any
///   namespace/selector-scoped policy is configured, and falls through to
///   mesh-wide-only when the mesh has only mesh-wide policies — the same gate
///   the HTTP/HBONE path applies per request.
/// - When a capture record exists but the slice does not vouch the identity
///   (withdrawn, conflicted, unauthorized, not yet enrolled), returns the error
///   as `refused` and the accept loop refuses the stream (issue #6800).
///
/// **GAP-2M accept-side bridge (IPv4)**: the resolver's cookie records are
/// populated by the connect-side `orig_dst_bridge`, but the accept path looks
/// up the accept-side `SO_COOKIE` — a different kernel socket with a different
/// cookie (see `src/socket_opts.rs` and `src/ebpf/orig_dst_bridge.rs`). The
/// kernel `sock_ops` program bridges them for IPv4 by re-keying the orig-dst
/// record under the accept-side cookie, so IPv4 connections resolve scoped
/// policies with no further proxy-side change. IPv6 is not bridged (its
/// `sock_ops` ctx accessors trip the verifier), so IPv6 accepts get no
/// accept-side record and resolve `None` (fail-closed). The full datapath is CI
/// compile/load-tested but unverified on a live multi-pod node.
///
/// Traffic with no capture record (`UnknownCookie`, `SocketCookieUnavailable`)
/// returns `(None, None, None, None)` and lets `mesh_authz` make the
/// fail-closed-vs-mesh-wide decision above, because raw TCP proxies in
/// node-waypoint topology may legitimately carry non-captured traffic. A
/// failure AFTER a capture record was found
/// (`NodeWaypointIdentityError::carries_capture_evidence`) is returned as the
/// fourth element instead, and the accept loop refuses the stream, matching the
/// HBONE/HTTP listener (issue #6800). The scope (`PolicyScopeCache`) may
/// be `None` even when the identity resolves — the workload carries no scoped
/// policy, or it left the current slice — and is taken from the same slice
/// generation that resolved the identity, so a resolved identity can never be
/// paired with an old/missing scope from a concurrent reload.
fn resolve_node_waypoint_stream_identity(
    resolver: Option<&crate::modes::mesh::node_waypoint::NodeWaypointIdentityResolver>,
    stream: &TcpStream,
    proxy_id: &str,
    client_ip: &str,
    warn_limiter: &NodeWaypointIdentityWarnLimiter,
) -> (
    Option<Arc<crate::modes::mesh::runtime::PolicyScopeCache>>,
    Option<String>,
    Option<SocketAddr>,
    Option<crate::modes::mesh::node_waypoint::NodeWaypointIdentityError>,
) {
    let Some(resolver) = resolver else {
        return (None, None, None, None);
    };
    // Take the scope FROM the resolve result so the identity gate and the
    // per-pod scope come from the SAME slice generation (the "never partial"
    // reload invariant). The TCP path captures scope once at accept and persists
    // it for the connection's lifetime, so a second `policy_scope_for_pod` call
    // here could read a newer generation's scope against an older gate decision.
    match resolver.resolve_stream(stream) {
        Ok(resolved) => (
            resolved.policy_scope,
            Some(resolved.identity.spiffe_id.as_str().to_string()),
            Some(resolved.orig_dst),
            None,
        ),
        Err(error) => {
            warn_node_waypoint_identity_scope_missing(proxy_id, client_ip, &error, warn_limiter);
            let refused = error.carries_capture_evidence().then_some(error);
            (None, None, None, refused)
        }
    }
}

/// Test-only `(scope, principal, orig_dst)` view of
/// [`resolve_node_waypoint_stream_identity`].
#[cfg(test)]
fn resolve_node_waypoint_stream_scope(
    resolver: Option<&crate::modes::mesh::node_waypoint::NodeWaypointIdentityResolver>,
    stream: &TcpStream,
    proxy_id: &str,
    client_ip: &str,
    warn_limiter: &NodeWaypointIdentityWarnLimiter,
) -> (
    Option<Arc<crate::modes::mesh::runtime::PolicyScopeCache>>,
    Option<String>,
    Option<SocketAddr>,
) {
    let (scope, principal, orig_dst, _capture_identity_error) =
        resolve_node_waypoint_stream_identity(resolver, stream, proxy_id, client_ip, warn_limiter);
    (scope, principal, orig_dst)
}

fn warn_node_waypoint_identity_scope_missing(
    proxy_id: &str,
    client_ip: &str,
    error: &crate::modes::mesh::node_waypoint::NodeWaypointIdentityError,
    warn_limiter: &NodeWaypointIdentityWarnLimiter,
) {
    let error_kind = node_waypoint_identity_error_kind(error);
    let bucket = warn_limiter.bucket(error_kind);
    let now_ms = crate::socket_opts::monotonic_now_ms();
    let last_ms = bucket.last_ms.load(Ordering::Relaxed);
    if last_ms != NODE_WAYPOINT_IDENTITY_WARN_UNSET_MS
        && now_ms.saturating_sub(last_ms) < NODE_WAYPOINT_IDENTITY_WARN_WINDOW_MS
    {
        bucket.suppressed.fetch_add(1, Ordering::Relaxed);
        return;
    }

    if bucket
        .last_ms
        .compare_exchange(last_ms, now_ms, Ordering::Relaxed, Ordering::Relaxed)
        .is_ok()
    {
        let suppressed = bucket.suppressed.swap(0, Ordering::Relaxed);
        warn!(
            proxy_id = %proxy_id,
            client = %client_ip,
            error = %error,
            identity_error_kind = error_kind.label(),
            policy_scope = "missing",
            mesh_authz_scope_missing = true,
            suppressed,
            "Node-waypoint TCP stream: no resolved pod identity; \
             per-pod authorization scope unavailable"
        );
    } else {
        bucket.suppressed.fetch_add(1, Ordering::Relaxed);
    }
}

fn node_waypoint_identity_error_kind(
    error: &crate::modes::mesh::node_waypoint::NodeWaypointIdentityError,
) -> NodeWaypointIdentityErrorKind {
    use crate::modes::mesh::node_waypoint::NodeWaypointIdentityError;

    match error {
        NodeWaypointIdentityError::SocketCookieUnavailable(_) => {
            NodeWaypointIdentityErrorKind::SocketCookieUnavailable
        }
        NodeWaypointIdentityError::UnknownCookie(_) => NodeWaypointIdentityErrorKind::UnknownCookie,
        NodeWaypointIdentityError::MissingPodUid(_) => NodeWaypointIdentityErrorKind::MissingPodUid,
        NodeWaypointIdentityError::MissingWorkloadHash { .. } => {
            NodeWaypointIdentityErrorKind::MissingWorkloadHash
        }
        NodeWaypointIdentityError::UnknownPod(_) => NodeWaypointIdentityErrorKind::UnknownPod,
        NodeWaypointIdentityError::WorkloadHashMismatch { .. } => {
            NodeWaypointIdentityErrorKind::WorkloadHashMismatch
        }
        NodeWaypointIdentityError::PodUidMismatch { .. } => {
            NodeWaypointIdentityErrorKind::PodUidMismatch
        }
    }
}

/// Decide whether a write-side error can be treated as the tail of a graceful
/// shutdown rather than a genuine transport failure.
///
/// When the *opposite* half of a bidirectional relay has already completed
/// with a clean EOF (`Ok(())` from `poll_copy_direction`), the two peers are
/// in the middle of a normal close dance — TLS `close_notify` followed by
/// the TCP FIN. A write on the still-live half racing against that FIN can
/// surface as `EPIPE` (BrokenPipe), `ECONNRESET` (ConnectionReset), or a
/// zero-byte write — all three map to the same semantic: "the peer's
/// receive side is already gone, so this byte didn't land, but the session
/// itself terminated cleanly." Marking these as transport errors inflates
/// `total_errors` at the edge of every large payload even when the
/// application layer was satisfied.
///
/// Restricted to the `Write` side because a *read* error after opposite-half
/// EOF (e.g., the backend sending `RST` instead of `FIN` after finishing its
/// response) is a genuine backend misbehaviour that operators must still
/// see. Only write-side benign errnos are reclassified.
///
/// `ConnectionAborted` is intentionally excluded. On Linux it can mean
/// `ECONNABORTED` from the kernel aborting the connection (keepalive failure,
/// listen-queue overflow tail) which is not the close-race signal we're
/// looking for. The retroactive Phase 2 grace-window check uses the
/// precomputed `phase1_benign_write_candidate` flag captured here so that
/// `ConnectionAborted` cannot leak through via post-classification matching
/// (it shares `ErrorClass::ConnectionClosed` with `BrokenPipe`).
fn is_post_eof_benign_write_error(side: StreamIoSide, kind: std::io::ErrorKind) -> bool {
    matches!(side, StreamIoSide::Write)
        && matches!(
            kind,
            std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::WriteZero
        )
}

/// Second piece of evidence for the close-race reclassification: both
/// directions of the relay must have successfully transferred at least one
/// byte. Without this, "opposite half EOF + this side benign write error"
/// is too permissive — it admits cases that look identical at the TCP
/// layer but are genuine truncations rather than the tail of a clean
/// close dance.
///
/// Cases this guard filters (which would otherwise be silently
/// reclassified as `GracefulShutdown`):
///
/// * **Backend closes before responding to a client upload** — c2b
///   transferred partial upload bytes, then backend FIN'd before
///   processing. b2c never delivered any response (`b2c_bytes == 0`),
///   so `c2b_bytes > 0 && b2c_bytes == 0`. Real backend failure;
///   operators must see it.
/// * **Client connects and immediately half-closes its write side**
///   without sending anything (port scanner, premature abort). Backend
///   may try to push data and hit `BrokenPipe`. Both counters stay 0.
/// * **Connection setup that never carried application traffic** at all
///   on either direction — same `c2b == 0 && b2c == 0` shape.
///
/// What this guard does **not** filter (still reclassified as graceful,
/// which is a deliberate TCP-layer-level limitation): a *symmetric*
/// mid-response disconnect where both directions had transferred bytes
/// but the response was truncated. That case is indistinguishable at the
/// TCP layer from a clean close-race tail; only an application-protocol-
/// aware proxy (HTTP plugin observing `Content-Length`, gRPC noticing
/// missing trailers, etc.) can flag it.
///
/// The bench scenario this PR was written for (wrk2 emitting 1 client
/// error per 70 KB / 500 KB payload after the full request *and*
/// response delivered cleanly) trivially passes the guard — both
/// directions have non-zero counters by the time the close race fires.
fn both_directions_transferred(c2b_bytes: &AtomicU64, b2c_bytes: &AtomicU64) -> bool {
    c2b_bytes.load(Ordering::Relaxed) > 0 && b2c_bytes.load(Ordering::Relaxed) > 0
}

// Legacy stream-error message prefixes.
//
// These are public-API surface for log consumers, dashboards, and
// integration tests that grep on the wording. They are produced at runtime
// by [`StreamSetupKind::prefix`] (`StreamSetupError`'s Display delegates to
// it); a regression test in `stream_error.rs` asserts the constants and the
// typed prefix stay in lockstep.
//
// New construction sites MUST emit a [`StreamSetupError`] rather than a
// bare `anyhow!()` — typed cause/direction attribution then survives
// `.context()`, `.into()`, and downstream error wrapping without depending
// on substring matching.
pub(crate) const STREAM_ERR_FRONTEND_TLS_HANDSHAKE_FAILED: &str = "Frontend TLS handshake failed";
pub(crate) const STREAM_ERR_BACKEND_TLS_HANDSHAKE_FAILED: &str = "Backend TLS handshake failed";
pub(crate) const STREAM_ERR_REJECTED_BY_PLUGIN: &str = "rejected by plugin";
pub(crate) const STREAM_ERR_CLIENT_DISCONNECTED_DURING_ADMISSION: &str =
    "client disconnected during plugin admission";
pub(crate) const STREAM_ERR_DNS_LOOKUP_FAILED: &str = "DNS resolution failed";
pub(crate) const STREAM_ERR_NO_HEALTHY_TARGETS: &str = "No healthy targets";
pub(crate) const STREAM_ERR_CIRCUIT_BREAKER_OPEN: &str = "circuit breaker open";
pub(crate) const STREAM_ERR_BACKEND_MAX_CONNECTIONS: &str = "Backend maxConnections reached";
pub(crate) const STREAM_ERR_UNSUPPORTED_STREAM_POLICY: &str = "Unsupported stream policy";
/// The selected target requires a transport that a plain TCP or UDP socket
/// cannot provide.
pub(crate) const STREAM_ERR_TARGET_TRANSPORT_REQUIRED: &str = "Backend target refused";
/// The authorization lifetime of the credential that admitted this stream
/// elapsed during post-admission setup, before any backend or application byte
/// was written. A compiled-in literal: it names the contract, never the
/// credential, its subject, or its expiry instant.
pub(crate) const STREAM_ERR_AUTHORIZATION_EXPIRED: &str =
    "Authenticated stream authorization lifetime elapsed during setup";
/// An operator withdrew the frontend client-certificate trust decision this
/// stream was admitted under, while post-admission setup was still running
/// (issue #3857). A compiled-in literal: it names the contract, never the
/// certificate, its subject, its serial, its issuer, or the generation.
pub(crate) const STREAM_ERR_CLIENT_TRUST_WITHDRAWN: &str =
    "Frontend client trust withdrawn during setup";
/// Opaque-TLS SNI listener admission refused the connection before any
/// backend was selected (issue #4407). Display of the two production emits
/// is the operator-stable wording (`SNI-routed stream listener on port …
/// refused connection (…)` and `No matching SNI route for connection on
/// port …`); this prefix is the shared `StreamSetupKind::prefix` token.
pub(crate) const STREAM_ERR_SNI_ADMISSION_REFUSED: &str = "SNI-routed stream listener";
/// L4 `stream_match` admission refused the connection before any backend was
/// selected (issue #7185). Display of the two production emits is the
/// operator-stable wording (`No matching L4 stream_match proxy on port …` and
/// `Stream proxy … stream_match denied connection on port …`); this prefix is
/// the shared `StreamSetupKind::prefix` token both contain.
pub(crate) const STREAM_ERR_L4_ROUTE_REFUSED: &str = "stream_match";
/// The backend failed the write of the inspected first bytes after a
/// successful dial (issue #7185).
pub(crate) const STREAM_ERR_BACKEND_FIRST_BYTES_FORWARD_FAILED: &str =
    "failed forwarding inspected first bytes to backend";

/// Typed opaque-TLS SNI peek refusal. Display is the operator-stable
/// `"SNI-routed stream listener on port {port} refused connection ({reason})"`
/// wording so log pipelines keep matching; classification walks the kind,
/// not the `"refused"` token (issue #4407).
pub(crate) fn sni_admission_refused_error(
    port: u16,
    reason: super::sni::SniRefusal,
) -> anyhow::Error {
    StreamSetupError::with_message(
        StreamSetupKind::SniAdmissionRefused,
        format!(
            "SNI-routed stream listener on port {} refused connection ({})",
            port,
            reason.as_str()
        ),
    )
    .into()
}

/// Typed L4 `stream_match` refusal on an `__l4_{port}` group: no candidate
/// matched (issue #7185). Display is the operator-stable
/// `"No matching L4 stream_match proxy on port {port}"` wording.
pub(crate) fn no_matching_l4_route_error(port: u16) -> anyhow::Error {
    StreamSetupError::with_message(
        StreamSetupKind::L4RouteRefused,
        format!("No matching L4 stream_match proxy on port {port}"),
    )
    .into()
}

/// Typed L4 `stream_match` refusal for a single-listener proxy whose matcher
/// denied the connection or is uncompiled (issue #7185). Display is the
/// operator-stable `"Stream proxy {ns}/{id} stream_match denied connection on
/// port {port}"` wording.
pub(crate) fn l4_stream_match_denied_error(
    proxy_namespace: &str,
    proxy_id: &str,
    port: u16,
) -> anyhow::Error {
    StreamSetupError::with_message(
        StreamSetupKind::L4RouteRefused,
        format!(
            "Stream proxy {proxy_namespace}/{proxy_id} stream_match denied connection on port {port}"
        ),
    )
    .into()
}

/// Typed inspected-prefix forward failure (issue #7185). Display is the
/// operator-stable `"failed forwarding inspected first bytes to backend: {error}"`
/// wording; the io error stays in the source chain so the classifier derives
/// the post-wire class from it.
pub(crate) fn backend_first_bytes_forward_error(error: std::io::Error) -> anyhow::Error {
    let mut setup =
        StreamSetupError::with_colon_detail(StreamSetupKind::BackendFirstBytesForward, &error);
    setup.source = Some(Box::new(error));
    setup.into()
}

/// Typed unmatched-SNI refusal (valid hello, no route, no catch-all).
/// Display is the operator-stable `"No matching SNI route for connection
/// on port {port}"` wording (issue #4407).
pub(crate) fn no_matching_sni_route_error(port: u16) -> anyhow::Error {
    StreamSetupError::with_message(
        StreamSetupKind::SniAdmissionRefused,
        format!("No matching SNI route for connection on port {}", port),
    )
    .into()
}

/// Fixed detail suffix for every client-trust setup fence.
///
/// It states only what is true at EVERY fence. A withdrawal can land after a
/// partially written outbound PROXY v2 header, or after the inspected-prefix
/// forward already delivered the bytes it wrote before the fence fired, so
/// "before any backend byte was written" was not a claim this refusal could
/// make. What the fence does guarantee is that nothing FURTHER is written on
/// the retired session's behalf: the in-flight stage is dropped and the relay
/// never starts. Compiled-in and redacted: it names the contract, never the
/// certificate, its subject, its serial, its issuer, or the generation.
pub(crate) const STREAM_TRUST_WITHDRAWN_SETUP_DETAIL: &str =
    "with no further backend bytes written";

/// Run one post-admission setup stage under the admitted stream's absolute
/// authorization deadline (issue #3816).
///
/// The deadline is anchored at admission and never refreshed, so wrapping a
/// stage cannot extend it: a stage that started before the deadline is
/// cancelled at the deadline, and a stage entered after it never runs. Dropping
/// the stage future is what guarantees no backend or application byte is
/// written on behalf of an expired credential — a partially completed connect,
/// handshake, or write is abandoned rather than finished.
///
/// `None` (an unauthenticated stream session) runs the stage unbounded, with no
/// timer registered at all.
pub(crate) async fn within_stream_auth_deadline<F>(
    plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
    stage: F,
) -> Result<F::Output, crate::proxy::auth_lifetime::StreamAuthTermination>
where
    F: std::future::Future,
{
    match plan {
        Some(plan) => {
            // `timeout_at` polls the wrapped future ONCE before it consults the
            // deadline, so an already-elapsed plan — or a late wake after both
            // the stage and the deadline are ready — would still enter the
            // stage and let it write a backend byte (DNS lookup, connect,
            // handshake, outbound PROXY v2 header) on a credential that is no
            // longer authorizing this session. The shared expiry-first wait
            // drops the stage unpolled.
            match crate::plugins::await_deadline_first(Some(plan.at), stage).await {
                Ok(output) => Ok(output),
                Err(()) => Err(plan.termination),
            }
        }
        None => Ok(stage.await),
    }
}

/// Wait out one connect-retry backoff under the admitted stream's absolute
/// authorization deadline (issue #3816).
///
/// A retry backoff is a post-admission setup wait like any other: `retry_delay`
/// grows with the attempt number, so a chain of failing candidates can hold an
/// admitted authenticated session for far longer than the credential that
/// admitted it — and unlike DNS, connect, or the handshake, a raw
/// `tokio::time::sleep` has no bound of its own at all.
///
/// Exact-deadline equality settles as EXPIRY rather than as a completed wait:
/// a credential whose deadline is exactly now is no longer authorizing this
/// session, so the backoff is never entered. That also makes the check correct
/// for a zero-length delay, which would otherwise resolve on its first poll
/// before any timer arm could be consulted.
///
/// `None` (an unauthenticated stream session) sleeps unbounded, with no timer
/// registered beyond the backoff itself — the previous behavior byte for byte.
pub(crate) async fn retry_backoff_within_stream_auth_deadline(
    plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
    delay: std::time::Duration,
) -> Result<(), crate::proxy::auth_lifetime::StreamAuthTermination> {
    let Some(plan) = plan else {
        tokio::time::sleep(delay).await;
        return Ok(());
    };
    match crate::plugins::await_deadline_first(Some(plan.at), tokio::time::sleep(delay)).await {
        Ok(()) => Ok(()),
        Err(()) => Err(plan.termination),
    }
}

/// Settle a post-admission setup-phase authorization expiry.
///
/// Records the fixed-cardinality termination counter exactly once for this
/// session (the shared flag is the same one the relay-phase wrapper latches, so
/// a session can only be counted once no matter which phase terminated it),
/// stamps the bounded class into the stream metadata so `on_stream_disconnect`
/// and the stream transaction summary observe it through the ordinary
/// lifecycle, and returns the typed client-side setup error.
///
/// The returned kind is health-neutral: `StreamSetupKind::AuthorizationExpired`
/// is client-side, so no circuit-breaker or passive-health failure is recorded
/// against the upstream. Callers that hold a claimed HALF_OPEN probe slot must
/// still release it neutrally before returning this error.
fn settle_stream_auth_setup_expiry(
    termination: crate::proxy::auth_lifetime::StreamAuthTermination,
    stream_ctx: &mut StreamConnectionContext,
    expired: &AtomicBool,
) -> anyhow::Error {
    if !expired.swap(true, Ordering::AcqRel) {
        crate::proxy::auth_lifetime::record_termination(
            termination,
            crate::proxy::auth_lifetime::StreamAuthProtocolFamily::StreamTcp,
        );
        stream_ctx.insert_metadata(
            crate::proxy::auth_lifetime::STREAM_AUTH_TERMINATION_METADATA_KEY.to_string(),
            termination.as_str().to_string(),
        );
    }
    StreamSetupError::new(
        StreamSetupKind::AuthorizationExpired,
        // Fixed suffix: the contract, never the credential, its subject, or
        // its absolute expiry.
        "before any backend byte was written".to_string(),
    )
    .into()
}

/// Why one post-admission TCP setup stage was interrupted.
///
/// The two causes are independent and earliest-wins: a credential can elapse
/// while trust still stands, and an operator can withdraw trust long before the
/// credential's own `notAfter`. When both are eligible at the same observation
/// the withdrawal is reported, matching the biased ordering the WebSocket stop
/// arbiter and the DTLS delivery fence already use — an authority decision the
/// operator has already taken outranks a timer that merely also elapsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StreamSetupInterrupt {
    /// The admitted credential's authorization lifetime elapsed (issue #3816).
    AuthorizationExpired(crate::proxy::auth_lifetime::StreamAuthTermination),
    /// The frontend client-certificate trust decision this transport was
    /// admitted under was withdrawn (issue #3857).
    TrustWithdrawn,
}

/// Run one post-admission setup stage under BOTH post-admission bounds: the
/// admitted stream's absolute authorization deadline (issue #3816) and the
/// established transport's client-trust retirement (issue #3857).
///
/// Registration happens immediately after the frontend handshake, but every
/// stage between it and the first relayed byte — DNS resolution, retry backoff,
/// backend connect, backend TLS handshake, outbound PROXY framing, and the
/// inspected-prefix forward — is an await that the relay's `TrustFencedStream`
/// cannot reach, because the client leg is not polled while they run. Without
/// this wrapper a withdrawal that landed mid-setup retired the session while
/// setup carried on and could still write to a backend on its behalf.
///
/// An already-visible withdrawal never polls `stage`. One that becomes ready
/// together with `stage` wins the biased race, and dropping `stage` is what
/// guarantees a half-completed dial, handshake, or write is abandoned rather
/// than finished. An unregistered transport (no client certificate, or an
/// unarmed scope) registers no retirement future at all and keeps the previous
/// deadline-only behaviour byte for byte.
pub(crate) async fn within_stream_setup_bounds<F>(
    plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
    client_trust: Option<&crate::tls::ClientTrustSession>,
    stage: F,
) -> Result<F::Output, StreamSetupInterrupt>
where
    F: std::future::Future,
{
    let Some(session) = client_trust else {
        return within_stream_auth_deadline(plan, stage)
            .await
            .map_err(StreamSetupInterrupt::AuthorizationExpired);
    };
    if session.is_retired() {
        return Err(StreamSetupInterrupt::TrustWithdrawn);
    }
    tokio::select! {
        biased;
        _ = session.retired() => Err(StreamSetupInterrupt::TrustWithdrawn),
        result = within_stream_auth_deadline(plan, stage) => {
            result.map_err(StreamSetupInterrupt::AuthorizationExpired)
        }
    }
}

/// Wait out one connect-retry backoff under both post-admission bounds.
///
/// A backoff is the longest unattended setup wait there is — `retry_delay`
/// grows with the attempt number — so a withdrawal must end it rather than
/// waiting for the sleep to finish and the next attempt to fail.
pub(crate) async fn retry_backoff_within_stream_setup_bounds(
    plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
    client_trust: Option<&crate::tls::ClientTrustSession>,
    delay: std::time::Duration,
) -> Result<(), StreamSetupInterrupt> {
    let Some(session) = client_trust else {
        return retry_backoff_within_stream_auth_deadline(plan, delay)
            .await
            .map_err(StreamSetupInterrupt::AuthorizationExpired);
    };
    if session.is_retired() {
        return Err(StreamSetupInterrupt::TrustWithdrawn);
    }
    tokio::select! {
        biased;
        _ = session.retired() => Err(StreamSetupInterrupt::TrustWithdrawn),
        result = retry_backoff_within_stream_auth_deadline(plan, delay) => {
            result.map_err(StreamSetupInterrupt::AuthorizationExpired)
        }
    }
}

/// Settle whichever post-admission bound ended setup, exactly once.
pub(crate) fn settle_stream_setup_interrupt(
    interrupt: StreamSetupInterrupt,
    stream_ctx: &mut StreamConnectionContext,
    expired: &AtomicBool,
    client_trust: Option<&crate::tls::ClientTrustSession>,
    trust_settled: &AtomicBool,
) -> anyhow::Error {
    match interrupt {
        StreamSetupInterrupt::AuthorizationExpired(termination) => {
            settle_stream_auth_setup_expiry(termination, stream_ctx, expired)
        }
        StreamSetupInterrupt::TrustWithdrawn => {
            settle_stream_trust_withdrawal(client_trust, trust_settled)
        }
    }
}

/// Settle a client-trust withdrawal observed during admission or
/// post-admission setup (issue #3857).
///
/// The fixed-cardinality fence counter is recorded once per connection — the
/// latch is shared by every admission and setup fence, so repeated observations
/// of the same withdrawal (a second stage, a re-check, the final pre-relay
/// gate) cannot double-count it — and the returned error carries the typed
/// [`StreamSetupKind::ClientTrustWithdrawn`], which is client-side. That keeps
/// the refusal health-neutral: no circuit-breaker or passive-health failure is
/// recorded against an upstream that did nothing wrong. Callers holding a
/// claimed HALF_OPEN probe slot must still release it neutrally before
/// returning this error.
pub(crate) fn settle_stream_trust_withdrawal(
    client_trust: Option<&crate::tls::ClientTrustSession>,
    settled: &AtomicBool,
) -> anyhow::Error {
    if !settled.swap(true, Ordering::AcqRel)
        && let Some(session) = client_trust
    {
        session.record_fenced();
    }
    StreamSetupError::new(
        StreamSetupKind::ClientTrustWithdrawn,
        STREAM_TRUST_WITHDRAWN_SETUP_DETAIL.to_string(),
    )
    .into()
}

/// The registered client-trust fence for one `on_stream_connect` chain: the
/// session whose retirement must interrupt it, plus the connection's shared
/// settlement latch (issue #3857).
///
/// Passed as `None` by the passthrough, plaintext, and kTLS chains — those
/// transports register no withdrawable trust decision, poll no retirement
/// future, and behave exactly as before.
#[derive(Clone, Copy)]
pub(crate) struct StreamConnectTrustFence<'a> {
    session: &'a crate::tls::ClientTrustSession,
    settled: &'a AtomicBool,
}

impl<'a> StreamConnectTrustFence<'a> {
    pub(crate) fn new(
        session: &'a crate::tls::ClientTrustSession,
        settled: &'a AtomicBool,
    ) -> Self {
        Self { session, settled }
    }
}

/// Resolve once `fence`'s session is retired; never resolve at all when the
/// transport registered nothing.
///
/// Returning the fence is what lets the `tokio::select!` arm settle without
/// re-matching an `Option` that the arm's own existence already proved.
async fn stream_connect_trust_retired<'a>(
    fence: Option<StreamConnectTrustFence<'a>>,
) -> StreamConnectTrustFence<'a> {
    match fence {
        Some(fence) => {
            fence.session.retired().await;
            fence
        }
        // An unregistered transport parks here forever, so the arm is never
        // taken and the chain runs exactly as it did before issue #3857.
        None => std::future::pending().await,
    }
}

/// Settle a client-trust withdrawal that interrupted the `on_stream_connect`
/// chain, with the same lifecycle bookkeeping the reject and peer-reset arms
/// already run (issue #3857).
///
/// The hook future has already been dropped by the caller's `select!`, so no
/// later hook and no backend work runs. Here the admission permits every
/// completed hook took are released, and the mesh opened/closed finalizer
/// settles exactly once — under the metadata those completed hooks left, before
/// the caller emits the disconnect summary — so a fence cannot leave a stream
/// counted as opened and never closed. The connection's fixed-cardinality fence
/// counter goes through the shared latch, so this observation and any later
/// re-check settle it once between them.
fn settle_stream_connect_trust_withdrawal(
    stream_ctx: &mut StreamConnectionContext,
    fence: StreamConnectTrustFence<'_>,
) -> anyhow::Error {
    stream_ctx.release_admission_permits();
    crate::plugins::mesh::prometheus_helpers::finalize_mesh_tcp_opened_stream(stream_ctx);
    settle_stream_trust_withdrawal(Some(fence.session), fence.settled)
}

/// Outcome of forwarding the decrypted opening prefix that first-bytes
/// inspection consumed from a TLS-terminated client.
pub(crate) enum PrefixForwardReject {
    /// The frontend client-certificate trust decision was withdrawn. No
    /// backend byte was written after the withdrawal became observable.
    TrustWithdrawn,
    /// The backend leg failed. Genuine backend evidence.
    Io(std::io::Error),
}

/// Forward the decrypted inspection prefix to the backend behind the
/// established transport's trust fence (issue #3857).
///
/// These are client APPLICATION bytes that were consumed from the TLS session
/// before admission finished, so they are the one backend-visible side effect
/// that is not covered by wrapping the client leg: they live in a plain buffer
/// and are written straight to the backend. Writing them through
/// [`crate::tls::TrustFencedStream`] re-checks the fence before EVERY poll of
/// the underlying write, so a withdrawal that lands before the forward starts
/// writes nothing at all, and one that races a write parked on a full socket
/// buffer abandons the remainder instead of completing it.
///
/// The fence latch — not a re-read of the session — decides attribution, so a
/// genuine backend write failure that merely coincided with a withdrawal is
/// still reported as backend evidence.
///
/// The prefix is flushed before this returns (issue #5588). The relay that
/// follows owes a flush only for bytes it handed over itself
/// (`CopyDirectionState::needs_flush` starts `false`), so a TLS backend leg
/// whose `tokio-rustls` writer accepted the prefix but kept its ciphertext
/// would otherwise hold the client's opening request while the relay parks on
/// a client waiting for the answer. The flush runs through the same fence, so
/// a withdrawal observed there is still reported as the withdrawal.
pub(crate) async fn forward_inspected_prefix_under_trust_fence<W>(
    writer: &mut W,
    prefix: &[u8],
    client_trust: Option<&crate::tls::ClientTrustSession>,
) -> Result<(), PrefixForwardReject>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    use tokio::io::AsyncWriteExt;

    let mut fenced = crate::tls::TrustFencedStream::new(writer, client_trust);
    let forwarded = match fenced.write_all(prefix).await {
        Ok(()) => fenced.flush().await,
        Err(error) => Err(error),
    };
    match forwarded {
        Ok(()) => Ok(()),
        Err(error) => {
            if fenced.fence_fired() {
                Err(PrefixForwardReject::TrustWithdrawn)
            } else {
                Err(PrefixForwardReject::Io(error))
            }
        }
    }
}

/// Forward the inspected prefix under BOTH post-admission bounds, with the
/// per-write-poll trust fence inside them (issues #3816, #3857).
///
/// Two independent things are being enforced and they compose rather than
/// substitute for one another. The OUTER
/// [`within_stream_setup_bounds`] gives this await the same trust-first,
/// earliest-wins pairing every other post-admission stage has, so an
/// already-retired session whose credential also already elapsed reports the
/// operator's withdrawal rather than the timer that merely also fired. The
/// INNER [`forward_inspected_prefix_under_trust_fence`] is what re-checks the
/// fence before every poll of the underlying write, which the outer bound —
/// one race per await — cannot do, and what keeps an ordinary backend write
/// failure attributable to the backend.
pub(crate) async fn forward_inspected_prefix_within_stream_setup_bounds<W>(
    plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
    client_trust: Option<&crate::tls::ClientTrustSession>,
    writer: &mut W,
    prefix: &[u8],
) -> Result<Result<(), PrefixForwardReject>, StreamSetupInterrupt>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    within_stream_setup_bounds(
        plan,
        client_trust,
        forward_inspected_prefix_under_trust_fence(writer, prefix, client_trust),
    )
    .await
}

/// Effective authorization plan for an admitted TCP stream session, computed
/// from the post-hook `StreamConnectionContext` (issue #3816).
///
/// `on_stream_connect` can admit a principal through a built-in, custom, or
/// future plugin; this uses that actual authenticated state rather than
/// assuming only TLS-terminating `mtls_auth`. Unauthenticated sessions return
/// `None` and keep the previous splice/IORING/userspace fast paths.
pub(crate) fn admitted_stream_auth_deadline(
    stream_ctx: &StreamConnectionContext,
    start: Instant,
) -> Option<crate::proxy::auth_lifetime::StreamAuthDeadline> {
    crate::proxy::auth_lifetime::effective_stream_auth_deadline(
        stream_ctx.is_authenticated(),
        stream_ctx.credential_deadline_at(),
        tokio::time::Instant::from_std(start),
        crate::proxy::auth_lifetime::authenticated_stream_max_lifetime_seconds(),
    )
}

/// Kernel splice/IORING is only legal for an unauthenticated plain-to-plain
/// TCP session. An admitted principal's authorization deadline cannot be
/// enforced on sockets the kernel owns, so a `Some` plan always takes the
/// userspace deadline-aware relay (issue #3816).
#[inline]
pub(crate) fn tcp_plain_splice_eligible(
    plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
) -> bool {
    plan.is_none()
}

/// Publish the bounded TCP authorization-lifetime termination class exactly
/// once for this session after the relay returns. Fixed-cardinality: one class
/// plus one protocol family, never an identity, certificate field, or absolute
/// expiry.
fn publish_stream_tcp_auth_termination(
    plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
    expired: &AtomicBool,
    stream_ctx: &mut StreamConnectionContext,
) {
    if let Some(plan) = plan
        && expired.load(Ordering::Acquire)
    {
        crate::proxy::auth_lifetime::record_termination(
            plan.termination,
            crate::proxy::auth_lifetime::StreamAuthProtocolFamily::StreamTcp,
        );
        stream_ctx.insert_metadata(
            crate::proxy::auth_lifetime::STREAM_AUTH_TERMINATION_METADATA_KEY.to_string(),
            plan.termination.as_str().to_string(),
        );
    }
}

/// Copy timeouts, buffer size, and the admitted session's authorization
/// deadline for [`bidirectional_copy_with_stream_auth`].
struct StreamAuthCopyParams {
    idle_timeout: Option<Duration>,
    half_close_cap: Option<Duration>,
    backend_read_timeout: Option<Duration>,
    backend_write_timeout: Option<Duration>,
    buf_size: usize,
    plan: crate::proxy::auth_lifetime::StreamAuthDeadline,
    expired: Arc<AtomicBool>,
}

/// Userspace TCP relay wrapped with the admitted session's authorization
/// deadline. Used whenever [`tcp_plain_splice_eligible`] is false — both the
/// terminating plaintext path and authenticated passthrough.
async fn bidirectional_copy_with_stream_auth<C, B>(
    client: C,
    backend: B,
    params: StreamAuthCopyParams,
) -> StreamCopyResult
where
    C: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let StreamAuthCopyParams {
        idle_timeout,
        half_close_cap,
        backend_read_timeout,
        backend_write_timeout,
        buf_size,
        plan,
        expired,
    } = params;
    let bound = AuthorizationCopyBound {
        at: plan.at,
        expired: Arc::clone(&expired),
    };
    let client = AuthorizationDeadlineStream::new(client, plan.at, expired);
    bidirectional_copy(
        client,
        backend,
        idle_timeout,
        half_close_cap,
        backend_read_timeout,
        backend_write_timeout,
        buf_size,
        Some(bound),
    )
    .await
}

/// First-failure message the relay watchdogs record when the idle window
/// expires. The failure is side-less: `(Unknown, ReadWriteTimeout, None)`.
/// Shared by every emission site and [`relay_failure_is_idle_expiry`], so the
/// idle window stays distinguishable from the half-close cap, which records
/// the same side-less tuple.
#[doc(hidden)]
pub const STREAM_RELAY_IDLE_TIMEOUT_MESSAGE: &str = "idle timeout";

/// First-failure message the userspace relay records when the half-close cap
/// (`FERRUM_TCP_HALF_CLOSE_MAX_WAIT_SECONDS`) expires. Side-less like the idle
/// window, but measured from the half-close regardless of activity, so it can
/// cut a direction that is still streaming.
#[doc(hidden)]
pub const STREAM_RELAY_HALF_CLOSE_CAP_MESSAGE: &str = "tcp half-close max wait exceeded";

/// Whether a relay's first failure is its idle window expiring: nothing moved
/// in either direction for the whole window, so the relay ended on a quiet
/// tunnel rather than cutting a byte stream short. The half-close cap, a
/// backend read/write deadline, a socket error, and a revocation all return
/// `false`.
#[doc(hidden)]
pub fn relay_failure_is_idle_expiry(failure: &StreamFirstFailure) -> bool {
    let (direction, class, side, message) = failure;
    if *direction != Direction::Unknown
        || side.is_some()
        || !matches!(class, ErrorClass::ReadWriteTimeout)
    {
        return false;
    }
    #[cfg(target_os = "linux")]
    if message.starts_with(STREAM_SPLICE_IDLE_TIMEOUT_PREFIX) {
        return true;
    }
    message == STREAM_RELAY_IDLE_TIMEOUT_MESSAGE
}

/// Sentinel prefix used by the Linux splice paths
/// (`io_uring_splice_direction`, `libc_splice_loop`) to signal that the
/// idle timer expired. The splice blocking-thread wrappers
/// (`bidirectional_splice_io_uring`) detect this prefix via `starts_with`
/// and map the error to `ErrorClass::ReadWriteTimeout` +
/// `Direction::Unknown` so `disconnect_cause_for_failure` reports
/// `IdleTimeout` — feeding the string through `classify_stream_error`
/// would yield `ConnectionTimeout`, which the cause mapper treats as a
/// recv/backend error. Keep this constant as the sole source of truth
/// for both the emission sites (inside splice loops) and the sentinel
/// checks (in the spawn_blocking closures); a drift between the two
/// would silently skew the `IdleTimeout` slice of `stream_disconnects`
/// metrics. Gated on Linux because splice(2) is Linux-only.
#[cfg(target_os = "linux")]
pub(crate) const STREAM_SPLICE_IDLE_TIMEOUT_PREFIX: &str = "TCP idle timeout";

/// First-failure message the io_uring splice relay records when the half-close
/// cap (`FERRUM_TCP_HALF_CLOSE_MAX_WAIT_SECONDS`) cuts the still-open
/// direction. Side-less like [`STREAM_RELAY_HALF_CLOSE_CAP_MESSAGE`] but
/// attributed to the direction that was cut; [`RelayEndReason`] reads both as
/// the half-close cap.
#[cfg(target_os = "linux")]
pub(crate) const STREAM_SPLICE_HALF_CLOSE_CAP_MESSAGE: &str =
    "TCP half-close cap exceeded (io_uring splice)";

/// Sentinel prefix for `backend_read_timeout_ms` expiry on a splice path.
/// The b2c splice worker reads from the backend; this fires when that read
/// side stops producing bytes for the configured backend read timeout.
/// Classified as `(BackendToClient, Read, ReadWriteTimeout)`. Re-exported
/// from `socket_opts::io_uring_splice` so the io_uring loop's emission
/// site and the tcp_proxy classifier share one compile-time-coupled value
/// — drift between the two is now a type error, not a silent metric drift.
#[cfg(target_os = "linux")]
pub(crate) const STREAM_SPLICE_BACKEND_READ_TIMEOUT_PREFIX: &str =
    crate::socket_opts::io_uring_splice::BACKEND_READ_TIMEOUT_MSG;

/// Sentinel prefix for `backend_write_timeout_ms` expiry on a splice path.
/// The c2b splice worker writes to the backend; this fires when that write
/// side stops draining bytes for the configured backend write timeout.
/// Classified as `(ClientToBackend, Write, ReadWriteTimeout)`. Shares a
/// compile-time-coupled value with `socket_opts::io_uring_splice` (see the
/// READ constant above).
#[cfg(target_os = "linux")]
pub(crate) const STREAM_SPLICE_BACKEND_WRITE_TIMEOUT_PREFIX: &str =
    crate::socket_opts::io_uring_splice::BACKEND_WRITE_TIMEOUT_MSG;

/// Which end of a half-duplex copy produced the error.
///
/// A single direction of the bidirectional relay consists of a read on the
/// source socket followed by a write to the destination socket. Combining
/// `StreamIoSide` with `Direction` lets the caller identify whether the
/// failure came from the client-facing or backend-facing socket, instead of
/// guessing from direction alone (which is ambiguous — a
/// `Direction::ClientToBackend` half can fail either because reading from the
/// client errored OR because writing to the backend errored).
///
/// | Direction         | Side  | Facing   |
/// |-------------------|-------|----------|
/// | `ClientToBackend` | Read  | Client   |
/// | `ClientToBackend` | Write | Backend  |
/// | `BackendToClient` | Read  | Backend  |
/// | `BackendToClient` | Write | Client   |
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
#[doc(hidden)]
pub enum StreamIoSide {
    /// Failure reading from the source socket of this half.
    Read,
    /// Failure writing to the destination socket of this half.
    Write,
}

/// Outcome of a bidirectional stream copy between the client and backend.
///
/// Preserves per-direction byte counts even when one half errors — callers
/// use these to record metrics accurately regardless of which side failed.
/// The Linux io_uring and libc-fallback splice workers carry `bytes_so_far`
/// on their error variants so timeout/I/O endings report delivered totals
/// the same way the async splice and direction-tracking userspace paths do
/// via shared counters. (The all-bounds-disabled userspace fast path is the
/// intentional exception: tokio's `copy_bidirectional_with_sizes` does not
/// expose partial totals on `Err`.)
/// `first_failure` is `Some((direction, class, side, message))` when a half
/// errored before both halves observed a clean EOF; `None` indicates graceful
/// shutdown. `side` is `Some` when the error could be attributed to the read
/// or write end of the failing half; `None` for idle-timeout, pipe-creation,
/// or kTLS-install failures where no specific IO side is responsible. `message`
/// preserves the original I/O error text so `StreamTransactionSummary.
/// connection_error` surfaces concrete syscall/context details instead of just
/// duplicating the classified `error_class` enum name.
/// Ordered tuple recording which half failed first: (direction, classified
/// error, which I/O side within that half, original error text).
pub type StreamFirstFailure = (Direction, ErrorClass, Option<StreamIoSide>, String);

#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct StreamCopyResult {
    pub bytes_client_to_backend: u64,
    pub bytes_backend_to_client: u64,
    pub first_failure: Option<StreamFirstFailure>,
}

/// Fail-closed relay result when a kernel-TLS frontend leg would carry an
/// authenticated stream authorization deadline. The kernel splice relay cannot
/// be bounded by the accepted credential's lifetime.
#[cfg(target_os = "linux")]
pub(crate) fn authenticated_ktls_relay_fail_closed() -> StreamCopyResult {
    let error = anyhow::anyhow!(
        "kTLS client leg cannot carry an authenticated stream authorization deadline: \
         the kernel splice relay cannot be bounded by the accepted credential's lifetime"
    );
    StreamCopyResult {
        bytes_client_to_backend: 0,
        bytes_backend_to_client: 0,
        first_failure: Some((
            Direction::Unknown,
            classify_stream_error(&error),
            None,
            error.to_string(),
        )),
    }
}

/// Combine a failure's direction and IO side into the front-end / back-end
/// socket that actually errored.
///
/// * `Read` side of `ClientToBackend` → reading from the client ⇒ client-facing
/// * `Write` side of `ClientToBackend` → writing to the backend ⇒ backend-facing
/// * `Read` side of `BackendToClient` → reading from the backend ⇒ backend-facing
/// * `Write` side of `BackendToClient` → writing to the client ⇒ client-facing
///
/// `None` when the side isn't known (e.g., idle timeout). Callers fall back to
/// `DisconnectCause::RecvError` in that case.
#[doc(hidden)]
pub fn disconnect_cause_for_failure(
    direction: Direction,
    class: &ErrorClass,
    side: Option<StreamIoSide>,
) -> crate::plugins::DisconnectCause {
    use crate::plugins::DisconnectCause;
    // Idle timeout is always unambiguous regardless of direction/side.
    if matches!(class, ErrorClass::ReadWriteTimeout) {
        return DisconnectCause::IdleTimeout;
    }
    match (direction, side) {
        (Direction::ClientToBackend, Some(StreamIoSide::Read)) => DisconnectCause::RecvError,
        (Direction::ClientToBackend, Some(StreamIoSide::Write)) => DisconnectCause::BackendError,
        (Direction::BackendToClient, Some(StreamIoSide::Read)) => DisconnectCause::BackendError,
        (Direction::BackendToClient, Some(StreamIoSide::Write)) => DisconnectCause::RecvError,
        // Side unknown — conservative fallback to RecvError for historical
        // consistency with pre-attribution log consumers.
        _ => DisconnectCause::RecvError,
    }
}

/// Whether an attributed relay failure occurred on the client socket and must
/// therefore remain neutral for backend circuit-breaker accounting.
#[inline]
#[doc(hidden)]
pub fn relay_failure_is_client_facing(failure: &StreamFirstFailure) -> bool {
    matches!(
        (failure.0, failure.2),
        (Direction::ClientToBackend, Some(StreamIoSide::Read))
            | (Direction::BackendToClient, Some(StreamIoSide::Write))
    )
}

/// Whether a relay's first failure is the half-close cap
/// (`FERRUM_TCP_HALF_CLOSE_MAX_WAIT_SECONDS`) expiring, on the userspace relay
/// or the io_uring splice relay.
#[doc(hidden)]
pub fn relay_failure_is_half_close_cap(failure: &StreamFirstFailure) -> bool {
    let (_direction, class, side, message) = failure;
    if side.is_some() || !matches!(class, ErrorClass::ReadWriteTimeout) {
        return false;
    }
    #[cfg(target_os = "linux")]
    if message == STREAM_SPLICE_HALF_CLOSE_CAP_MESSAGE {
        return true;
    }
    message == STREAM_RELAY_HALF_CLOSE_CAP_MESSAGE
}

/// Why a TCP-family byte relay ended (issue #7030).
///
/// The ONE typed reading of a relay's [`StreamCopyResult::first_failure`]: the
/// relay loops record the end as a `(direction, class, side, message)` tuple
/// whose idle, half-close and authorization endings are distinguished only by
/// fixed messages, and this enum is the only place those messages are
/// interpreted. Both decisions that depend on the ending are made from it:
///
/// * [`Self::breaker_outcome`] — the backend circuit-breaker settlement of a
///   raw TCP relay;
/// * [`Self::disconnect_cause`] / [`Self::error_class`] — the
///   `StreamTransactionSummary` classification of every TCP relay (raw TCP,
///   the sidecar inbound relay, mesh egress) and the HBONE relay's
///   `client_disconnected` / body error class.
///
/// Breaker policy: an idle-window expiry and a half-close-cap expiry are
/// CLEAN endings. The backend accepted the connection and the relay ran; the
/// gateway's own timer, not a backend fault, ended it. They settle `Success`,
/// exactly what HBONE records for the same tunnel (HBONE settles its breaker
/// `Success` once the backend connect succeeds and never re-scores the relay
/// end), so a HALF_OPEN probe that ends this way counts toward recovery on
/// both. An authorization-lifetime expiry and a client-socket failure are
/// neutral. Only a backend-socket failure (or one no side can be attributed
/// to) is a connection-class `Failure`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum RelayEndReason {
    /// Both halves observed a clean EOF.
    Graceful,
    /// The idle window expired: nothing moved in either direction.
    IdleExpiry,
    /// The half-close cap expired after one direction finished.
    HalfCloseCap,
    /// The admitted session's authorization lifetime ended the relay
    /// (credential expiry or the authenticated-stream maximum lifetime).
    AuthorizationExpired,
    /// A read from the client or a write back to the client failed.
    ClientFailure {
        direction: Direction,
        class: ErrorClass,
        side: Option<StreamIoSide>,
    },
    /// A backend socket failed, a backend read/write deadline fired, or the
    /// failure could not be attributed to a side.
    BackendFailure {
        direction: Direction,
        class: ErrorClass,
        side: Option<StreamIoSide>,
    },
}

impl RelayEndReason {
    /// Classify a relay's first failure (`None` is a graceful end).
    #[doc(hidden)]
    pub fn from_first_failure(first_failure: Option<&StreamFirstFailure>) -> Self {
        let Some(failure) = first_failure else {
            return Self::Graceful;
        };
        if relay_failure_is_idle_expiry(failure) {
            return Self::IdleExpiry;
        }
        if relay_failure_is_half_close_cap(failure) {
            return Self::HalfCloseCap;
        }
        let (direction, class, side, message) = failure;
        if message == STREAM_RELAY_AUTHORIZATION_EXPIRED_MESSAGE {
            return Self::AuthorizationExpired;
        }
        if relay_failure_is_client_facing(failure) {
            Self::ClientFailure {
                direction: *direction,
                class: *class,
                side: *side,
            }
        } else {
            Self::BackendFailure {
                direction: *direction,
                class: *class,
                side: *side,
            }
        }
    }

    /// The backend circuit-breaker settlement for a relay that ended this way.
    #[doc(hidden)]
    pub fn breaker_outcome(self) -> BreakerOutcome {
        match self {
            Self::Graceful | Self::IdleExpiry | Self::HalfCloseCap => BreakerOutcome::Success,
            Self::AuthorizationExpired | Self::ClientFailure { .. } => BreakerOutcome::Neutral,
            Self::BackendFailure { .. } => BreakerOutcome::Failure {
                status_code: 502,
                connection_error: true,
            },
        }
    }

    /// The `StreamTransactionSummary::disconnect_cause` for this ending.
    ///
    /// An authorization expiry is the client-side gateway decision it is on
    /// every other stream path (`RecvError`, as the TCP setup-phase
    /// `StreamSetupKind::AuthorizationExpired` and the UDP/DTLS relay report),
    /// never `IdleTimeout`. Every other ending keeps the cause it always had.
    #[doc(hidden)]
    pub fn disconnect_cause(self) -> crate::plugins::DisconnectCause {
        use crate::plugins::DisconnectCause;
        match self {
            Self::Graceful => DisconnectCause::GracefulShutdown,
            Self::IdleExpiry | Self::HalfCloseCap => DisconnectCause::IdleTimeout,
            Self::AuthorizationExpired => DisconnectCause::RecvError,
            Self::ClientFailure {
                direction,
                class,
                side,
            }
            | Self::BackendFailure {
                direction,
                class,
                side,
            } => disconnect_cause_for_failure(direction, &class, side),
        }
    }

    /// The `StreamTransactionSummary::error_class` for this ending. An
    /// authorization expiry is `RequestError`, the class its setup-phase and
    /// UDP/DTLS siblings carry; every other ending keeps its relay class.
    #[doc(hidden)]
    pub fn error_class(self) -> Option<ErrorClass> {
        match self {
            Self::Graceful => None,
            Self::IdleExpiry | Self::HalfCloseCap => Some(ErrorClass::ReadWriteTimeout),
            Self::AuthorizationExpired => Some(ErrorClass::RequestError),
            Self::ClientFailure { class, .. } | Self::BackendFailure { class, .. } => Some(class),
        }
    }

    /// Whether an HBONE CONNECT stream that carried this relay is reset with
    /// `RST_STREAM(CONNECT_ERROR)` rather than ended with `END_STREAM`. Only a
    /// graceful end and the idle window end the stream cleanly; the half-close
    /// cap can cut a direction that is still streaming, so it resets the wire
    /// even though it is clean for the breaker.
    #[doc(hidden)]
    pub fn resets_hbone_stream(self) -> bool {
        !matches!(self, Self::Graceful | Self::IdleExpiry)
    }
}

/// Map a pre-copy error class (no bytes flowed, direction unknown) to a
/// `DisconnectCause`. Backend-facing failure classes (DNS lookup, connect,
/// port exhaustion, pool errors) map to `BackendError` so `stream_disconnects`
/// metrics don't misclassify backend outages as client recv errors.
///
/// **Typed-kind first.** When the error chain carries a [`StreamSetupError`]
/// (the canonical wrapper at every construction site that previously emitted
/// a `STREAM_ERR_*` prefix), its [`StreamSetupKind`] is the authoritative
/// signal: `disconnect_cause()` decides `RecvError` vs `BackendError` vs
/// `GatewayPolicy` directly.
/// The class-based fallback below applies only when the chain has no
/// typed setup error — for example, when the failure originated outside the
/// proxy module or pre-dates the typed infrastructure.
///
/// `TlsError` would otherwise be ambiguous (frontend handshake vs backend
/// handshake) — the typed kind resolves this without inspecting the
/// message.
///
/// Genuinely client-side failures (e.g., `ClientDisconnect`) stay
/// `RecvError`. Timeouts during connect become `BackendError`, not
/// `IdleTimeout`, because idle timeout only applies after the relay starts.
///
/// The match is **exhaustive over `ErrorClass`** (no `_ => ...` catch-all)
/// so that adding a new variant triggers a compile error here. This
/// prevents the silent "unhandled class → RecvError" drift — every
/// backend-facing variant must be explicitly routed to `BackendError`, and
/// every client-facing variant to `RecvError`.
pub(crate) fn pre_copy_disconnect_cause(
    error: &anyhow::Error,
    class: &ErrorClass,
) -> crate::plugins::DisconnectCause {
    use crate::plugins::DisconnectCause;

    // Typed-kind shortcut: when the construction site attached a
    // `StreamSetupError`, we know which side failed without inspecting
    // the message. Stays in lockstep with `pre_copy_disconnect_direction`.
    if let Some(setup_err) = find_stream_setup_error(error) {
        return setup_err.kind.disconnect_cause();
    }

    match class {
        // Backend-facing failure classes — the client never saw a reply,
        // so these are always backend problems regardless of message.
        ErrorClass::DnsLookupError
        | ErrorClass::ConnectionTimeout
        | ErrorClass::ConnectionRefused
        | ErrorClass::PortExhaustion
        | ErrorClass::ConnectionPoolError
        | ErrorClass::ProtocolError
        // Pre-copy `ReadWriteTimeout` only fires if a backend-facing read/
        // write (e.g., TLS handshake I/O) stalls — no traffic has crossed
        // to the client, so it's backend-side.
        | ErrorClass::ReadWriteTimeout
        // Backend oversized its response — by definition backend-side.
        | ErrorClass::ResponseBodyTooLarge => DisconnectCause::BackendError,
        // No typed kind available — `ConnectionReset` / `ConnectionClosed`
        // without `StreamSetupError` originate from outside the typed
        // construction sites; treat conservatively as backend-side since the
        // typed frontend-TLS path would have surfaced via the kind shortcut
        // above.
        ErrorClass::ConnectionReset | ErrorClass::ConnectionClosed => {
            DisconnectCause::BackendError
        }
        // No typed kind — fall back conservatively. The typed path above
        // resolves frontend vs backend TLS without ambiguity; reaching this
        // arm means the chain has no `StreamSetupError`, which is unexpected
        // for TLS errors emitted by the proxy.
        ErrorClass::TlsError => DisconnectCause::RecvError,
        // Client-facing failure classes — the client is the problem or
        // the one that disconnected, so these are always recv-side.
        ErrorClass::ClientDisconnect
        | ErrorClass::RequestBodyTooLarge
        | ErrorClass::RequestHeaderTooLarge => DisconnectCause::RecvError,
        // H3-only class: `H3_NO_ERROR` graceful close at the response
        // read boundary. Cannot reach a TCP relay in practice — TCP
        // never produces this — but the exhaustive match means we must
        // route it. A graceful remote close is backend-initiated, so
        // semantically this matches the `ConnectionClosed` branch above.
        ErrorClass::GracefulRemoteClose => DisconnectCause::BackendError,
        // `DispatchPolicyRejected` and `RequestError` are semantic gateway
        // policy/catch-all classes. The typed `StreamSetupError` path above
        // already attributes plugin/ACL/throttle/policy rejects (client-side)
        // and `NoHealthyTargets` (backend-side); reaching here means the chain
        // has no typed kind, so defer to a conservative recv-side fallback
        // rather than substring-matching. Migrate remaining untyped sites to
        // `StreamSetupError` to remove this fallback. `GatewayBufferCapacity`
        // joins them: it is an HTTP-family retained-response refusal with no
        // stream-family producer at all, routed only because the match is
        // exhaustive.
        ErrorClass::DispatchPolicyRejected
        | ErrorClass::GatewayBufferCapacity
        | ErrorClass::RequestError => DisconnectCause::RecvError,
        // A `maxConnections` refusal is a backend-facing gateway decision: the
        // stream-family producer is the typed
        // `StreamSetupKind::BackendMaxConnectionsExceeded`, whose
        // `is_client_side()` is false, so the untyped class fallback must agree.
        //
        // A gateway trust withdrawal refuses the mesh egress dial on the same
        // backend-facing leg (`mesh_tcp_egress` raw-TCP CONNECT tunnels raise
        // `HbonePoolError::TrustWithdrawn`), so it is attributed the same way.
        // Attribution is orthogonal to backend-health accounting: the class is
        // still `client_side_no_backend_signal`.
        //
        // `BackendProtocolMismatch` has no stream-family producer (raw TCP
        // selects no HTTP version); it is about the backend leg, so it is
        // routed here to keep the match exhaustive.
        ErrorClass::BackendConnectionLimit
        | ErrorClass::TrustWithdrawn
        | ErrorClass::BackendProtocolMismatch => DisconnectCause::BackendError,
    }
}

/// Map a pre-copy error to the originating direction.
///
/// Mirrors [`pre_copy_disconnect_cause`]: the typed
/// [`StreamSetupError`] kind is authoritative when present
/// ([`StreamSetupKind::direction`]); otherwise the error class is the
/// fallback signal (backend-facing classes → `BackendToClient`,
/// client-facing classes → `ClientToBackend`, ambiguous → `Unknown`).
///
/// Used by every TCP/UDP construction site that builds a
/// `StreamTransactionSummary` with `disconnect_direction: Some(...)` so log
/// consumers see consistent attribution across stream-family protocols.
pub(crate) fn pre_copy_disconnect_direction(
    error: &anyhow::Error,
    class: &ErrorClass,
) -> Direction {
    if let Some(setup_err) = find_stream_setup_error(error) {
        return setup_err.kind.direction();
    }
    match class {
        // Backend-facing classes attribute to the b2c half (the half that
        // tried to talk to the backend).
        ErrorClass::DnsLookupError
        | ErrorClass::ConnectionTimeout
        | ErrorClass::ConnectionRefused
        | ErrorClass::PortExhaustion
        | ErrorClass::ConnectionPoolError
        | ErrorClass::ProtocolError
        | ErrorClass::ReadWriteTimeout
        | ErrorClass::ResponseBodyTooLarge
        | ErrorClass::ConnectionReset
        | ErrorClass::ConnectionClosed
        | ErrorClass::GracefulRemoteClose
        | ErrorClass::BackendConnectionLimit
        | ErrorClass::TrustWithdrawn
        | ErrorClass::BackendProtocolMismatch => Direction::BackendToClient,
        // Client-facing classes attribute to the c2b half.
        ErrorClass::ClientDisconnect
        | ErrorClass::RequestBodyTooLarge
        | ErrorClass::RequestHeaderTooLarge => Direction::ClientToBackend,
        // Unknown side — leave it ambiguous so log consumers know the proxy
        // could not attribute the failure.
        ErrorClass::TlsError
        | ErrorClass::DispatchPolicyRejected
        | ErrorClass::GatewayBufferCapacity
        | ErrorClass::RequestError => Direction::Unknown,
    }
}

/// Whether this TLS-terminating TCP listener may hand its socket to kernel TLS.
///
/// Decided BEFORE `accept_frontend_tls`, while the socket is still pristine:
/// once `dangerous_into_kernel_connection` has installed kTLS there is no safe
/// reverse conversion back to a userspace rustls session, so a connection that
/// turns out to need an authorization deadline could only be refused outright.
///
/// The four terms:
///
/// * `ktls_enabled` — the operator opt-in.
/// * `!is_backend_tls` — `splice(2)` needs both ends raw.
/// * `!scan_first_bytes_decrypted` — a decrypted first-bytes read has already
///   taken plaintext out of the TLS session.
/// * no configured stream plugin declares
///   [`Plugin::admits_authenticated_stream_principal`] — a kTLS leg is relayed
///   by the kernel and cannot be wrapped by [`AuthorizationDeadlineStream`], so
///   a listener that can admit a principal whose session must be bounded by an
///   authorization deadline (issue #3816) stays on the buffered userspace path
///   and keeps a usable, deadline-aware relay. This is the conservative
///   direction: the cost of a false positive is losing an optional fast path,
///   whereas a false negative would relay an authenticated session with no
///   authorization bound at all.
///
/// Everything else that can refuse — kernel/cipher probes, TLS 1.3,
/// confidentiality policy — is decided inside `try_ktls_accept`, which falls
/// back to the buffered accept with the socket untouched.
pub(crate) fn ktls_handoff_eligible(
    ktls_enabled: bool,
    is_backend_tls: bool,
    scan_first_bytes_decrypted: bool,
    plugins: &[Arc<dyn Plugin>],
) -> bool {
    ktls_enabled
        && !is_backend_tls
        && !scan_first_bytes_decrypted
        && !plugins
            .iter()
            .any(|plugin| plugin.admits_authenticated_stream_principal())
}

/// Frontend leg handed to the userspace relay, with or without an
/// authorization-lifetime bound. A concrete enum rather than a boxed trait
/// object so the unbounded (and overwhelmingly common) case keeps the exact
/// monomorphised `bidirectional_copy` it had before.
enum StreamClientLeg<S> {
    Plain(S),
    Deadline(AuthorizationDeadlineStream<S>),
}

/// Frontend stream wrapper that terminates an admitted session at the accepted
/// credential's authorization deadline (issue #3816).
///
/// The deadline is absolute and armed once at admission: relayed bytes in
/// either direction never reset it. When it fires, both the read and the write
/// half of the client leg start reporting `TimedOut`, which the relay's own
/// Phase 1 / Phase 2 machinery treats exactly like any other client-side
/// transport failure — so byte counters, first-failure attribution, adaptive
/// buffer sampling, circuit-breaker classification, `on_stream_disconnect`, and
/// the `StreamTransactionSummary` all complete exactly once through their
/// existing paths, and the opposite direction is torn down with a bounded grace
/// window rather than being left as a detached producer.
///
/// Wrapping the frontend leg (rather than racing the whole relay future in a
/// `select!`) is what preserves that accounting: cancelling the relay future
/// would drop its stack-local byte counters.
///
/// The wrapper alone is not sufficient. `bidirectional_copy` parks a direction
/// on the *opposite* endpoint's `poll_write` / `poll_read` once a chunk is
/// buffered, so neither half may poll this client leg — and tokio's
/// `copy_bidirectional_with_sizes` fast path has the same gap. Production
/// therefore also passes the same instant into [`bidirectional_copy`] as
/// `auth_deadline`, which races the deadline as a top-level bound in both
/// relay phases and refuses that fast path.
///
/// Carries no credential material — only a monotonic instant.
pub struct AuthorizationDeadlineStream<S> {
    inner: S,
    deadline: Pin<Box<tokio::time::Sleep>>,
    expired: Arc<AtomicBool>,
}

impl<S> AuthorizationDeadlineStream<S> {
    pub fn new(inner: S, deadline_at: tokio::time::Instant, expired: Arc<AtomicBool>) -> Self {
        Self {
            inner,
            deadline: Box::pin(tokio::time::sleep_until(deadline_at)),
            expired,
        }
    }

    /// Poll the absolute deadline. Returns `true` once it has elapsed. Latches:
    /// after the first `true` the timer is not consulted again.
    fn expired(&mut self, cx: &mut std::task::Context<'_>) -> bool {
        if self.expired.load(Ordering::Acquire) {
            return true;
        }
        if std::future::Future::poll(self.deadline.as_mut(), cx).is_ready() {
            self.expired.store(true, Ordering::Release);
            return true;
        }
        false
    }
}

/// First-failure message of a relay the admitted session's authorization
/// lifetime ended. Fixed: no expiry value, identity, certificate field, or
/// provider detail. [`RelayEndReason`] reads it as
/// [`RelayEndReason::AuthorizationExpired`].
#[doc(hidden)]
pub const STREAM_RELAY_AUTHORIZATION_EXPIRED_MESSAGE: &str =
    "authenticated stream terminated: authorization lifetime reached";

fn authorization_expired_io_error() -> std::io::Error {
    // Fixed message: no expiry value, identity, certificate field, or provider
    // detail. This never reaches the client as a payload — a raw stream has no
    // error channel — but it does reach the relay's error classifier and the
    // connection-scoped debug log.
    std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        STREAM_RELAY_AUTHORIZATION_EXPIRED_MESSAGE,
    )
}

/// Absolute authorization bound raced at the top of [`bidirectional_copy`] so
/// a stalled opposite endpoint cannot starve the deadline that
/// [`AuthorizationDeadlineStream`] can only observe while the client leg is
/// itself being polled.
struct AuthorizationCopyBound {
    at: tokio::time::Instant,
    expired: Arc<AtomicBool>,
}

fn authorization_expired_first_failure() -> StreamFirstFailure {
    let err = authorization_expired_io_error();
    let msg = err.to_string();
    let classified = anyhow::Error::new(err);
    (
        Direction::ClientToBackend,
        classify_stream_error(&classified),
        Some(StreamIoSide::Read),
        msg,
    )
}

/// Top-level admission-revocation bound for relays whose CONNECT admission
/// can be withdrawn while the tunnel runs (HBONE admission fence, issue #5042
/// step 1). Like [`AuthorizationCopyBound`] it is raced ahead of both copy
/// halves in Phase 1 and against the Phase 2 drain, so a relay parked on a
/// stalled opposite endpoint still observes revocation promptly, and it opts
/// the relay out of the tokio fast path for the same reason.
///
/// Carries no policy material — only the cancellation handle and a fixed
/// message for the relay's error classifier / connection-scoped debug log.
pub(crate) struct RelayRevocation {
    token: tokio_util::sync::CancellationToken,
    message: &'static str,
}

impl RelayRevocation {
    pub(crate) fn new(token: tokio_util::sync::CancellationToken, message: &'static str) -> Self {
        Self { token, message }
    }
}

/// Armed Phase 1 / Phase 2 revocation wait derived from a [`RelayRevocation`].
type ArmedRelayRevocation = (
    &'static str,
    Pin<Box<tokio_util::sync::WaitForCancellationFutureOwned>>,
);

fn relay_revoked_first_failure(message: &'static str) -> StreamFirstFailure {
    // `ConnectionAborted`, not `TimedOut`: the relay was cut by policy, not by
    // a lifetime, and the stream error classifier must not report it as an
    // upstream inactivity timeout.
    let err = std::io::Error::new(std::io::ErrorKind::ConnectionAborted, message);
    let msg = err.to_string();
    let classified = anyhow::Error::new(err);
    (
        Direction::ClientToBackend,
        classify_stream_error(&classified),
        Some(StreamIoSide::Read),
        msg,
    )
}

impl<S: AsyncRead + Unpin> AsyncRead for AuthorizationDeadlineStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.expired(cx) {
            return Poll::Ready(Err(authorization_expired_io_error()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for AuthorizationDeadlineStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if this.expired(cx) {
            return Poll::Ready(Err(authorization_expired_io_error()));
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.expired(cx) {
            return Poll::Ready(Err(authorization_expired_io_error()));
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        // Shutdown must always be allowed through: it is the teardown the
        // deadline itself is trying to reach, and refusing it would leave the
        // socket half-open after expiry.
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Crate-visible bounded bidirectional relay used by TCP-family paths that
/// need the same idle and half-close watchdogs as the dedicated TCP proxy.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn bidirectional_copy_for_relay<C, B>(
    client: C,
    backend: B,
    idle_timeout: Option<Duration>,
    half_close_cap: Option<Duration>,
    backend_read_timeout: Option<Duration>,
    backend_write_timeout: Option<Duration>,
    buf_size: usize,
) -> StreamCopyResult
where
    C: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    bidirectional_copy(
        client,
        backend,
        idle_timeout,
        half_close_cap,
        backend_read_timeout,
        backend_write_timeout,
        buf_size,
        None,
    )
    .await
}

/// [`bidirectional_copy_for_relay`] for tunnels whose admission can be
/// revoked while they run. When `revocation` is `Some`, the relay ends with a
/// `ConnectionAborted` first failure carrying the revocation message as soon
/// as the token is cancelled, in either relay phase, regardless of whether the
/// opposite endpoint is making progress.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn bidirectional_copy_for_fenced_relay<C, B>(
    client: C,
    backend: B,
    idle_timeout: Option<Duration>,
    half_close_cap: Option<Duration>,
    backend_read_timeout: Option<Duration>,
    backend_write_timeout: Option<Duration>,
    buf_size: usize,
    revocation: Option<RelayRevocation>,
) -> StreamCopyResult
where
    C: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    bidirectional_copy_with_bounds(
        client,
        backend,
        idle_timeout,
        half_close_cap,
        backend_read_timeout,
        backend_write_timeout,
        buf_size,
        None,
        revocation,
    )
    .await
}

/// Crate-visible entry point to `bidirectional_copy` for the `_test_support`
/// module. Exposed only so external integration/unit tests can exercise the
/// direction-tracking behavior without the private function being made `pub`.
///
/// Rustc's dead-code analysis cannot see through the generic instantiations in
/// the `_test_support` re-export (which is consumed by the integration/unit
/// test crates), so the allow is load-bearing — without it CI's `-D warnings`
/// clippy gate fails.
#[allow(dead_code)]
pub(crate) async fn bidirectional_copy_for_test<C, B>(
    client: C,
    backend: B,
    idle_timeout: Option<Duration>,
    half_close_cap: Option<Duration>,
    buf_size: usize,
) -> StreamCopyResult
where
    C: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    bidirectional_copy_for_relay(
        client,
        backend,
        idle_timeout,
        half_close_cap,
        None,
        None,
        buf_size,
    )
    .await
}

/// Crate-visible entry point exposing the full `bidirectional_copy` signature
/// for tests that need to exercise per-direction `backend_read_timeout` /
/// `backend_write_timeout` enforcement.
#[allow(dead_code, clippy::too_many_arguments)]
pub(crate) async fn bidirectional_copy_for_test_with_timeouts<C, B>(
    client: C,
    backend: B,
    idle_timeout: Option<Duration>,
    half_close_cap: Option<Duration>,
    backend_read_timeout: Option<Duration>,
    backend_write_timeout: Option<Duration>,
    buf_size: usize,
) -> StreamCopyResult
where
    C: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    bidirectional_copy_for_relay(
        client,
        backend,
        idle_timeout,
        half_close_cap,
        backend_read_timeout,
        backend_write_timeout,
        buf_size,
    )
    .await
}

/// Crate-visible entry point that wraps the client leg and races the
/// authorization deadline as a top-level bound of [`bidirectional_copy`],
/// matching the production TLS userspace path (issue #3816). All ordinary
/// relay timeouts are disabled so the test can prove the authorization
/// bound is not starved by a stalled opposite endpoint and does not take
/// the `copy_bidirectional_with_sizes` fast path.
#[allow(dead_code)]
pub(crate) async fn bidirectional_copy_with_authorization_for_test<C, B>(
    client: C,
    backend: B,
    deadline_at: tokio::time::Instant,
    expired: Arc<AtomicBool>,
    buf_size: usize,
) -> StreamCopyResult
where
    C: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let bound = AuthorizationCopyBound {
        at: deadline_at,
        expired: Arc::clone(&expired),
    };
    let client = AuthorizationDeadlineStream::new(client, deadline_at, expired);
    bidirectional_copy(
        client,
        backend,
        None,
        None,
        None,
        None,
        buf_size,
        Some(bound),
    )
    .await
}

/// Crate-visible entry point to the Linux `bidirectional_splice` for the
/// `_test_support` module. Only available on Linux because splice(2) is the
/// Linux zero-copy relay path; on other platforms `bidirectional_copy` is used.
#[cfg(target_os = "linux")]
#[allow(dead_code)]
pub(crate) async fn bidirectional_splice_for_test(
    client: TcpStream,
    backend: TcpStream,
    idle_timeout: Option<Duration>,
    half_close_cap: Option<Duration>,
    pipe_size: usize,
) -> StreamCopyResult {
    bidirectional_splice(
        client,
        backend,
        idle_timeout,
        half_close_cap,
        None,
        None,
        pipe_size,
        None,
    )
    .await
}

/// Crate-visible entry point to `bidirectional_splice` with the full
/// signature exposed so tests can exercise `backend_read_timeout_ms` /
/// `backend_write_timeout_ms` enforcement on the splice path.
#[cfg(target_os = "linux")]
#[allow(dead_code, clippy::too_many_arguments)]
pub(crate) async fn bidirectional_splice_for_test_with_timeouts(
    client: TcpStream,
    backend: TcpStream,
    idle_timeout: Option<Duration>,
    half_close_cap: Option<Duration>,
    backend_read_timeout: Option<Duration>,
    backend_write_timeout: Option<Duration>,
    pipe_size: usize,
) -> StreamCopyResult {
    bidirectional_splice(
        client,
        backend,
        idle_timeout,
        half_close_cap,
        backend_read_timeout,
        backend_write_timeout,
        pipe_size,
        None,
    )
    .await
}

/// Crate-visible entry point to `bidirectional_splice` with the client leg
/// marked as kernel-TLS terminated.
///
/// Used by the live-kernel proof in `proxy::ktls_live_kernel_tests`, which is
/// the only coverage that can show the real TLS close handshake (queued
/// `close_notify` record → clean EOF, bare FIN → truncation, backend EOF →
/// reciprocal alert) running against an actual kTLS socket rather than against
/// the classifier alone.
#[cfg(target_os = "linux")]
#[allow(dead_code)]
pub(crate) async fn bidirectional_splice_ktls_client_for_test(
    client: TcpStream,
    backend: TcpStream,
    idle_timeout: Option<Duration>,
    half_close_cap: Option<Duration>,
    pipe_size: usize,
    confidentiality: crate::proxy::ktls_confidentiality::KtlsConfidentialityPolicy,
) -> StreamCopyResult {
    bidirectional_splice(
        client,
        backend,
        idle_timeout,
        half_close_cap,
        None,
        None,
        pipe_size,
        Some(confidentiality),
    )
    .await
}

/// Crate-visible entry point to `bidirectional_splice_io_uring` for tests
/// that need to exercise the io_uring path with backend directional timeouts.
#[cfg(target_os = "linux")]
#[allow(dead_code, clippy::too_many_arguments)]
pub(crate) async fn bidirectional_splice_io_uring_for_test_with_timeouts(
    client: TcpStream,
    backend: TcpStream,
    idle_timeout: Option<Duration>,
    half_close_cap: Option<Duration>,
    backend_read_timeout: Option<Duration>,
    backend_write_timeout: Option<Duration>,
    pipe_size: usize,
) -> StreamCopyResult {
    bidirectional_splice_io_uring(
        client,
        backend,
        idle_timeout,
        half_close_cap,
        backend_read_timeout,
        backend_write_timeout,
        pipe_size,
    )
    .await
}

/// Cached backend TLS configuration to avoid reading certificate files from
/// disk on every connection. Built once per listener lifecycle and reused.
pub(crate) struct CachedBackendTlsConfig {
    config: Arc<rustls::ClientConfig>,
}

impl CachedBackendTlsConfig {
    /// Build a TLS client config from proxy settings, reading cert files once.
    /// Uses the TLS policy's cipher suites and protocol versions when available.
    fn build(
        proxy: &Proxy,
        tls_no_verify: bool,
        global_tls_ca_bundle_path: Option<&str>,
        tls_policy: Option<&TlsPolicy>,
        crls: &crate::tls::CrlList,
    ) -> Result<Self, anyhow::Error> {
        let tls_config = BackendTlsConfigBuilder {
            proxy,
            policy: tls_policy,
            global_ca: global_tls_ca_bundle_path.map(Path::new),
            global_no_verify: tls_no_verify,
            global_client_cert: None,
            global_client_key: None,
            crls,
        }
        .build_rustls()
        .map_err(|e| anyhow::anyhow!("Failed to build backend TLS config: {}", e))?;

        Ok(Self {
            config: Arc::new(tls_config),
        })
    }
}

pub(crate) fn build_cached_backend_tls_config(
    proxy: &Proxy,
    tls_no_verify: bool,
    global_tls_ca_bundle_path: Option<&str>,
    tls_policy: Option<&TlsPolicy>,
    crls: &crate::tls::CrlList,
) -> Result<CachedBackendTlsConfig, anyhow::Error> {
    CachedBackendTlsConfig::build(
        proxy,
        tls_no_verify,
        global_tls_ca_bundle_path,
        tls_policy,
        crls,
    )
}

/// Metrics for a single TCP proxy listener.
#[derive(Default)]
pub struct TcpProxyMetrics {
    pub active_connections: AtomicU64,
    pub active_backend_connections: AtomicU64,
    pub total_connections: AtomicU64,
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
    /// Bytes transferred via splice(2) zero-copy (Linux only, plaintext paths).
    /// When non-zero, indicates splice was used instead of userspace copy.
    pub splice_bytes_transferred: AtomicU64,
    /// Per-backend-target open-connection limiter used to enforce
    /// DestinationRule `connectionPool.tcp.maxConnections`.
    ///
    /// This is a HANDLE to the ONE gateway-wide
    /// `BackendConnectionLimiter` (`src/backend_conn_limit.rs`) that
    /// `ProxyState` builds — the same instance WebSocket, the pooled
    /// multiplexed transports, and reqwest admit against. It is an `Arc` and
    /// not an owned value precisely because these metrics are per stream
    /// LISTENER: an owned limiter would give every raw-TCP listener its own
    /// counter map, so a destination's ceiling would be `cap` per listener plus
    /// another `cap` for the whole HTTP family, instead of one ceiling for the
    /// destination.
    ///
    /// `StreamListenerManager::attach_backend_conn_limit` installs the shared
    /// instance before the first reconcile; `TcpProxyMetrics::default()` falls
    /// back to a private limiter so standalone/test constructors still enforce
    /// caps within their own scope. Counters are lazily created per
    /// `(host, policy port)` target and `CachePadded` so the read-mostly
    /// inflight count doesn't false-share with the hotter listener-level
    /// `active_backend_connections` field.
    ///
    /// Deliberately NOT merged with the listener-local observability counters
    /// above (`active_connections`, `active_backend_connections`, byte
    /// counters): those stay per listener so `/overload` and the stream metric
    /// snapshot keep reporting per-listener activity.
    pub backend_inflight: Arc<BackendConnectionLimiter>,
    /// Gateway-wide per-effective-source-IP connection admission
    /// (`FERRUM_TCP_MAX_CONNECTIONS_PER_IP`, issue #4544).
    ///
    /// A HANDLE to the ONE map `ProxyState` owns, for the same reason as
    /// `backend_inflight`: a per-listener copy would let one source hold `max`
    /// connections on every listener. `Default` is the disabled dimension.
    pub per_ip_admission: crate::proxy::PerIpStreamAdmission,
    /// Connections refused at accept because the effective source IP already
    /// held `FERRUM_TCP_MAX_CONNECTIONS_PER_IP` connections. Fixed cardinality:
    /// one listener-local counter, never labelled by client address.
    pub per_ip_rejections: AtomicU64,
    /// Connections refused because the selected target requires a transport a
    /// TCP proxy cannot provide.
    pub(crate) target_transport_refusals: TargetTransportRefusals,
}

impl TcpProxyMetrics {
    /// Build listener metrics whose `maxConnections` admission goes through the
    /// gateway-wide limiter rather than a private one.
    ///
    /// Every spawned stream listener is constructed this way so raw TCP shares
    /// the destination ceiling with WebSocket, the pooled transports, and
    /// reqwest. Observability counters remain listener-local.
    pub fn with_backend_conn_limit(
        backend_inflight: Arc<BackendConnectionLimiter>,
        per_ip_admission: crate::proxy::PerIpStreamAdmission,
    ) -> Self {
        // Fields are listed rather than filled from `..Self::default()`: the
        // derived `Default` builds a whole private `BackendConnectionLimiter`
        // (a `DashMap` with `max(64, cpus * 16)` shards) only to drop it
        // immediately, once per spawned stream listener on every reconcile.
        Self {
            active_connections: AtomicU64::new(0),
            active_backend_connections: AtomicU64::new(0),
            total_connections: AtomicU64::new(0),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            splice_bytes_transferred: AtomicU64::new(0),
            backend_inflight,
            per_ip_admission,
            per_ip_rejections: AtomicU64::new(0),
            target_transport_refusals: TargetTransportRefusals::default(),
        }
    }
}

/// Emit a rate-limited warning for a connection refused by the per-source-IP
/// admission bound (first refusal, then every 100th).
///
/// Deliberately omits the client address: this is a hostile-source path, so the
/// log record must stay fixed-cardinality just like the counter it reads.
fn record_tcp_per_ip_rejection(metrics: &TcpProxyMetrics, proxy_id: &str, listen_port: u16) {
    let n = metrics.per_ip_rejections.fetch_add(1, Ordering::Relaxed) + 1;
    if n == 1 || n.is_multiple_of(100) {
        warn!(
            proxy_id = %proxy_id,
            listen_port,
            limit = metrics.per_ip_admission.max,
            rejections = n,
            "TCP connection refused before the frontend handshake: per-source-IP connection limit reached"
        );
    }
}

struct TcpActiveConnectionGuard {
    metrics: Arc<TcpProxyMetrics>,
}

impl TcpActiveConnectionGuard {
    fn new(metrics: Arc<TcpProxyMetrics>) -> Self {
        metrics.active_connections.fetch_add(1, Ordering::Relaxed);
        Self { metrics }
    }
}

impl Drop for TcpActiveConnectionGuard {
    fn drop(&mut self) {
        self.metrics
            .active_connections
            .fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tcp_active_connection_guard_tests {
    use std::sync::Arc;
    use std::sync::atomic::Ordering;

    use super::{TcpActiveConnectionGuard, TcpProxyMetrics};

    #[test]
    fn guard_releases_listener_metric_on_drop() {
        let metrics = Arc::new(TcpProxyMetrics::default());
        assert_eq!(metrics.active_connections.load(Ordering::Relaxed), 0);

        {
            let _guard = TcpActiveConnectionGuard::new(Arc::clone(&metrics));
            assert_eq!(metrics.active_connections.load(Ordering::Relaxed), 1);
        }

        assert_eq!(metrics.active_connections.load(Ordering::Relaxed), 0);
    }
}

struct TcpBackendSessionGuard<'a> {
    metrics: &'a TcpProxyMetrics,
}

impl<'a> TcpBackendSessionGuard<'a> {
    fn new(metrics: &'a TcpProxyMetrics) -> Self {
        metrics
            .active_backend_connections
            .fetch_add(1, Ordering::Relaxed);
        Self { metrics }
    }
}

impl Drop for TcpBackendSessionGuard<'_> {
    fn drop(&mut self) {
        self.metrics
            .active_backend_connections
            .fetch_sub(1, Ordering::Relaxed);
    }
}

/// Configuration for starting a TCP proxy listener.
pub struct TcpListenerConfig {
    pub port: u16,
    pub bind_addr: IpAddr,
    pub proxy_id: String,
    /// Namespace owning `proxy_id`. Supplied by the stream listener manager
    /// from the desired listener's exact identity — never inferred, because a
    /// same-ID proxy in another namespace would otherwise capture this
    /// listener's runtime state (issue #3094).
    pub proxy_namespace: String,
    pub config: Arc<arc_swap::ArcSwap<GatewayConfig>>,
    /// The proxy that the listener manager validated the backend TLS settings
    /// of. The listener keeps one TLS client for as long as it runs, so it must
    /// come from the settings that the manager compares later reloads with, not
    /// from what `config` holds when the task starts. `None` reads `config`.
    pub backend_tls_proxy: Option<Arc<Proxy>>,
    pub dns_cache: DnsCache,
    pub request_epoch: Arc<RequestEpochStore>,
    pub health_checker: Arc<HealthChecker>,
    /// Shared frontend TLS slot. The accept loop snapshots this per accept so
    /// a mesh PeerAuthentication live reload that swaps the slot is picked up
    /// on the next inbound TCP+TLS handshake without rebinding the listener.
    /// In-flight TLS sessions keep the config they handshake with because
    /// rustls consults the `ServerConfig` only at handshake time. An accepted
    /// client-trust narrowing can separately retire authenticated sessions
    /// through the live trust fence.
    pub frontend_tls_slot: Arc<arc_swap::ArcSwap<Option<Arc<rustls::ServerConfig>>>>,
    pub shutdown: watch::Receiver<bool>,
    /// Optional gateway-wide shutdown receiver (SIGTERM/SIGINT). When `Some`,
    /// the accept loop exits as soon as either this OR the per-listener
    /// `shutdown` channel fires. Injected by [`StreamListenerManager`] from
    /// the watch channel created in `main.rs`.
    pub global_shutdown: Option<watch::Receiver<bool>>,
    pub metrics: Arc<TcpProxyMetrics>,
    pub tls_no_verify: bool,
    /// Global CA bundle path for outbound TLS verification (fallback when proxy has no per-proxy CA).
    pub tls_ca_bundle_path: Option<String>,
    /// Global default TCP idle timeout in seconds. Per-proxy `tcp_idle_timeout_seconds` overrides.
    pub tcp_idle_timeout_seconds: u64,
    /// Hard cap (seconds) on Phase 2 of the TCP bidirectional relay — the
    /// half-close drain where one direction has already completed cleanly.
    /// Applies even when the session idle timeout is disabled, so a stuck
    /// peer cannot wedge the relay task forever. `0` disables the cap.
    pub tcp_half_close_max_wait_seconds: u64,
    /// Frontend TLS handshake timeout in seconds for TCP+TLS stream listeners.
    /// `0` disables the timeout.
    pub frontend_tls_handshake_timeout_seconds: u64,
    /// Circuit breaker cache shared with HTTP proxies.
    pub circuit_breaker_cache: Arc<CircuitBreakerCache>,
    /// TLS hardening policy for backend connections (cipher suites, protocol versions).
    pub tls_policy: Option<Arc<TlsPolicy>>,
    /// Certificate Revocation Lists for backend TLS verification.
    pub crls: crate::tls::CrlList,
    /// Flipped once the listener successfully binds and can accept traffic.
    pub started: Arc<AtomicBool>,
    /// When set, this listener serves multiple passthrough proxies sharing the port.
    /// SNI from the ClientHello selects which proxy to route to.
    /// When `None`, uses the single `proxy_id`/`proxy_namespace` (existing behavior).
    ///
    /// Candidates are namespace-qualified: one shared passthrough port may host
    /// same-ID proxies owned by different namespaces, so resolution must select
    /// on `(namespace, id)` rather than on a bare ID.
    pub sni_proxy_ids: Option<Vec<NamespacedResourceId>>,
    /// Adaptive buffer tracker for dynamic copy buffer sizing.
    pub adaptive_buffer: Arc<crate::adaptive_buffer::AdaptiveBufferTracker>,
    /// Whether TCP Fast Open is enabled (from `FERRUM_TCP_FASTOPEN_ENABLED`).
    pub tcp_fastopen_enabled: bool,
    /// Listen backlog for the TCP stream proxy socket.
    pub tcp_listen_backlog: u32,
    /// Number of duplicated exclusive-listen accept loops for this stream proxy.
    pub accept_threads: usize,
    /// Server-side TCP Fast Open queue length.
    pub tcp_fastopen_queue_len: u16,
    /// Shared overload state for connection accounting and load shedding.
    pub overload: Arc<crate::overload::OverloadState>,
    /// Enable kTLS for splice on TLS paths (from `FERRUM_KTLS_ENABLED`).
    pub ktls_enabled: bool,
    /// Enable io_uring-based splice (from `FERRUM_IO_URING_SPLICE_ENABLED`).
    pub io_uring_splice_enabled: bool,
    /// Whether frontend TCP TLS handshake failures should increment mesh mTLS metrics.
    pub record_mesh_mtls_metric: bool,
    /// `FERRUM_STREAM_SNI_PLAINTEXT_FALLBACK`: whether an opaque-TLS SNI
    /// listener may route provably non-TLS opening bytes to its catch-all
    /// route instead of closing the connection. Snapshotted at listener spawn.
    pub stream_sni_plaintext_fallback: bool,
    /// Mesh `outboundTrafficPolicy: REGISTRY_ONLY` enforcement slot. `None`
    /// (Option<Arc<...>> stored inside the ArcSwap) outside mesh mode or
    /// when policy is `AllowAny`. When `Some`, the connect path consults
    /// the registry before dialing the backend; unadmitted destinations
    /// are dropped with no backend connect and no circuit-breaker hit.
    pub mesh_outbound_enforcement:
        crate::modes::mesh::outbound_enforcement::SharedMeshOutboundEnforcement,
    /// Node-waypoint identity resolver. `Some` only in `NodeWaypoint`
    /// topology, where each accepted connection's `SO_COOKIE` is resolved to a
    /// source pod identity so the per-pod `PolicyScopeCache` can be stamped
    /// onto `StreamConnectionContext.node_waypoint_policy_scope` (parity with
    /// the HTTP/HBONE admit path in `src/proxy/mod.rs`). `None` for every other
    /// topology and for non-mesh TCP proxies — those pass no per-pod scope, so
    /// `mesh_authz` (when present) evaluates its construction-time-filtered
    /// policy set for the proxy's own workload identity rather than per-pod.
    pub node_waypoint_identity_resolver:
        Option<Arc<crate::modes::mesh::node_waypoint::NodeWaypointIdentityResolver>>,
    /// Immutable trusted gateway binding admitted at process startup. This is
    /// configuration evidence only and is never derived from connection data.
    pub stream_gateway_ref: Option<Arc<str>>,
    /// Pre-parsed trusted proxy CIDR set (from `FERRUM_TRUSTED_PROXIES`).
    /// When a proxy has `stream_proxy_protocol: true`, the accept loop reads
    /// the inbound PROXY protocol header and honors the forwarded address only
    /// when the socket peer belongs to this set. Connections from untrusted
    /// peers are closed immediately to prevent IP spoofing.
    pub trusted_proxies: Arc<crate::proxy::client_ip::TrustedProxies>,
}

/// Clock-derived fields of a TCP disconnect summary (issue #2624).
///
/// `duration_ms` comes only from the process-monotonic connect `Instant`; the
/// RFC 3339 stamps come only from the civil/UTC wall clocks, so a wall-clock
/// step (NTP slew, VM resume) can move the rendered stamps but never clamp or
/// inflate the duration. TCP is the parity baseline the WebSocket, UDP and
/// DTLS summaries follow.
pub(crate) struct StreamDisconnectClocks {
    pub(crate) duration_ms: f64,
    pub(crate) timestamp_connected: String,
    pub(crate) timestamp_disconnected: String,
}

pub(crate) fn stream_disconnect_clocks(
    connected_mono: Instant,
    connected_wall_at: crate::time_compat::UtcTimestamp,
    disconnected_wall_at: crate::time_compat::UtcTimestamp,
) -> StreamDisconnectClocks {
    StreamDisconnectClocks {
        duration_ms: connected_mono.elapsed().as_millis() as f64,
        timestamp_connected: connected_wall_at.to_rfc3339(),
        timestamp_disconnected: disconnected_wall_at.to_rfc3339(),
    }
}

pub(crate) fn find_listener_proxy<'a>(
    config: &'a GatewayConfig,
    proxy_namespace: &str,
    proxy_id: &str,
) -> Option<&'a Proxy> {
    config
        .proxies
        .iter()
        .find(|proxy| proxy.id == proxy_id && proxy.namespace == proxy_namespace)
}

#[derive(Clone)]
struct TcpAcceptLoopState {
    port: u16,
    proxy_id: Arc<str>,
    /// Namespace owning `proxy_id`. Carried from the listener's desired
    /// identity so every epoch lookup and every piece of proxy-keyed runtime
    /// state is resolved on the exact `(namespace, id)` pair.
    proxy_namespace: Arc<str>,
    dns_cache: DnsCache,
    request_epoch: Arc<RequestEpochStore>,
    health_checker: Arc<HealthChecker>,
    /// Shared frontend TLS slot. Snapshotted per accept so the latest
    /// `ServerConfig` (e.g. after a mesh PeerAuthentication live reload swap)
    /// is used for the next handshake without rebinding the listener.
    frontend_tls_slot: Arc<arc_swap::ArcSwap<Option<Arc<rustls::ServerConfig>>>>,
    metrics: Arc<TcpProxyMetrics>,
    backend_tls_cache: Option<Arc<CachedBackendTlsConfig>>,
    global_tcp_idle_timeout: u64,
    tcp_half_close_max_wait_seconds: u64,
    frontend_tls_handshake_timeout_seconds: u64,
    circuit_breaker_cache: Arc<CircuitBreakerCache>,
    /// Shared so the per-connection clone in the accept loop is a refcount
    /// bump, not a copy of every candidate id.
    sni_proxy_ids: Option<Arc<[NamespacedResourceId]>>,
    adaptive_buffer: Arc<crate::adaptive_buffer::AdaptiveBufferTracker>,
    tcp_fastopen_enabled: bool,
    overload: Arc<crate::overload::OverloadState>,
    ktls_enabled: bool,
    io_uring_splice_enabled: bool,
    record_mesh_mtls_metric: bool,
    stream_sni_plaintext_fallback: bool,
    mesh_outbound_enforcement:
        crate::modes::mesh::outbound_enforcement::SharedMeshOutboundEnforcement,
    node_waypoint_identity_resolver:
        Option<Arc<crate::modes::mesh::node_waypoint::NodeWaypointIdentityResolver>>,
    node_waypoint_identity_warn_limiter: Arc<NodeWaypointIdentityWarnLimiter>,
    stream_gateway_ref: Option<Arc<str>>,
    trusted_proxies: Arc<crate::proxy::client_ip::TrustedProxies>,
}

/// Bound wait for sibling accept loops to observe peer-cancel before abort.
/// Keeps reconcile/shutdown from hanging if a cancel signal is lost.
const TCP_ACCEPT_PEER_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Which accept loop a supervised peer represents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TcpAcceptLoopClass {
    Primary,
    Extra { index: usize },
}

impl TcpAcceptLoopClass {
    pub(crate) fn from_loop_id(accept_loop_id: usize) -> Self {
        if accept_loop_id == 0 {
            Self::Primary
        } else {
            Self::Extra {
                index: accept_loop_id,
            }
        }
    }

    pub(crate) fn accept_loop_id(self) -> usize {
        match self {
            Self::Primary => 0,
            Self::Extra { index } => index,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Extra { .. } => "extra",
        }
    }
}

impl std::fmt::Display for TcpAcceptLoopClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Primary => write!(f, "primary"),
            Self::Extra { index } => write!(f, "extra({index})"),
        }
    }
}

enum TcpAcceptPeerExit {
    /// Ordinary shutdown, peer-cancel teardown, or post-failure abort join.
    Clean,
    /// Unexpected operational failure that must tear down the listener.
    Failed(anyhow::Error),
}

fn classify_tcp_accept_peer_exit(
    class: TcpAcceptLoopClass,
    join_result: Result<Result<(), anyhow::Error>, tokio::task::JoinError>,
    teardown_started: bool,
) -> TcpAcceptPeerExit {
    match join_result {
        Ok(Ok(())) => TcpAcceptPeerExit::Clean,
        Ok(Err(err)) => TcpAcceptPeerExit::Failed(
            err.context(format!("TCP accept loop {class} exited with error")),
        ),
        Err(join_err) if join_err.is_cancelled() => {
            if teardown_started {
                // Sibling abort after an earlier peer failure, or shutdown drain.
                TcpAcceptPeerExit::Clean
            } else {
                TcpAcceptPeerExit::Failed(anyhow::anyhow!(
                    "TCP accept loop {class} was cancelled unexpectedly"
                ))
            }
        }
        #[cfg(panic = "unwind")]
        Err(join_err) if join_err.is_panic() => TcpAcceptPeerExit::Failed(anyhow::anyhow!(
            "TCP accept loop {class} panicked: {join_err}"
        )),
        Err(join_err) => TcpAcceptPeerExit::Failed(anyhow::anyhow!(
            "TCP accept loop {class} failed to join: {join_err}"
        )),
    }
}

/// Supervise primary + extra accept loops as peer components.
///
/// The first unexpected exit cancels siblings, drains (then aborts) remaining
/// tasks, and returns that failure. Clean shutdown-triggered exits return
/// `Ok(())` and are not reported as operational failures. Subsequent peer
/// exits after the first failure are drained without additional error logs.
pub(crate) async fn supervise_tcp_accept_loop_peers(
    peers: Vec<(
        TcpAcceptLoopClass,
        tokio::task::JoinHandle<Result<(), anyhow::Error>>,
    )>,
    cancel_siblings: impl FnOnce(),
) -> Result<(), anyhow::Error> {
    use futures_util::stream::{FuturesUnordered, StreamExt};

    if peers.is_empty() {
        return Ok(());
    }

    let abort_handles: Vec<_> = peers
        .iter()
        .map(|(_, handle)| handle.abort_handle())
        .collect();
    let mut futures: FuturesUnordered<_> = peers
        .into_iter()
        .map(|(class, handle)| async move { (class, handle.await) })
        .collect();

    let mut first_error: Option<anyhow::Error> = None;
    let mut cancel_siblings = Some(cancel_siblings);
    let mut abort_handles = Some(abort_handles);

    while let Some((class, join_result)) = futures.next().await {
        let teardown_started = first_error.is_some();
        match classify_tcp_accept_peer_exit(class, join_result, teardown_started) {
            TcpAcceptPeerExit::Clean => {}
            TcpAcceptPeerExit::Failed(err) => {
                if first_error.is_none() {
                    error!(
                        accept_loop = class.accept_loop_id(),
                        loop_class = class.label(),
                        error = %err,
                        "TCP accept loop exited unexpectedly; tearing down sibling accept loops"
                    );
                    first_error = Some(err);
                    if let Some(cancel) = cancel_siblings.take() {
                        cancel();
                    }
                }
            }
        }

        if first_error.is_some() && !futures.is_empty() {
            let drain = async {
                while let Some((class, join_result)) = futures.next().await {
                    // Already failing the listener: drain silently so one
                    // failure is not double-logged and shutdown stays prompt.
                    let _ = classify_tcp_accept_peer_exit(class, join_result, true);
                }
            };
            if tokio::time::timeout(TCP_ACCEPT_PEER_DRAIN_TIMEOUT, drain)
                .await
                .is_err()
            {
                warn!(
                    timeout_ms = TCP_ACCEPT_PEER_DRAIN_TIMEOUT.as_millis() as u64,
                    "TCP accept-loop siblings did not exit after peer-cancel; aborting remaining loops"
                );
                if let Some(handles) = abort_handles.take() {
                    for handle in handles {
                        handle.abort();
                    }
                }
                while futures.next().await.is_some() {}
            }
            break;
        }
    }

    match first_error {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

async fn run_supervised_tcp_accept_loop(
    listener: TcpListener,
    state: TcpAcceptLoopState,
    shutdown_rx: watch::Receiver<bool>,
    global_shutdown_rx: Option<watch::Receiver<bool>>,
    mut peer_cancel_rx: watch::Receiver<bool>,
    accept_loop_id: usize,
) -> Result<(), anyhow::Error> {
    tokio::select! {
        result = run_tcp_accept_loop(
            listener,
            state,
            shutdown_rx,
            global_shutdown_rx,
            accept_loop_id,
        ) => result,
        _ = async {
            loop {
                if peer_cancel_rx.changed().await.is_err() {
                    // Cancel sender dropped during teardown — treat as stop.
                    break;
                }
                if *peer_cancel_rx.borrow() {
                    break;
                }
            }
        } => {
            // Sibling failure teardown (or cancel-sender drop). Not an
            // operational failure of this loop.
            Ok(())
        }
    }
}

/// Start a TCP proxy listener on the given port.
///
/// This binds a dedicated TCP listener and for each accepted connection:
/// 1. Optionally performs TLS termination (if `frontend_tls` is enabled)
/// 2. Resolves the backend target (direct host or via load balancer)
/// 3. Connects to the backend (with optional TLS origination for `TcpTls`)
/// 4. Bidirectional stream copy until one side closes
pub async fn start_tcp_listener(cfg: TcpListenerConfig) -> Result<(), anyhow::Error> {
    let TcpListenerConfig {
        port,
        bind_addr,
        proxy_id,
        proxy_namespace,
        config,
        backend_tls_proxy,
        dns_cache,
        request_epoch,
        health_checker,
        frontend_tls_slot,
        shutdown,
        global_shutdown,
        metrics,
        tls_no_verify,
        tls_ca_bundle_path,
        tcp_idle_timeout_seconds: global_tcp_idle_timeout,
        tcp_half_close_max_wait_seconds,
        frontend_tls_handshake_timeout_seconds,
        circuit_breaker_cache,
        tls_policy,
        crls,
        started,
        sni_proxy_ids,
        adaptive_buffer,
        tcp_fastopen_enabled,
        tcp_listen_backlog,
        accept_threads,
        tcp_fastopen_queue_len,
        overload,
        ktls_enabled,
        io_uring_splice_enabled,
        record_mesh_mtls_metric,
        stream_sni_plaintext_fallback,
        mesh_outbound_enforcement,
        node_waypoint_identity_resolver,
        stream_gateway_ref,
        trusted_proxies,
    } = cfg;
    let addr = SocketAddr::new(bind_addr, port);
    let backlog = tcp_listen_backlog as i32;
    let configured_accept_threads: usize = accept_threads.max(1);
    #[cfg(unix)]
    let actual_accept_threads: usize = configured_accept_threads;
    #[cfg(not(unix))]
    let actual_accept_threads: usize = {
        if configured_accept_threads > 1 {
            warn!(
                configured_accept_threads,
                "FERRUM_ACCEPT_THREADS > 1 is Unix-only; using one TCP stream accept loop on this platform"
            );
        }
        1
    };
    let tfo_queue = if tcp_fastopen_enabled {
        Some(tcp_fastopen_queue_len)
    } else {
        None
    };

    // One exclusive listen socket, duplicated for extra accept workers.
    // Never SO_REUSEPORT: a second process must fail to bind this address
    // (issue #3924). Stream listeners are never the NodeWaypoint inbound
    // relay, so they never bind transparent — only the mesh inbound listener
    // opts in (issue #3287).
    let mut listeners = crate::proxy::bind_exclusive_proxy_accept_listeners(
        addr,
        backlog,
        tfo_queue,
        actual_accept_threads,
        crate::proxy::ProxyListenerBind::default(),
    )?;

    // Convert to Arc<str> so per-connection clones are a cheap pointer bump.
    let proxy_id: Arc<str> = Arc::from(proxy_id);
    let proxy_namespace: Arc<str> = Arc::from(proxy_namespace);

    // Pre-build backend TLS config if this proxy uses Tcps (TCP+TLS) backend scheme.
    // This avoids reading certificate files from disk on every connection.
    let backend_tls_cache: Option<Arc<CachedBackendTlsConfig>> = {
        let current_config = config.load();
        backend_tls_proxy
            .as_deref()
            .or_else(|| {
                find_listener_proxy(&current_config, proxy_namespace.as_ref(), proxy_id.as_ref())
            })
            // Passthrough proxies relay raw bytes without originating backend
            // TLS; their listener must not fail because unrelated TLS material
            // (global CA bundle / upstream-resolved fields) is unreadable.
            .filter(|p| {
                p.dispatch_kind == crate::config::types::DispatchKind::TcpTls && !p.passthrough
            })
            .map(|proxy| {
                build_cached_backend_tls_config(
                    proxy,
                    tls_no_verify,
                    tls_ca_bundle_path.as_deref(),
                    tls_policy.as_deref(),
                    &crls,
                )
                .map(Arc::new)
            })
            .transpose()
            .map_err(|e| anyhow::anyhow!("Failed to pre-build backend TLS config: {}", e))?
    };

    let loop_state = TcpAcceptLoopState {
        port,
        proxy_id: proxy_id.clone(),
        proxy_namespace: proxy_namespace.clone(),
        dns_cache,
        request_epoch,
        health_checker,
        frontend_tls_slot,
        metrics,
        backend_tls_cache,
        global_tcp_idle_timeout,
        tcp_half_close_max_wait_seconds,
        frontend_tls_handshake_timeout_seconds,
        circuit_breaker_cache,
        sni_proxy_ids: sni_proxy_ids.map(Arc::from),
        adaptive_buffer,
        tcp_fastopen_enabled,
        overload,
        ktls_enabled,
        io_uring_splice_enabled,
        record_mesh_mtls_metric,
        stream_sni_plaintext_fallback,
        mesh_outbound_enforcement,
        node_waypoint_identity_resolver,
        node_waypoint_identity_warn_limiter: Arc::new(NodeWaypointIdentityWarnLimiter::new()),
        stream_gateway_ref,
        trusted_proxies,
    };

    // Extra accept workers already hold duplicated fds of the exclusive
    // listen socket. If duplication failed above, every socket was dropped
    // and startup fails cleanly without orphan listener tasks.

    started.store(true, Ordering::Release);
    info!(
        proxy_id = %proxy_id,
        backlog = backlog,
        accept_threads = actual_accept_threads,
        "TCP proxy listener started on {}",
        addr
    );

    // Single accept loop: keep the zero-spawn hot path. Multi-loop mode
    // supervises primary + every duplicated-fd peer concurrently so an
    // unexpected exit cannot silently reduce capacity while readiness stays
    // healthy (issue #3216).
    if listeners.len() == 1 {
        let listener = listeners
            .pop()
            .ok_or_else(|| anyhow::anyhow!("TCP listener set unexpectedly empty"))?;
        let result = run_tcp_accept_loop(listener, loop_state, shutdown, global_shutdown, 0).await;
        if result.is_err() {
            started.store(false, Ordering::Release);
        }
        return result;
    }

    // Peer-cancel is distinct from operator/global shutdown: it only fires when
    // one accept loop fails so siblings tear down atomically. Operator shutdown
    // still flows through the existing per-listener / global watch channels and
    // must remain a clean `Ok` (not an operational failure).
    let (peer_cancel_tx, peer_cancel_rx) = watch::channel(false);
    let mut peers = Vec::with_capacity(listeners.len());
    for (accept_loop_id, listener) in listeners.into_iter().enumerate() {
        let class = TcpAcceptLoopClass::from_loop_id(accept_loop_id);
        let state = loop_state.clone();
        let shutdown_rx = shutdown.clone();
        let global_shutdown_rx = global_shutdown.clone();
        let peer_cancel_rx = peer_cancel_rx.clone();
        peers.push((
            class,
            tokio::spawn(async move {
                run_supervised_tcp_accept_loop(
                    listener,
                    state,
                    shutdown_rx,
                    global_shutdown_rx,
                    peer_cancel_rx,
                    accept_loop_id,
                )
                .await
            }),
        ));
    }

    let result = supervise_tcp_accept_loop_peers(peers, move || {
        let _ = peer_cancel_tx.send(true);
    })
    .await;
    if result.is_err() {
        // Unexpected peer exit must not leave started/readiness healthy while
        // accept capacity is gone. Shutdown-triggered Ok leaves started as-is;
        // the owning StreamListenerManager clears handles on remove/shutdown.
        started.store(false, Ordering::Release);
    }
    result
}

async fn run_tcp_accept_loop(
    listener: TcpListener,
    state: TcpAcceptLoopState,
    mut shutdown_rx: watch::Receiver<bool>,
    mut global_shutdown_rx: Option<watch::Receiver<bool>>,
    accept_loop_id: usize,
) -> Result<(), anyhow::Error> {
    // See `run_accept_loop` in proxy/mod.rs: under fd exhaustion (EMFILE/ENFILE)
    // accept() re-fails without consuming the backlog, busy-looping CPU + logs.
    // Back off (capped at 100ms) only on repeated consecutive failures so
    // isolated transient errors (e.g. ECONNABORTED) are not penalized.
    let mut accept_backoff = crate::util::accept_backoff::AcceptBackoff::new();
    let mut accept_err_log = crate::util::accept_backoff::LogRateLimiter::new();
    loop {
        tokio::select! {
            result = listener.accept() => {
                let (stream, remote_addr) = match result {
                    Ok(conn) => conn,
                    Err(e) => {
                        // Bound the log rate independently of the backoff (an
                        // abort/reset flood is not backed off): emit the first
                        // error, then one summary per second with the count.
                        if let Some(suppressed) =
                            accept_err_log.on_event(crate::socket_opts::monotonic_now_ms())
                        {
                            warn!(
                                proxy_id = %state.proxy_id,
                                accept_loop = accept_loop_id,
                                suppressed,
                                "TCP accept error: {}",
                                e
                            );
                        }
                        if let Some(delay) = accept_backoff.on_error(e.kind()) {
                            tokio::time::sleep(delay).await;
                        }
                        continue;
                    }
                };
                accept_backoff.on_success();
                // Fold the accepted peer to one canonical principal at the
                // ingress boundary (GHSA-vjwj-657f-5w9g). A dual-stack listener
                // reports an IPv4 client as `::ffff:a.b.c.d`; every downstream
                // consumer of this address — stream identity, PROXY-protocol
                // trust check, consistent-hash LB key, node-waypoint scope, and
                // the connection log lines — must agree on one representation.
                // Safe to rewrite here because the stream is already accepted:
                // nothing on this path dials or sends to `remote_addr`.
                let remote_addr = crate::util::client_identity::canonical_socket_addr(remote_addr);

                // Reject new connections under critical overload (same as HTTP proxy).
                if state.overload.reject_new_connections.load(Ordering::Relaxed) {
                    drop(stream); // TCP RST
                    continue;
                }

                // Stale-configuration admission fence (issue #3726). A data
                // plane whose applied CP snapshot aged past
                // FERRUM_DP_CONFIG_MAX_STALE_SECONDS with no CP connected can no
                // longer be told that this listener or its policy was revoked,
                // so new connections fail closed while already-accepted ones
                // keep draining. One relaxed load; constant `false` elsewhere.
                if crate::dp_config_freshness::new_traffic_blocked() {
                    drop(stream); // TCP RST
                    continue;
                }

                state.metrics.total_connections.fetch_add(1, Ordering::Relaxed);

                let port = state.port;
                let proxy_id = state.proxy_id.clone();
                let proxy_namespace = state.proxy_namespace.clone();
                let dns_cache = state.dns_cache.clone();
                let request_epoch = state.request_epoch.clone();
                let health_checker = state.health_checker.clone();
                // Snapshot the live frontend TLS slot once per accept so the
                // handshake uses whatever rustls::ServerConfig is current at
                // this instant. Mesh PeerAuthentication live reload swaps this
                // slot under us; in-flight handshakes complete with the
                // snapshot they got.
                let frontend_tls_slot = state.frontend_tls_slot.clone();
                let metrics = state.metrics.clone();
                let backend_tls = state.backend_tls_cache.clone();
                let cb_cache = state.circuit_breaker_cache.clone();
                let sni_proxy_ids = state.sni_proxy_ids.clone();
                let adaptive_buf = state.adaptive_buffer.clone();
                let overload_for_conn = state.overload.clone();
                let global_tcp_idle_timeout = state.global_tcp_idle_timeout;
                let tcp_half_close_max_wait_seconds = state.tcp_half_close_max_wait_seconds;
                let frontend_tls_handshake_timeout_seconds =
                    state.frontend_tls_handshake_timeout_seconds;
                let tcp_fastopen_enabled = state.tcp_fastopen_enabled;
                let ktls_enabled = state.ktls_enabled;
                let io_uring_splice_enabled = state.io_uring_splice_enabled;
                let record_mesh_mtls_metric = state.record_mesh_mtls_metric;
                let stream_sni_plaintext_fallback = state.stream_sni_plaintext_fallback;
                let mesh_outbound_enforcement = state.mesh_outbound_enforcement.clone();
                // `Some` only in NodeWaypoint topology; used below to resolve
                // this connection's source pod identity for per-pod policy
                // scoping. Cheap `Option<Arc>` clone per accept; `None`
                // everywhere else short-circuits with zero syscalls.
                let node_waypoint_identity_resolver =
                    state.node_waypoint_identity_resolver.clone();
                let node_waypoint_identity_warn_limiter =
                    state.node_waypoint_identity_warn_limiter.clone();
                let stream_gateway_ref = state.stream_gateway_ref.clone();
                let trusted_proxies = state.trusted_proxies.clone();

                // Acquire active-connection and graceful-drain guards BEFORE
                // dispatching to a relay shard so a queued socket is never
                // invisible to graceful drain's zero-connection check. Every
                // early exit (detach failure, re-registration failure, task
                // cancel, or normal close) releases both guards via RAII.
                let active_metric_guard = TcpActiveConnectionGuard::new(metrics.clone());
                let conn_guard = crate::overload::ConnectionGuard::new(&overload_for_conn);

                // Hand off accepted TCP connections round-robin to per-core
                // `current_thread` relay shards when initialized so each
                // connection runs its TLS handshake, backend dial, and copy
                // loop on one thread-local reactor without work-stealing or
                // cross-core cache migration.
                enum AcceptedTcpStream {
                    Tokio(TcpStream),
                    Std(std::net::TcpStream),
                }
                let (shard_handle, accepted_stream) =
                    if let Some(handle) = crate::proxy::relay_shards::next_handle() {
                        match stream.into_std() {
                            Ok(std_stream) => (Some(handle), AcceptedTcpStream::Std(std_stream)),
                            Err(e) => {
                                warn!(
                                    proxy_id = %state.proxy_id,
                                    "Failed to detach accepted TCP stream for relay shard handoff: {}",
                                    e
                                );
                                continue;
                            }
                        }
                    } else {
                        (None, AcceptedTcpStream::Tokio(stream))
                    };

                let conn_future = async move {
                    let _active_metric_guard = active_metric_guard;
                    let _conn_guard = conn_guard;
                    let mut stream = match accepted_stream {
                        AcceptedTcpStream::Tokio(stream) => stream,
                        AcceptedTcpStream::Std(std_stream) => match TcpStream::from_std(std_stream)
                        {
                            Ok(stream) => stream,
                            Err(e) => {
                                warn!(
                                    proxy_id = %proxy_id,
                                    "Failed to re-register accepted TCP stream on relay shard: {}",
                                    e
                                );
                                return;
                            }
                        },
                    };

                    let connected_at = Instant::now();
                    let connected_wall_at = crate::time_compat::UtcTimestamp::now();
                    // Single TCP client-identity boundary: a dual-stack listener
                    // reports an IPv4 peer as `::ffff:a.b.c.d`, and both this value and
                    // any PROXY-protocol-forwarded source below are folded before the
                    // stream plugin chain keys on them (GHSA-vjwj-657f-5w9g).
                    let direct_client_ip =
                        crate::util::client_identity::canonical_ip_string(remote_addr.ip());

                    // Inbound PROXY protocol (v1 text / v2 binary) — opt-in per proxy.
                    // When `stream_proxy_protocol: true` is set on the Proxy config, every
                    // connection must begin with a PROXY header. The forwarded source address
                    // is honoured only when the socket peer belongs to FERRUM_TRUSTED_PROXIES.
                    // Connections from untrusted peers, or with an invalid/absent header, are
                    // closed immediately (fail closed). This mirrors the HTTP-path semantics
                    // of `direct_client_ip` (socket peer) vs `client_ip` (XFF-resolved).
                    // Load one request epoch for this accepted connection and reuse it for
                    // PROXY parsing, SNI/routing, and stream setup. A live reload that toggles
                    // `stream_proxy_protocol` must not let one connection decide header
                    // consumption from one snapshot and route with another.
                    // Own the connection's `Arc<RequestEpoch>` directly in a
                    // `DropArcOnMainRuntime` guard declared before any local
                    // plugin clones so it drops last and atomically offloads
                    // retired-epoch destruction via `Arc::into_inner` onto the
                    // `MultiThread` main runtime (zero wakeups in steady state).
                    let epoch = crate::proxy::relay_shards::DropArcOnMainRuntime::new(
                        request_epoch.load(),
                    );
                    let proxy_protocol_enabled = epoch
                        .proxy_by_namespaced_id(proxy_namespace.as_ref(), proxy_id.as_ref())
                        .and_then(|p| p.stream_proxy_protocol)
                        .unwrap_or(false);

                    // `client_ip` will be overwritten if PROXY protocol supplies a forwarded addr.
                    // `client_port` tracks the matching TCP port (forwarded src port, or peer).
                    let (client_ip, client_port, forwarded_dst) = if proxy_protocol_enabled {
                        let peer_addr = remote_addr;
                        let peer_ip = peer_addr.ip();
                        // Only honor the PROXY header when the LB's IP is in FERRUM_TRUSTED_PROXIES.
                        if !trusted_proxies.contains(&peer_ip) {
                            crate::proxy::proxy_protocol::warn_untrusted_proxy_peer(
                                &peer_addr,
                                &proxy_id,
                            );
                            return; // close connection immediately
                        }
                        // Parse the PROXY header from the raw TcpStream. The header precedes
                        // the TLS ClientHello so we read it before any TLS handshake. The
                        // TcpStream reader peeks the v1 line and consumes exactly the header.
                        match crate::proxy::proxy_protocol::read_proxy_header_accepting_tcp(
                            &mut stream,
                            None, // use default 5s safety timeout
                            crate::proxy::proxy_protocol::AcceptedProxyVersions::Any,
                        )
                        .await
                        {
                            Ok(result) => {
                                let (forwarded_port, forwarded_destination) = match &result {
                                    crate::proxy::proxy_protocol::ProxyProtocolResult::Forwarded {
                                        src,
                                        dst,
                                    } => (
                                        src.port(),
                                        Some(crate::util::client_identity::canonical_socket_addr(
                                            *dst,
                                        )),
                                    ),
                                    crate::proxy::proxy_protocol::ProxyProtocolResult::NoAddress => {
                                        (peer_addr.port(), None)
                                    }
                                };
                                let (resolved, _direct) =
                                    crate::proxy::proxy_protocol::apply_proxy_result(
                                        result, &peer_addr,
                                    );
                                (resolved, forwarded_port, forwarded_destination)
                            }
                            Err(e) => {
                                crate::proxy::proxy_protocol::warn_invalid_proxy_header(
                                    &peer_addr,
                                    &proxy_id,
                                    &e,
                                );
                                return; // close connection immediately
                            }
                        }
                    } else {
                        (direct_client_ip.clone(), remote_addr.port(), None)
                    };

                    // Per-source-IP admission bound (issue #4544). Keyed on the
                    // EFFECTIVE client IP: the forwarded source when a trusted
                    // inbound PROXY-protocol header was accepted just above,
                    // the canonicalized socket peer otherwise — so a trusted L4
                    // balancer is not collapsed into one source.
                    //
                    // Placed here, before `handle_tcp_connection`, so a refused
                    // connection reaches NO frontend TLS handshake, NO
                    // `on_stream_connect` plugin chain, and NO backend dial.
                    // That is the gap the opt-in `tcp_connection_throttle`
                    // plugin cannot close: its `on_stream_connect` hook runs
                    // AFTER the handshake on `tcp_tls` proxies, so it can never
                    // bound concurrent pre-handshake state from one source.
                    //
                    // The guard is held for the whole connection task, so every
                    // close path (relay exit, handshake failure, cancellation,
                    // panic) releases the slot.
                    let _per_ip_guard = match metrics.per_ip_admission.try_acquire(&client_ip) {
                        Ok(guard) => guard,
                        Err(crate::proxy::PerIpLimitExceeded) => {
                            record_tcp_per_ip_rejection(&metrics, &proxy_id, port);
                            drop(stream); // TCP RST/FIN before any handshake byte
                            return;
                        }
                    };

                    // Node-waypoint per-pod policy scoping (parity with the
                    // HTTP/HBONE admit path in `src/proxy/mod.rs`). When this
                    // listener carries a `NodeWaypointIdentityResolver`
                    // (NodeWaypoint topology only), resolve the accepted
                    // connection's `SO_COOKIE` to its source pod identity, then
                    // look up that pod's `PolicyScopeCache`. The resolved scope
                    // and SPIFFE principal are stamped onto the
                    // `StreamConnectionContext` below so `mesh_authz` enforces
                    // namespace/selector-scoped policies for the correct source
                    // pod instead of treating every stream as mesh-wide. See
                    // [`resolve_node_waypoint_stream_identity`] for the fail-closed
                    // semantics.
                    let (
                        node_waypoint_policy_scope,
                        node_waypoint_peer_spiffe_id,
                        node_waypoint_orig_dst,
                        node_waypoint_capture_identity_error,
                    ) =
                        resolve_node_waypoint_stream_identity(
                            node_waypoint_identity_resolver.as_deref(),
                            &stream,
                            &proxy_id,
                            &client_ip,
                            &node_waypoint_identity_warn_limiter,
                        );
                    // A captured pod (an eBPF capture record exists) whose
                    // identity the live slice does not vouch — withdrawn,
                    // conflicted, unauthorized, or not yet enrolled — is
                    // refused here, exactly as the HTTP/HBONE accept path
                    // refuses it (issue #6800). Falling through to mesh-wide-only
                    // evaluation would let a source drop out of scoped policy
                    // that applied to it while enrolled, including policy that
                    // left the capture inventory together with the source.
                    // Traffic with no capture record keeps the fallback below.
                    if let Some(error) = node_waypoint_capture_identity_error {
                        super::record_node_waypoint_identity_drop(&overload_for_conn, &error);
                        drop(stream);
                        return;
                    }
                    let base_proxy =
                        epoch.proxy_by_namespaced_id(proxy_namespace.as_ref(), proxy_id.as_ref());
                    let consumer_index =
                        Arc::new(ConsumerIndex::from_inner(Arc::clone(&epoch.consumer_index)));

                    // Build stream context — plugins run inside handle_tcp_connection
                    // (after TLS handshake for TLS proxies, so client cert is available).
                    let mut stream_ctx = StreamConnectionContext::new(
                        client_ip.clone(),
                        // `direct_client_ip` is the canonicalized socket peer. When PROXY
                        // protocol is active `client_ip` may differ (forwarded source IP).
                        direct_client_ip.clone(),
                        proxy_id.to_string(),
                        base_proxy.and_then(|p| p.name.clone()),
                        port,
                        base_proxy
                            .map(|p| p.effective_scheme())
                            .unwrap_or(BackendScheme::Tcp),
                        consumer_index,
                    );
                    // Authoritative owning namespace for this connection. SNI
                    // resolution on a shared passthrough port may replace both
                    // `proxy_id` and this field with the matched candidate's
                    // identity; the disconnect path below reads it back so
                    // plugin/lifecycle lookups stay on the right tenant.
                    stream_ctx.proxy_namespace = proxy_namespace.to_string();
                    stream_ctx.client_port = client_port;
                    stream_ctx.proxy_lifecycle_generation = base_proxy.and_then(|p| {
                        epoch
                            .plugin_cache
                            .proxy_lifecycle_generation(&p.namespace, &p.id)
                    });
                    // Keep trusted original-destination routing evidence
                    // separate from the connection-local fact mesh authz needs.
                    // A direct listener's bind address is authoritative for
                    // Istio `destination.ip`, but it must never satisfy a
                    // VirtualService `destinationSubnets` predicate whose
                    // contract requires capture/PROXY original-destination
                    // evidence.
                    let trusted_original_destination = forwarded_dst
                        .or(node_waypoint_orig_dst)
                        .or_else(|| crate::socket_opts::original_dst(&stream))
                        .map(crate::util::client_identity::canonical_socket_addr);
                    let connection_destination = trusted_original_destination
                        .or_else(|| stream.local_addr().ok())
                        .map(crate::util::client_identity::canonical_socket_addr);
                    stream_ctx.destination_ip =
                        trusted_original_destination.map(|addr| addr.ip());
                    stream_ctx.destination_port =
                        trusted_original_destination.map(|addr| addr.port());
                    stream_ctx.connection_destination_ip =
                        connection_destination.map(|addr| addr.ip());
                    stream_ctx.connection_destination_port =
                        connection_destination.map(|addr| addr.port());
                    // Gateway binding is process/listener configuration — never
                    // inferred from wire data. EnvConfig supplies `mesh` only
                    // for mesh Sidecar topology; every other default is no
                    // binding, and operators may set an explicit canonical ref.
                    stream_ctx.trusted_gateway_ref = stream_gateway_ref.clone();
                    // Populated above from the node-waypoint resolver in
                    // NodeWaypoint topology so `mesh_authz` enforces
                    // namespace/selector-scoped policies per source pod
                    // (parity with the HTTP/HBONE path). `None` for every
                    // other topology and non-mesh TCP proxies, and when the
                    // connection's source pod identity cannot be resolved
                    // (mesh-wide-only fallback + `mesh_authz.scope_missing`).
                    stream_ctx.node_waypoint_policy_scope = node_waypoint_policy_scope;
                    // In node-waypoint topology the resolved pod SPIFFE ID is
                    // the authenticated source principal for this connection
                    // (mirrors `RequestContext.peer_spiffe_id` on the HTTP
                    // path). Stamp it into stream metadata so `mesh_authz`'s
                    // stream path consumes the pod identity for
                    // source-principal-matched policies. Only stamped when the
                    // resolver produced an identity; otherwise the stream keeps
                    // whatever a stream auth plugin establishes.
                    if let Some(peer_spiffe_id) = node_waypoint_peer_spiffe_id {
                        stream_ctx.insert_metadata("peer_spiffe_id".to_string(), peer_spiffe_id);
                    }

                    // `ArcSwap::load()` returns a `Guard` over `Arc<Option<Arc<...>>>`;
                    // pull the inner `Option<Arc<...>>` so the borrow is decoupled from
                    // the guard before the async await suspension.
                    let frontend_tls = frontend_tls_slot.load().as_ref().clone();
                    let mesh_enforcement_snapshot =
                        mesh_outbound_enforcement.load_full().as_ref().clone();
                    let result = handle_tcp_connection(
                        stream,
                        remote_addr,
                        &proxy_id,
                        &proxy_namespace,
                        &epoch,
                        &health_checker,
                        &dns_cache,
                        frontend_tls.as_ref(),
                        backend_tls.as_deref(),
                        global_tcp_idle_timeout,
                        tcp_half_close_max_wait_seconds,
                        frontend_tls_handshake_timeout_seconds,
                        &cb_cache,
                        &mut stream_ctx,
                        sni_proxy_ids.as_deref(),
                        &adaptive_buf,
                        tcp_fastopen_enabled,
                        ktls_enabled,
                        io_uring_splice_enabled,
                        record_mesh_mtls_metric,
                        stream_sni_plaintext_fallback,
                        &overload_for_conn,
                        metrics.as_ref(),
                        mesh_enforcement_snapshot.as_ref(),
                    )
                    .await;
                    // The transport has ended. Release admission capacity before
                    // awaiting disconnect observers, which may perform network I/O.
                    stream_ctx.release_admission_permits();

                    let final_proxy_id = stream_ctx.proxy_id.clone();
                    // Keep disconnect hooks/logging on the same epoch that
                    // admitted the connection. Long-lived TCP streams can span
                    // config reloads; using the connection epoch preserves a
                    // consistent view of SNI-selected proxy metadata and
                    // stream plugins for the full connection lifetime.
                    // `stream_ctx.proxy_namespace` is the exact namespace this
                    // connection was admitted under (listener identity, or the
                    // SNI-matched candidate's namespace). Never re-derive it by
                    // scanning: a same-ID proxy in another namespace would be
                    // indistinguishable.
                    let final_proxy_namespace = stream_ctx.proxy_namespace.clone();
                    let final_proxy =
                        epoch.proxy_by_namespaced_id(&final_proxy_namespace, &final_proxy_id);
                    let plugins = epoch.plugin_cache.plugins_for_protocol(
                        &final_proxy_namespace,
                        &final_proxy_id,
                        ProxyProtocol::Tcp,
                    );
                    let proxy_name = stream_ctx.proxy_name.clone();
                    let backend_scheme = final_proxy
                        .map(|p| p.effective_scheme())
                        .unwrap_or(stream_ctx.backend_scheme);
                    let (
                        bytes_in,
                        bytes_out,
                        conn_error,
                        error_class,
                        disconnect_direction,
                        disconnect_cause,
                    ) = match &result.outcome {
                        Ok(s) => {
                            metrics.bytes_in.fetch_add(s.bytes_in, Ordering::Relaxed);
                            metrics.bytes_out.fetch_add(s.bytes_out, Ordering::Relaxed);
                            if s.splice_used {
                                metrics.splice_bytes_transferred.fetch_add(
                                    s.bytes_in.saturating_add(s.bytes_out),
                                    Ordering::Relaxed,
                                );
                            }
                            debug!(
                                proxy_id = %proxy_id,
                                client = %client_ip,
                                bytes_in = s.bytes_in,
                                bytes_out = s.bytes_out,
                                splice = s.splice_used,
                                duration_ms = s.duration.as_millis() as u64,
                                "TCP connection completed"
                            );
                            // Bidirectional copy finished. If `first_failure` is
                            // set, one half errored before both halves observed
                            // a clean EOF — surface the real direction & class.
                            // Otherwise both halves hit EOF cleanly (graceful).
                            //
                            // Combine direction + IO side to pick the correct
                            // DisconnectCause: a `ClientToBackend` half that
                            // errored on its *write* end means the backend
                            // socket failed, not the client — so cause is
                            // BackendError, not RecvError. See
                            // `disconnect_cause_for_failure` for the full table.
                            //
                            // The typed relay ending decides the cause and the
                            // class (#7030), so an authorization-lifetime end
                            // reads as the client-side decision it is, not as
                            // an idle timeout.
                            match &s.first_failure {
                                Some((dir, _class, _side, message)) => {
                                    let end_reason =
                                        RelayEndReason::from_first_failure(s.first_failure.as_ref());
                                    (
                                        s.bytes_in,
                                        s.bytes_out,
                                        Some(message.clone()),
                                        end_reason.error_class(),
                                        Some(*dir),
                                        Some(end_reason.disconnect_cause()),
                                    )
                                }
                                None => (
                                    s.bytes_in,
                                    s.bytes_out,
                                    None,
                                    None,
                                    None,
                                    Some(crate::plugins::DisconnectCause::GracefulShutdown),
                                ),
                            }
                        }
                        Err(e) => {
                            debug!(
                                proxy_id = %proxy_id,
                                client = %client_ip,
                                error = %e,
                                "TCP connection error"
                            );
                            let error_message = e.to_string();
                            let err_class = classify_stream_setup_error(e);
                            // Pre-copy error (DNS, connect, plugin reject, TLS
                            // handshake). No bytes flowed, so the SETUP-phase
                            // classifier is used: the phase is call-site
                            // knowledge, never inferred from the error value
                            // (issue #4536). The typed
                            // `StreamSetupError` (when present in the chain)
                            // resolves which side failed without inspecting
                            // the message string. Direction is derived from
                            // the same typed kind so cause/direction stay in
                            // lockstep across protocols.
                            let cause = pre_copy_disconnect_cause(e, &err_class);
                            let direction = pre_copy_disconnect_direction(e, &err_class);
                            (
                                0,
                                0,
                                Some(error_message),
                                Some(err_class),
                                Some(direction),
                                Some(cause),
                            )
                        }
                    };

                    if !plugins.is_empty() || error_class.is_some() {
                        // No await separates the end of the relay from here, so
                        // the elapsed time is still the connection lifetime.
                        let clocks = stream_disconnect_clocks(
                            connected_at,
                            connected_wall_at,
                            crate::time_compat::UtcTimestamp::now(),
                        );
                        let (consumer_username, principal_origin) = if !plugins.is_empty() {
                            stream_ctx.summary_identity()
                        } else {
                            (None, None)
                        };
                        let summary = StreamTransactionSummary {
                            namespace: final_proxy_namespace,
                            proxy_id: final_proxy_id,
                            proxy_lifecycle_generation: stream_ctx.proxy_lifecycle_generation,
                            // Carry the connect-time execution-trigger outcomes so
                            // a skipped instance stays skipped at disconnect.
                            plugin_trigger_decisions: stream_ctx.plugin_trigger_decisions(),
                            proxy_name,
                            client_ip,
                            consumer_username,
                            principal_origin,
                            auth_method: stream_ctx.auth_method,
                            backend_target: result.backend.backend_target,
                            backend_resolved_ip: result.backend.backend_resolved_ip,
                            protocol: backend_scheme.to_string(),
                            listen_port: port,
                            duration_ms: clocks.duration_ms,
                            bytes_sent: bytes_in,
                            bytes_received: bytes_out,
                            connection_error: conn_error,
                            error_class,
                            disconnect_direction,
                            disconnect_cause,
                            timestamp_connected: clocks.timestamp_connected,
                            timestamp_disconnected: clocks.timestamp_disconnected,
                            // TCP TLS termination and TLS passthrough both stash
                            // ClientHello/handshake SNI on stream_ctx; keep it on
                            // the disconnect summary for logging-sink parity with
                            // DTLS termination and UDP/DTLS passthrough (#2531).
                            sni_hostname: stream_ctx.sni_hostname.clone(),
                            metadata: if !plugins.is_empty() {
                                stream_ctx.take_metadata()
                            } else {
                                Default::default()
                            },
                        };
                        crate::runtime_metrics::global_ref().record_stream_transaction(&summary);
                        if summary.error_class == Some(crate::retry::ErrorClass::ConnectionReset)
                            && let Some(direction) = summary.disconnect_direction
                        {
                            crate::runtime_metrics::global_ref()
                                .record_tcp_rst(&summary.proxy_id, direction);
                        }

                        // Run on_stream_disconnect plugins (logging, metrics, etc.)
                        if !plugins.is_empty() {
                            for plugin in plugins.iter() {
                                plugin.on_stream_disconnect(&summary).await;
                            }
                        }
                    }
                };
                if let Some(handle) = shard_handle {
                    handle.spawn(conn_future);
                } else {
                    tokio::spawn(conn_future);
                }
            }
            _ = shutdown_rx.changed() => {
                info!(
                    proxy_id = %state.proxy_id,
                    accept_loop = accept_loop_id,
                    "TCP proxy listener shutting down on port {}",
                    state.port
                );
                return Ok(());
            }
            _ = async {
                match global_shutdown_rx.as_mut() {
                    Some(rx) => { let _ = rx.changed().await; }
                    None => std::future::pending::<()>().await,
                }
            } => {
                info!(
                    proxy_id = %state.proxy_id,
                    accept_loop = accept_loop_id,
                    "TCP proxy listener shutting down on port {} (global SIGTERM)",
                    state.port
                );
                return Ok(());
            }
        }
    }
}

/// Lightweight snapshot of the proxy fields needed per TCP connection.
/// Avoids cloning the entire `Proxy` struct on every accepted connection.
/// Per-connection dial state. Proxy-owned policy (retry, DNS override,
/// upstream/subset, port overrides) is borrowed from the pinned epoch's
/// `Proxy` rather than cloned per accepted connection (issue #7167).
struct TcpConnParams<'p> {
    backend_host: String,
    backend_port: u16,
    backend_policy_port: u16,
    backend_scheme: BackendScheme,
    dns_override: Option<&'p str>,
    dns_cache_ttl_seconds: Option<u64>,
    backend_read_timeout_ms: u64,
    backend_write_timeout_ms: u64,
    /// Hard cap on Phase 2 (half-close drain). Applies even when the session
    /// idle timeout is disabled, preventing a stalled peer from wedging the
    /// drain future forever. `0` disables the cap.
    tcp_half_close_max_wait_seconds: u64,
    /// Retry config for connection-phase retries (before data transfer).
    retry: Option<&'p crate::config::types::RetryConfig>,
    /// Upstream ID for load-balanced target selection on retry.
    upstream_id: Option<&'p str>,
    /// Optional upstream subset for DestinationRule-style retry target selection.
    upstream_subset: Option<&'p str>,
    /// Stable per-flow key used for initial LB selection. Retries reuse this
    /// key while excluding the failed target so consistent-hash failover stays
    /// distributed by client flow instead of by failed backend hostname.
    lb_hash_key: String,
    /// When true, forward encrypted client bytes directly without TLS termination.
    passthrough: bool,
    /// Whether TCP Fast Open is enabled (gated on `FERRUM_TCP_FASTOPEN_ENABLED`).
    tcp_fastopen_enabled: bool,
    /// Flattened per-port dispatch overrides used by retry attempts.
    dispatch_port_overrides:
        Option<&'p std::collections::HashMap<u16, crate::config::types::ResolvedPortOverride>>,
    /// Per-port LB selection lane engaged for the initial target selection
    /// (single-port upstream with an effective override). Connection-phase
    /// retries must rotate inside the same lane so a per-port algorithm /
    /// locality policy is not escaped by `retry_on_connect_failure`.
    lb_port_lane: Option<u16>,
    /// Per-port health scope used for initial selection and connection-phase
    /// retries. This is independent from `lb_port_lane`: a passive-health-only
    /// port override must scope ejection caps without changing LB lane selection.
    health_port_scope: Option<u16>,
    /// When `Some(V2)`, prepend a PROXY protocol v2 header on the backend
    /// TCP socket immediately after connect (before TLS handshake / relay).
    backend_proxy_protocol: Option<crate::config::types::BackendProxyProtocol>,
}

/// Connection-owned circuit breaker config, target key, and probe slot.
/// The guard releases an unsettled probe if setup or relay is cancelled.
struct TcpConnCbInfo<'p> {
    namespace: String,
    cb_config: Option<&'p crate::config::types::CircuitBreakerConfig>,
    cb_target_key: Option<String>,
    cb_probe: HalfOpenProbeGuard,
}

/// Backend target info resolved during connection setup, available for logging
/// regardless of whether the connection succeeded or failed.
struct TcpBackendInfo {
    /// The backend target hostname:port (e.g., "db-host:5432").
    backend_target: String,
    /// The DNS-resolved IP address, if resolution succeeded.
    backend_resolved_ip: Option<String>,
}

thread_local! {
    /// Per-thread scratch buffer for formatting `host:port` strings on the
    /// TCP connection hot path. Reused across every accepted connection and
    /// every retry attempt so the `host:port` formatting cost on the
    /// per-connection path is a single allocation (the final `clone()` into
    /// the owned `String` slot on `TcpBackendInfo`) rather than two
    /// short-lived `format!()` allocations.
    ///
    /// `backend_target` must remain an owned `String` because it eventually
    /// moves into `StreamTransactionSummary.backend_target: String` which
    /// crosses an `.await` (logger dispatch) and is serialized into JSON
    /// log sinks — so we still hand the caller an owned value, but build it
    /// off a reused buffer instead of paying a fresh `format!()` allocation
    /// every time. Mirrors the zero-allocation pool-key pattern in
    /// `http2_pool.rs`.
    static BACKEND_TARGET_BUF: RefCell<String> = RefCell::new(String::with_capacity(64));
}

/// Format `host:port` into the thread-local scratch buffer and return a freshly
/// owned `String`. Reuses the buffer's capacity across calls on the same
/// tokio worker thread so the per-connection formatting cost is a single
/// owned-`String` allocation instead of two (one for the `format!()` macro's
/// internal buffer, one for the owned result).
fn format_backend_target(host: &str, port: u16) -> String {
    use std::fmt::Write;
    BACKEND_TARGET_BUF.with(|cell| {
        let mut buf = cell.borrow_mut();
        buf.clear();
        // Writing into a `String` cannot fail — `fmt::Error` for `String`
        // requires the formatter itself to error, which `Display` for
        // `&str` / `u16` never does.
        let _ = write!(buf, "{}:{}", host, port);
        buf.clone()
    })
}

#[cfg(test)]
mod backend_target_format_tests {
    use super::{BACKEND_TARGET_BUF, format_backend_target};

    #[test]
    fn formats_host_port_pair_byte_for_byte_like_format_macro() {
        assert_eq!(format_backend_target("db-host", 5432), "db-host:5432");
        assert_eq!(format_backend_target("10.0.0.1", 80), "10.0.0.1:80");
        // IPv6 literals flow through as-is — callers are responsible for
        // bracketing if the consumer requires URL-style framing.
        assert_eq!(
            format_backend_target("[::1]", 443),
            format!("{}:{}", "[::1]", 443)
        );
    }

    #[test]
    fn reuses_thread_local_buffer_capacity_across_calls() {
        // First call grows the buffer to whatever the formatted length needs.
        let _ = format_backend_target("backend-with-a-fairly-long-hostname.example", 65535);
        let capacity_after_first = BACKEND_TARGET_BUF.with(|cell| cell.borrow().capacity());

        // Second call with a shorter target should reuse — never shrink —
        // the existing capacity. We only assert non-shrinkage, since
        // `String::clear()` is allowed to keep capacity but `String::clone()`
        // returns a freshly sized allocation regardless.
        let _ = format_backend_target("h", 1);
        let capacity_after_second = BACKEND_TARGET_BUF.with(|cell| cell.borrow().capacity());

        assert!(
            capacity_after_second >= capacity_after_first,
            "thread-local buffer must reuse capacity across calls \
             (before={capacity_after_first}, after={capacity_after_second})"
        );
    }
}

/// Result of a TCP connection: backend info (always present) plus the outcome.
struct TcpConnectionResult {
    backend: TcpBackendInfo,
    outcome: Result<TcpConnectionSuccess, anyhow::Error>,
}

struct TcpConnectionSuccess {
    bytes_in: u64,
    bytes_out: u64,
    duration: Duration,
    /// Whether splice(2) was used for this connection (Linux plaintext paths only).
    splice_used: bool,
    /// `Some((direction, class, side, message))` when the bidirectional copy
    /// errored before both halves observed a clean EOF. `None` indicates a
    /// graceful shutdown. `side` (when `Some`) tells the caller whether the
    /// failing half errored on its read or write end. `message` is the
    /// original I/O error text preserved for `connection_error` diagnostics.
    first_failure: Option<StreamFirstFailure>,
}

/// Handle a single TCP connection: TLS termination → backend resolution → bidirectional copy.
///
/// Always returns a `TcpConnectionResult` containing backend target info (for logging)
/// and the connection outcome. Backend info is populated as soon as the target is known,
/// so even failed connections log which backend was attempted.
#[allow(clippy::too_many_arguments, unused_variables)]
async fn handle_tcp_connection(
    client_stream: TcpStream,
    remote_addr: SocketAddr,
    proxy_id: &str,
    // Namespace owning the listener's `proxy_id`. Replaced per connection when
    // SNI resolves a different namespace-qualified candidate.
    proxy_namespace: &str,
    epoch: &RequestEpoch,
    health_checker: &HealthChecker,
    dns_cache: &DnsCache,
    frontend_tls_config: Option<&Arc<rustls::ServerConfig>>,
    cached_backend_tls: Option<&CachedBackendTlsConfig>,
    global_tcp_idle_timeout: u64,
    tcp_half_close_max_wait_seconds: u64,
    frontend_tls_handshake_timeout_seconds: u64,
    circuit_breaker_cache: &CircuitBreakerCache,
    stream_ctx: &mut StreamConnectionContext,
    sni_proxy_ids: Option<&[NamespacedResourceId]>,
    adaptive_buffer: &crate::adaptive_buffer::AdaptiveBufferTracker,
    tcp_fastopen: bool,
    ktls_enabled: bool,
    io_uring_splice_enabled: bool,
    record_mesh_mtls_metric: bool,
    stream_sni_plaintext_fallback: bool,
    overload: &crate::overload::OverloadState,
    metrics: &TcpProxyMetrics,
    mesh_outbound_enforcement: Option<&Arc<MeshOutboundEnforcement>>,
) -> TcpConnectionResult {
    let start = Instant::now();
    if let Err(e) = client_stream.set_nodelay(true) {
        warn!(
            proxy_id = %proxy_id,
            client = %remote_addr,
            "Failed to set TCP_NODELAY on accepted TCP stream: {}",
            e
        );
    }

    // Run the core connection logic, tracking backend info for logging.
    // We use a helper closure so that `?` returns from the closure, not the
    // outer function — allowing us to always populate backend info in the result.
    let mut backend_info = TcpBackendInfo {
        backend_target: String::new(),
        backend_resolved_ip: None,
    };

    let outcome = handle_tcp_connection_inner(
        client_stream,
        remote_addr,
        proxy_id,
        proxy_namespace,
        epoch,
        health_checker,
        dns_cache,
        frontend_tls_config,
        cached_backend_tls,
        global_tcp_idle_timeout,
        tcp_half_close_max_wait_seconds,
        frontend_tls_handshake_timeout_seconds,
        circuit_breaker_cache,
        start,
        &mut backend_info,
        stream_ctx,
        sni_proxy_ids,
        adaptive_buffer,
        tcp_fastopen,
        ktls_enabled,
        io_uring_splice_enabled,
        record_mesh_mtls_metric,
        stream_sni_plaintext_fallback,
        overload,
        metrics,
        mesh_outbound_enforcement,
    )
    .await;

    TcpConnectionResult {
        backend: backend_info,
        outcome,
    }
}

/// How one `on_stream_connect` hook ended, before trust is considered.
enum StreamConnectHookOutcome {
    /// The hook returned a verdict.
    Decided(PluginResult),
    /// The accepted TCP peer reset while the fault-injection hook was still
    /// delaying admission.
    PeerReset,
}

#[allow(clippy::too_many_arguments)] // log labels + the transport's trust fence
pub(crate) async fn run_tcp_stream_connect_plugins(
    plugins: &[Arc<dyn Plugin>],
    stream_ctx: &mut StreamConnectionContext,
    client_stream: &TcpStream,
    proxy_id: &str,
    client_ip: IpAddr,
    connection_label: &'static str,
    rejection_detail: &'static str,
    trust_fence: Option<StreamConnectTrustFence<'_>>,
) -> Result<(), anyhow::Error> {
    for plugin in plugins {
        // Withdrawal-first ordering, checked before the hook is even
        // constructed: a session the operator already retired never STARTS
        // another hook (issue #3857). Registration happens right after the
        // frontend handshake — before decrypted first-byte inspection and
        // before this chain — so without an interruptible chain a blocked or
        // slow hook kept a retired session alive and executing until it
        // returned.
        if let Some(fence) = trust_fence
            && fence.session.is_retired()
        {
            return Err(settle_stream_connect_trust_withdrawal(stream_ctx, fence));
        }
        // The hook (and, for `fault_injection`, its existing unbiased race
        // against a peer reset) is driven as ONE future so the outer race can
        // drop it whole. Dropping it mid-poll is what guarantees the retired
        // session executes no further hook body and reaches no backend work.
        //
        // The race's verdict is carried OUT of the `select!` rather than acted
        // on inside an arm: the hook future holds `stream_ctx`, and every
        // settlement below needs it back.
        let raced = {
            let hook = async {
                if plugin.name() == "fault_injection" {
                    tokio::select! {
                        result = plugin.on_stream_connect(stream_ctx) => {
                            StreamConnectHookOutcome::Decided(result)
                        }
                        () = wait_for_tcp_peer_reset(client_stream) => {
                            StreamConnectHookOutcome::PeerReset
                        }
                    }
                } else {
                    StreamConnectHookOutcome::Decided(plugin.on_stream_connect(stream_ctx).await)
                }
            };
            // `biased`: a withdrawal that becomes visible in the same poll as
            // the hook's completion is reported as the withdrawal, matching
            // every other paired observation on this path.
            tokio::select! {
                biased;
                fence = stream_connect_trust_retired(trust_fence) => Err(fence),
                outcome = hook => Ok(outcome),
            }
        };
        let outcome = match raced {
            Ok(outcome) => outcome,
            Err(fence) => {
                return Err(settle_stream_connect_trust_withdrawal(stream_ctx, fence));
            }
        };
        let result = match outcome {
            StreamConnectHookOutcome::Decided(result) => result,
            StreamConnectHookOutcome::PeerReset => {
                stream_ctx.release_admission_permits();
                // Last completed hooks left the metadata that the eventual
                // disconnect summary will carry; finalize the TCP lifecycle
                // under it before returning so opened/closed stay balanced.
                crate::plugins::mesh::prometheus_helpers::finalize_mesh_tcp_opened_stream(
                    stream_ctx,
                );
                return Err(StreamSetupError::new(
                    StreamSetupKind::ClientDisconnectedDuringAdmission,
                    connection_label,
                )
                .into());
            }
        };
        if let PluginResult::Reject { .. } = result {
            stream_ctx.release_admission_permits();
            debug!(
                proxy_id = %proxy_id,
                client = %client_ip,
                connection = connection_label,
                plugin = plugin.name(),
                "TCP stream connection rejected by plugin"
            );
            // Finalize after the rejecting hook (and every prior hook) ran,
            // before the caller emits the disconnect summary. Non-mesh streams
            // carry no mesh metadata and are a no-op here.
            crate::plugins::mesh::prometheus_helpers::finalize_mesh_tcp_opened_stream(stream_ctx);
            // Name the refusing plugin in the setup error, which becomes the
            // disconnect summary's `connection_error`, so a throttle refusal is
            // distinguishable from an ACL/WAF/policy one. The message is
            // formatted once either way, so naming the plugin adds no
            // allocation.
            return Err(StreamSetupError::new(
                StreamSetupKind::RejectedByPlugin,
                format_args!("{} {rejection_detail}", plugin.name()),
            )
            .into());
        }
    }
    // A withdrawal that landed as the last hook returned is settled here rather
    // than being handed on as an accepted admission: the lifecycle bookkeeping
    // is identical either way, and this is the last point at which the chain
    // still owns it.
    if let Some(fence) = trust_fence
        && fence.session.is_retired()
    {
        return Err(settle_stream_connect_trust_withdrawal(stream_ctx, fence));
    }
    // Full chain accepted: mesh identity/tag/disable metadata is final for the
    // passthrough, TCP/TLS, and plaintext TCP paths. Non-mesh streams carry no
    // mesh metadata and are a no-op here.
    crate::plugins::mesh::prometheus_helpers::finalize_mesh_tcp_opened_stream(stream_ctx);
    Ok(())
}

/// Wait until the accepted TCP peer resets or the socket reports a transport
/// error without consuming any application bytes. A read-half FIN is
/// deliberately not treated as cancellation: request/response protocols may
/// validly send their complete request and then half-close while continuing to
/// wait for the response.
pub(crate) async fn wait_for_tcp_peer_reset(client_stream: &TcpStream) {
    let mut retry_backoff = TcpFaultAdmissionRetryBackoff::new();
    loop {
        // Readiness may be spurious, and readiness polling itself may fail.
        // Neither is evidence that the peer disconnected: only a concrete
        // socket error cancels admission. A bounded increasing retry interval
        // prevents a persistent HUP/error readiness bit from spinning while
        // keeping reset cancellation within 50 ms and preserving cancel safety
        // in the surrounding `select!`.
        let readiness = client_stream.ready(tokio::io::Interest::ERROR).await;
        let socket_error = client_stream.take_error();
        if tcp_fault_admission_should_cancel(&readiness, &socket_error) {
            return;
        }
        tokio::time::sleep(retry_backoff.next_delay()).await;
    }
}

const TCP_FAULT_ADMISSION_RETRY_INITIAL_MS: u64 = 1;
const TCP_FAULT_ADMISSION_RETRY_MAX_MS: u64 = 50;

pub(crate) struct TcpFaultAdmissionRetryBackoff {
    next_ms: u64,
}

impl TcpFaultAdmissionRetryBackoff {
    pub(crate) fn new() -> Self {
        Self {
            next_ms: TCP_FAULT_ADMISSION_RETRY_INITIAL_MS,
        }
    }

    pub(crate) fn next_delay(&mut self) -> Duration {
        let delay = Duration::from_millis(self.next_ms);
        self.next_ms = (self.next_ms * 2).min(TCP_FAULT_ADMISSION_RETRY_MAX_MS);
        delay
    }
}

pub(crate) fn tcp_fault_admission_should_cancel(
    _readiness: &std::io::Result<tokio::io::Ready>,
    socket_error: &std::io::Result<Option<std::io::Error>>,
) -> bool {
    matches!(socket_error, Ok(Some(_)))
}

/// Maximum number of opening client bytes captured for stream first-bytes
/// inspection (e.g. the WAF). Bounds the hot-path capture buffer; inspecting
/// plugins scan up to this many bytes of the first TCP segment (plaintext or
/// passthrough) or the first decrypted application chunk (terminated TLS).
const STREAM_FIRST_BYTES_CAP: usize = 4096;

/// Poll interval for completing a short first-bytes peek. Only used on the cold
/// path where the opening TCP segment arrives fragmented (fewer bytes than an
/// inspecting plugin needs to classify the stream); a normal ClientHello fills
/// the buffer on the first peek and never sleeps. `peek()` is level-triggered —
/// the buffered bytes keep the socket readable, so re-awaiting it would spin —
/// hence a brief sleep between peeks, always bounded by the caller's deadline.
const STREAM_FIRST_BYTES_PEEK_RETRY_INTERVAL: Duration = Duration::from_millis(5);

/// Non-destructively peek up to [`STREAM_FIRST_BYTES_CAP`] bytes from a raw TCP
/// stream for first-bytes inspection. Peeking leaves the bytes in the socket
/// buffer, so the relay — including splice — still forwards them intact and the
/// fast path is preserved.
///
/// `min_len` is the smallest opening prefix an inspecting plugin needs to
/// classify the stream (e.g. the 6-byte TLS record + handshake-type prefix the
/// `tcp_require_tls` shape guard checks; see `Plugin::stream_first_bytes_min_len`).
/// A single `peek()` returns as soon as *any* bytes are buffered, which can be
/// fewer than `min_len` when the client's first TCP segment is fragmented — that
/// would make the guard misread a legitimately split ClientHello as a short
/// non-TLS chunk and reject it in enforce mode. So when a deadline is set we
/// keep peeking (the bytes stay in the socket buffer, untouched by the relay)
/// until at least `min_len` bytes are available, the buffer fills, the peer
/// closes, or the deadline expires. Without a deadline we take a single peek and
/// never loop, so a stalled peer cannot park the task waiting for a prefix that
/// never completes — failing closed on the short prefix is the caller's job.
///
/// Returns `None` when nothing was readable in time.
///
/// `pub(crate)` so the mesh raw-TCP inbound handler
/// (`mesh_tcp_inbound::handle_mesh_tcp_inbound`) can capture the same plaintext
/// prefix before running the global stream plugin chain.
pub(crate) async fn peek_tcp_first_bytes(
    stream: &TcpStream,
    timeout: Option<Duration>,
    min_len: usize,
) -> Option<bytes::Bytes> {
    let want = min_len.clamp(1, STREAM_FIRST_BYTES_CAP);
    let deadline = timeout.map(|d| tokio::time::Instant::now() + d);
    let mut buf = vec![0u8; STREAM_FIRST_BYTES_CAP];
    let mut have = 0usize;
    loop {
        let peek = stream.peek(&mut buf);
        let n = match deadline {
            // On deadline-elapsed or peek error, stop and use whatever prefix we
            // observed on an earlier iteration (still intact in `buf`/`have`).
            Some(dl) => match tokio::time::timeout_at(dl, peek).await {
                Ok(Ok(n)) => n,
                _ => break,
            },
            None => match peek.await {
                Ok(n) => n,
                Err(_) => break,
            },
        };
        if n == 0 {
            // EOF: peer closed the write half without sending (more) bytes.
            break;
        }
        have = n;
        if have >= want || have >= STREAM_FIRST_BYTES_CAP {
            break;
        }
        // Not enough yet. Only wait for more when a deadline bounds the wait;
        // otherwise return what we have rather than risk parking indefinitely.
        let Some(dl) = deadline else { break };
        let now = tokio::time::Instant::now();
        if now >= dl {
            break;
        }
        let wake = (now + STREAM_FIRST_BYTES_PEEK_RETRY_INTERVAL).min(dl);
        tokio::time::sleep_until(wake).await;
    }
    if have == 0 {
        return None;
    }
    buf.truncate(have);
    Some(bytes::Bytes::from(buf))
}

/// Read up to [`STREAM_FIRST_BYTES_CAP`] decrypted application bytes from a
/// TLS-terminated client stream for first-bytes inspection. Unlike the raw peek
/// this *consumes* the bytes from the TLS session, so the caller must forward the
/// returned prefix to the backend before relaying the remainder and must not use
/// kTLS splice for the connection. Returns an empty vec on timeout/EOF; the
/// caller leaves `first_bytes_kind = Some(DecryptedApp)` set so the stream WAF
/// treats the absent prefix as a missing capture and fails closed in `enforce`
/// mode when signatures are configured (see `Waf::on_stream_connect`) rather
/// than as an implicit fail-open "nothing to inspect".
async fn read_decrypted_first_bytes<S>(stream: &mut S, timeout: Option<Duration>) -> Vec<u8>
where
    S: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut buf = vec![0u8; STREAM_FIRST_BYTES_CAP];
    let read = stream.read(&mut buf);
    let n = match timeout {
        Some(d) => match tokio::time::timeout(d, read).await {
            Ok(Ok(n)) => n,
            _ => 0,
        },
        None => read.await.unwrap_or(0),
    };
    buf.truncate(n);
    buf
}

/// Whether this shared-port candidate makes its listener an opaque-TLS SNI
/// group rather than an L4 `stream_match` group.
///
/// An `__l4_{port}` group is only built on a port that carries no passthrough
/// candidate and no candidate declaring `hosts` — either would have promoted
/// the port to `__sni_{port}` during reconcile — so this predicate recovers the
/// grouping decision from the candidate set without extra listener plumbing.
#[inline]
fn proxy_uses_sni_routing(proxy: &crate::config::types::Proxy) -> bool {
    proxy.passthrough || !proxy.hosts.is_empty()
}

/// Inner implementation of TCP connection handling that can use `?` for early returns
/// while the caller always receives backend info for logging.
#[allow(clippy::too_many_arguments, unused_variables)]
async fn handle_tcp_connection_inner(
    client_stream: TcpStream,
    remote_addr: SocketAddr,
    proxy_id: &str,
    proxy_namespace: &str,
    epoch: &RequestEpoch,
    health_checker: &HealthChecker,
    dns_cache: &DnsCache,
    frontend_tls_config: Option<&Arc<rustls::ServerConfig>>,
    cached_backend_tls: Option<&CachedBackendTlsConfig>,
    global_tcp_idle_timeout: u64,
    tcp_half_close_max_wait_seconds: u64,
    frontend_tls_handshake_timeout_seconds: u64,
    circuit_breaker_cache: &CircuitBreakerCache,
    start: Instant,
    backend_info: &mut TcpBackendInfo,
    stream_ctx: &mut StreamConnectionContext,
    sni_proxy_ids: Option<&[NamespacedResourceId]>,
    adaptive_buffer: &crate::adaptive_buffer::AdaptiveBufferTracker,
    tcp_fastopen: bool,
    ktls_enabled: bool,
    io_uring_splice_enabled: bool,
    record_mesh_mtls_metric: bool,
    stream_sni_plaintext_fallback: bool,
    overload: &crate::overload::OverloadState,
    metrics: &TcpProxyMetrics,
    mesh_outbound_enforcement: Option<&Arc<MeshOutboundEnforcement>>,
) -> Result<TcpConnectionSuccess, anyhow::Error> {
    // Bound the passthrough SNI peek by the same deadline as terminating-TLS
    // handshakes. Without this, a peer that opens a TCP connection and never
    // writes a ClientHello would park the connection-handler task indefinitely.
    // `0` keeps the historical "no timeout" behavior for operators who explicitly
    // disable the handshake clock.
    let sni_peek_timeout = if frontend_tls_handshake_timeout_seconds > 0 {
        Some(std::time::Duration::from_secs(
            frontend_tls_handshake_timeout_seconds,
        ))
    } else {
        None
    };

    // Capture before TLS wrap / relay move so outbound PROXY v2 can fall back
    // to the listener address when SO_ORIGINAL_DST is unavailable.
    let client_local_addr = client_stream.local_addr().ok();

    // --- Shared-port proxy resolution (SNI and/or L4 stream_match) ---
    // When multiple proxies share a listen_port, candidates arrive in
    // `sni_proxy_ids`. Passthrough groups peek SNI then apply stream_match;
    // non-passthrough L4 match groups resolve by stream_match alone.
    let listener_namespace = proxy_namespace;
    let source_ip = authoritative_stream_match_source_ip(stream_ctx);
    let peer_spiffe = stream_ctx
        .metadata
        .as_ref()
        .and_then(|m| m.get("peer_spiffe_id"))
        .cloned();
    let source_namespace_owned = peer_spiffe
        .as_deref()
        .and_then(super::stream_match::source_namespace_from_spiffe);
    // The NodeWaypoint scope was derived from the exact eBPF-resolved pod UID;
    // clone only its Arc so label evidence remains independent of later
    // StreamConnectionContext mutation. Other topologies bind same-SPIFFE
    // workloads by canonical source IP, accepting residual ambiguity only when
    // every candidate proves identical labels.
    let exact_node_waypoint_scope = stream_ctx.node_waypoint_policy_scope.clone();
    let source_labels = peer_spiffe.as_deref().and_then(|spiffe| {
        epoch.config.mesh.as_ref().and_then(|mesh| {
            super::stream_match::trustworthy_source_labels(
                &mesh.workloads,
                spiffe,
                source_ip,
                exact_node_waypoint_scope.as_deref(),
            )
        })
    });

    // Prefetch SNI (when needed) before constructing StreamMatchEvidence.
    // Evidence holds `Option<&dyn SourceLabelLookup>`, which is not Sync, so
    // keeping it live across an await would make the spawned connection
    // future !Send. Build and drop evidence only in synchronous match scopes.
    //
    // A shared listener resolves by opaque-TLS SNI exactly when the reconciler
    // built it as an `__sni_{port}` group. That is provable from the candidate
    // set without extra plumbing: an `__l4_{port}` group can only exist on a
    // port with no passthrough candidate and no candidate declaring `hosts`
    // (either would have promoted the port to an SNI group), so "any candidate
    // is passthrough or declares hosts" is exactly the SNI-group predicate.
    // Ordinary opaque `tcp` listeners therefore route by SNI on the same plane
    // as passthrough ones (issue #3264).
    let shared_port_uses_sni = sni_proxy_ids.is_some_and(|candidate_ids| {
        epoch
            .proxy_by_namespaced_id(listener_namespace, proxy_id)
            .is_some_and(proxy_uses_sni_routing)
            || candidate_ids.iter().any(|id| {
                epoch
                    .proxy_by_namespaced_id(&id.namespace, &id.id)
                    .is_some_and(proxy_uses_sni_routing)
            })
    });
    let shared_port_sni = if shared_port_uses_sni {
        // One bounded, non-consuming ClientHello peek shared with passthrough,
        // mesh inbound, and the kTLS gate — `peek()` leaves every inspected
        // byte queued, so the chosen backend still receives the client's
        // ClientHello verbatim and TLS is never terminated here.
        let outcome = super::sni::peek_client_hello_sni(&client_stream, sni_peek_timeout).await;
        stream_ctx.sni_hostname = outcome.hostname().map(str::to_string);
        // Never honor plaintext fallback on a TLS-terminating listener — check
        // BOTH the listener's TLS slot AND the candidate proxies' required
        // `frontend_tls` posture so a live Passthrough->Terminate transition
        // never admits plaintext before reconcile restarts the listener.
        let any_candidate_terminates_tls = frontend_tls_config.is_some()
            || epoch
                .proxy_by_namespaced_id(listener_namespace, proxy_id)
                .is_some_and(|p| p.frontend_tls && !p.passthrough)
            || sni_proxy_ids.is_some_and(|candidate_ids| {
                candidate_ids.iter().any(|id| {
                    epoch
                        .proxy_by_namespaced_id(&id.namespace, &id.id)
                        .is_some_and(|p| p.frontend_tls && !p.passthrough)
                })
            });
        let effective_plaintext_fallback =
            stream_sni_plaintext_fallback && !any_candidate_terminates_tls;
        match super::sni::admit_opaque_tls_sni(outcome, effective_plaintext_fallback) {
            super::sni::SniAdmission::Route(sni) => sni,
            super::sni::SniAdmission::Refuse(reason) => {
                // Fail closed BEFORE route resolution, so no backend is
                // selected, dialed, health-scored, or breaker-charged.
                tracing::debug!(
                    port = stream_ctx.listen_port,
                    client = %remote_addr,
                    reason = reason.as_str(),
                    "Refused connection on SNI-routed stream listener"
                );
                return Err(sni_admission_refused_error(stream_ctx.listen_port, reason));
            }
        }
    } else {
        None
    };

    let resolved_identity: Option<NamespacedResourceId> = {
        let evidence = super::stream_match::StreamMatchEvidence {
            source_ip,
            destination_ip: stream_ctx.destination_ip,
            source_namespace: source_namespace_owned.as_deref(),
            source_labels: source_labels
                .map(|labels| labels as &dyn super::stream_match::SourceLabelLookup),
            trusted_gateway_ref: stream_ctx.trusted_gateway_ref.as_deref(),
        };
        if let Some(candidate_ids) = sni_proxy_ids {
            let matched = super::stream_match::resolve_shared_stream_proxy_in_epoch(
                shared_port_sni.as_deref(),
                candidate_ids,
                &evidence,
                epoch,
                shared_port_uses_sni,
            )
            .ok_or_else(|| {
                if shared_port_uses_sni {
                    // A hostname that no tier claims and no declared catch-all
                    // absorbs is unroutable: close rather than pick a tenant.
                    no_matching_sni_route_error(stream_ctx.listen_port)
                } else {
                    no_matching_l4_route_error(stream_ctx.listen_port)
                }
            })?;
            stream_ctx.proxy_namespace = matched.namespace.clone();
            stream_ctx.proxy_id = matched.id.clone();
            stream_ctx.proxy_name = epoch
                .proxy_by_namespaced_id(&matched.namespace, &matched.id)
                .and_then(|p| p.name.clone());
            Some(matched)
        } else {
            None
        }
    };
    let (proxy_namespace, proxy_id) = match &resolved_identity {
        Some(resolved) => (resolved.namespace.as_str(), resolved.id.as_str()),
        None => (listener_namespace, proxy_id),
    };

    // Look up the proxy config and extract only the fields we need.
    let proxy = epoch
        .proxy_by_namespaced_id(proxy_namespace, proxy_id)
        .ok_or_else(|| anyhow::anyhow!("Proxy {proxy_namespace}/{proxy_id} not found in config"))?;

    // An edit can turn this proxy into an HTTP or UDP proxy. The listener runs
    // until the reconcile closes it; do not relay raw TCP to the backend of the
    // new proxy in the meantime, past its HTTP plugins.
    if !matches!(
        proxy.effective_scheme(),
        BackendScheme::Tcp | BackendScheme::Tcps
    ) {
        return Err(anyhow::anyhow!(
            "Proxy {proxy_namespace}/{proxy_id} is no longer a TCP proxy"
        ));
    }

    // Fail closed if the running listener's TLS posture disagrees with the
    // newly published proxy's required transport (e.g. during the window
    // between config publication and asynchronous StreamListenerManager
    // restart across a Passthrough <-> Terminate reload or certificate
    // withdrawal). A proxy requiring frontend TLS must NEVER fall back to
    // plaintext when the listener holds an empty TLS slot, and a non-TLS /
    // passthrough proxy must NEVER terminate TLS on a stale terminating slot.
    if !proxy.passthrough && proxy.frontend_tls && frontend_tls_config.is_none() {
        return Err(StreamSetupError::new(
            StreamSetupKind::FrontendTlsHandshake,
            format!(
                "from {remote_addr}: proxy {proxy_namespace}/{proxy_id} requires frontend TLS termination, but listener has no TLS config"
            ),
        )
        .into());
    }
    if (!proxy.frontend_tls || proxy.passthrough) && frontend_tls_config.is_some() {
        return Err(StreamSetupError::new(
            StreamSetupKind::FrontendTlsHandshake,
            format!(
                "from {remote_addr}: proxy {proxy_namespace}/{proxy_id} does not terminate frontend TLS, refusing connection on stale terminating listener"
            ),
        )
        .into());
    }
    // Fail closed during a live reload from a standalone catch-all listener
    // (`shared_port_uses_sni == false`) to an SNI-constrained proxy
    // (`!proxy.hosts.is_empty()`): before `StreamListenerManager::reconcile()`
    // promotes the listener to `__sni_{port}`, this connection has neither SNI
    // peeking nor post-handshake SNI verification, so forwarding would bypass
    // the new hostname constraint.
    if !shared_port_uses_sni && !proxy.hosts.is_empty() && (proxy.frontend_tls || proxy.passthrough)
    {
        return Err(StreamSetupError::new(
            StreamSetupKind::FrontendTlsHandshake,
            format!(
                "from {remote_addr}: proxy {proxy_namespace}/{proxy_id} requires SNI hostname matching, refusing connection on stale non-SNI listener"
            ),
        )
        .into());
    }

    // Single-listener proxies still enforce stream_match before dialing.
    // A configured but uncompiled matcher fails closed (never match by
    // absence of the compiled form).
    if resolved_identity.is_none() {
        let criteria = proxy.stream_match.as_ref().filter(|c| !c.is_empty());
        if criteria.is_some() {
            let evidence = super::stream_match::StreamMatchEvidence {
                source_ip,
                destination_ip: stream_ctx.destination_ip,
                source_namespace: source_namespace_owned.as_deref(),
                source_labels: source_labels
                    .map(|labels| labels as &dyn super::stream_match::SourceLabelLookup),
                trusted_gateway_ref: stream_ctx.trusted_gateway_ref.as_deref(),
            };
            match proxy.compiled_stream_match.as_ref() {
                Some(matcher) if matcher.matches(&evidence) => {}
                _ => {
                    return Err(l4_stream_match_denied_error(
                        proxy_namespace,
                        proxy_id,
                        stream_ctx.listen_port,
                    ));
                }
            }
        }
    }

    if resolved_identity.is_some() {
        // The accept loop stamped the generation from the listener's
        // REPRESENTATIVE identity (the first SNI candidate). SNI has now
        // selected a different `(namespace, id)`, and the disconnect summary
        // reports that matched identity — so the generation must be re-read for
        // it. Leaving the representative's generation attached would hand
        // `proxy_alerts` an ownership token minted for another tenant's
        // lifecycle row, which fails the `owns_proxy_generation` check and
        // silently drops every alert for the matched proxy (issue #3094).
        // Mirrors the UDP capture path, which re-reads after its own
        // resolution. Non-SNI listeners keep the accept-loop stamp.
        stream_ctx.proxy_lifecycle_generation = epoch
            .plugin_cache
            .proxy_lifecycle_generation(&proxy.namespace, &proxy.id);
    }

    let (params, cb_info) = {
        stream_ctx.proxy_id = proxy.id.clone();
        stream_ctx.proxy_name = proxy.name.clone();
        stream_ctx.backend_scheme = proxy.effective_scheme();

        let lb_hash_key = stream_lb_hash_key_for_client_ip(remote_addr.ip());
        let (backend_host, backend_port, backend_policy_port, lb_port_lane, health_port_scope) =
            resolve_backend_target(proxy, &epoch.load_balancer, health_checker, &lb_hash_key)
                .inspect_err(|error| {
                    metrics
                        .target_transport_refusals
                        .observe(proxy, stream_ctx.listen_port, error);
                })?;

        // Populate backend target as soon as it's known — even if DNS or connect fails,
        // the log will show which target was attempted.
        backend_info.backend_target = format_backend_target(&backend_host, backend_port);

        let cb_target_key = proxy
            .upstream_id
            .as_ref()
            .map(|_| crate::circuit_breaker::target_key(&backend_host, backend_port));

        let cb_info = TcpConnCbInfo {
            namespace: proxy.namespace.clone(),
            cb_config: proxy.circuit_breaker.as_ref(),
            cb_target_key,
            cb_probe: HalfOpenProbeGuard::none(),
        };

        let params = TcpConnParams {
            backend_host,
            backend_port,
            backend_policy_port,
            backend_scheme: proxy.effective_scheme(),
            dns_override: proxy.dns_override.as_deref(),
            dns_cache_ttl_seconds: proxy.dns_cache_ttl_seconds,
            backend_read_timeout_ms: proxy.backend_read_timeout_ms,
            backend_write_timeout_ms: proxy.backend_write_timeout_ms,
            tcp_half_close_max_wait_seconds,
            retry: proxy.retry.as_ref(),
            upstream_id: proxy.upstream_id.as_deref(),
            upstream_subset: proxy.upstream_subset.as_deref(),
            lb_hash_key,
            passthrough: proxy.passthrough,
            tcp_fastopen_enabled: tcp_fastopen,
            dispatch_port_overrides: proxy.dispatch_port_overrides.as_ref(),
            lb_port_lane,
            health_port_scope,
            backend_proxy_protocol: proxy.backend_proxy_protocol,
        };

        (params, cb_info)
    };

    // Least-connection accounting parity with the HTTP relay path (issue
    // #4514). Without this every stream target reports zero active connections
    // forever and `least_connections` pins every TCP connection to the first
    // healthy target. Held across the dial and the whole relay, so the end
    // event fires on normal close, plugin reject, connect failure, task
    // cancellation, and panic unwind.
    //
    // Direct-backend proxies (`upstream_id == None`) own no balancer, so the
    // guard is constructed in its no-op form rather than special-cased.
    let lb_balancer = proxy.upstream_id.as_deref().and_then(|upstream_id| {
        crate::proxy::mesh_tcp_egress::connection_balancer(
            &epoch.load_balancer,
            &proxy.namespace,
            upstream_id,
        )
    });
    // Latency sampling from the dial is PASSIVE, and follows the same precedence
    // rule the HTTP path uses (`backend_dispatch`): active health-check probes
    // give controlled, comparable RTTs and win outright, so passive connect
    // samples are recorded only when no active probes are running for this
    // upstream.
    let lb_passive_latency = lb_balancer.is_some()
        && proxy.upstream_id.as_deref().is_some_and(|upstream_id| {
            !health_checker.has_running_active_probes(&proxy.namespace, upstream_id)
        });
    let arm_lb_guard = |host: &str, port: u16, policy_port: u16| {
        let Some(balancer) = lb_balancer.as_deref() else {
            return LoadBalancerConnectionGuard::new(None, None);
        };
        let target = stream_lb_accounting_target(host, port, policy_port);
        LoadBalancerConnectionGuard::new(Some(&target), Some(balancer))
    };
    // Reassigned on every connect-phase target rotation below: the right-hand
    // side increments the new target before the previous guard's `Drop`
    // decrements the abandoned one, so a retried connection never leaves a
    // permanent +1 behind.
    let mut _lb_guard = arm_lb_guard(
        &params.backend_host,
        params.backend_port,
        params.backend_policy_port,
    );

    enforce_mesh_tcp_outbound_target(
        mesh_outbound_enforcement,
        stream_ctx.listen_port,
        &params.backend_host,
        params.backend_port,
        params.backend_scheme,
        proxy_id,
        remote_addr.ip(),
    )?;

    let plugins =
        epoch
            .plugin_cache
            .plugins_for_protocol(&proxy.namespace, proxy_id, ProxyProtocol::Tcp);

    // Whether any plugin (e.g. the WAF) wants the opening client bytes captured
    // into `stream_ctx.first_bytes` before `on_stream_connect` runs. Computed
    // once; when false the splice/kTLS fast paths are left completely untouched.
    //
    // Two tiers: the cheap non-destructive peek (plain/passthrough) vs. the
    // consuming decrypted read after TLS termination, which blocks until the
    // client speaks and disables kTLS splice. Keeping them separate means a
    // guard-only config (`tcp_require_tls`, a no-op post-handshake) never stalls
    // a TLS-terminating, server-first backend for inspection it won't perform.
    let scan_first_bytes = plugins.iter().any(|p| p.requires_stream_first_bytes());
    let scan_first_bytes_decrypted = plugins
        .iter()
        .any(|p| p.requires_stream_first_bytes_decrypted());

    // Smallest opening-byte prefix any first-bytes-aware plugin needs to classify
    // a plain/passthrough stream (e.g. the 6-byte TLS record+handshake prefix the
    // `tcp_require_tls` shape guard checks). The non-destructive peek below keeps
    // reading the socket buffer until at least this many bytes are available (or
    // the handshake deadline fires), so a ClientHello split across TCP segments
    // is not misread as non-TLS. `0` for signature-only configs preserves the
    // single-peek behavior. Only computed when a peek will actually happen.
    let first_bytes_min_len = if scan_first_bytes {
        plugins
            .iter()
            .map(|p| p.stream_first_bytes_min_len())
            .max()
            .unwrap_or(0)
    } else {
        0
    };

    // ----- Passthrough mode: forward encrypted bytes without TLS termination -----
    if params.passthrough {
        let mut cb_info = cb_info;
        // Peek at the ClientHello to extract SNI for logging/routing.
        // Skip if already extracted during SNI-based proxy resolution above.
        if stream_ctx.sni_hostname.is_none() {
            stream_ctx.sni_hostname =
                super::sni::extract_sni_from_tcp_stream(&client_stream, sni_peek_timeout).await;
        }

        // Passthrough forwards ciphertext the gateway never decrypts, so the
        // captured bytes are only good for transport-shape checks (e.g.
        // validating a TLS ClientHello), never L7 — hence `EncryptedWire`.
        if scan_first_bytes {
            stream_ctx.first_bytes =
                peek_tcp_first_bytes(&client_stream, sni_peek_timeout, first_bytes_min_len).await;
            // Preserve the wire kind even when the timed peek observes no bytes:
            // first-bytes-aware plugins use this to distinguish encrypted
            // passthrough (not L7-inspectable) from missing plaintext.
            stream_ctx.first_bytes_kind = Some(StreamBytesKind::EncryptedWire);
        }

        // Run on_stream_connect plugins (they see SNI but not decrypted data).
        if !plugins.is_empty() {
            run_tcp_stream_connect_plugins(
                plugins.as_ref(),
                stream_ctx,
                &client_stream,
                proxy_id,
                remote_addr.ip(),
                "TCP passthrough",
                "(passthrough)",
                // Passthrough never terminates TLS, so it registers no
                // withdrawable client-trust decision.
                None,
            )
            .await?;
        }

        // Authorization lifetime for the admitted passthrough session (issue
        // #3816). Computed HERE — immediately after `on_stream_connect` — so
        // DNS, connection admission, connect, outbound PROXY write, and the
        // raw relay cannot outlive the credential that admitted an
        // external/custom/mesh principal on passthrough encrypted bytes/SNI.
        // Unauthenticated passthrough keeps `None` and the splice/IORING path.
        let stream_auth_deadline = admitted_stream_auth_deadline(stream_ctx, start);
        let stream_auth_expired = Arc::new(AtomicBool::new(false));
        if let Some(termination) =
            crate::proxy::auth_lifetime::expired_authorization(stream_auth_deadline)
        {
            return Err(settle_stream_auth_setup_expiry(
                termination,
                stream_ctx,
                &stream_auth_expired,
            ));
        }

        // Resolve outbound PROXY framing before breaker admission — matching the
        // terminating TCP path. Client/config identity failures must fail closed
        // without claiming a half-open probe or charging backend health.
        let outbound_proxy_v2_header = resolve_outbound_proxy_v2_header(
            params.backend_proxy_protocol,
            stream_ctx,
            client_local_addr,
        )?;

        let half_close_cap = if params.tcp_half_close_max_wait_seconds > 0 {
            Some(Duration::from_secs(params.tcp_half_close_max_wait_seconds))
        } else {
            None
        };
        let backend_read_timeout = if params.backend_read_timeout_ms > 0 {
            Some(Duration::from_millis(params.backend_read_timeout_ms))
        } else {
            None
        };
        let backend_write_timeout = if params.backend_write_timeout_ms > 0 {
            Some(Duration::from_millis(params.backend_write_timeout_ms))
        } else {
            None
        };
        // Linux unauthenticated passthrough is always plain-to-plain raw TCP, so
        // the splice path runs. An authenticated passthrough session never
        // splices: the kernel cannot carry the admitted authorization deadline.
        #[cfg(target_os = "linux")]
        let splice_used = tcp_plain_splice_eligible(stream_auth_deadline);
        #[cfg(not(target_os = "linux"))]
        let splice_used = false;

        // ClientHello peeking and plugin admission ran once, without consuming
        // client bytes. Only DNS/admission/plain TCP dial belongs in this loop;
        // outbound PROXY framing and the relay start after it succeeds.
        let can_retry = params
            .retry
            .as_ref()
            .is_some_and(|retry| retry.retry_on_connect_failure);
        let max_retries = params
            .retry
            .as_ref()
            .map(|retry| retry.max_retries)
            .unwrap_or(0);
        let mut params = params;
        let mut attempt = 0u32;
        let mut admitted_cb: Option<Arc<crate::circuit_breaker::CircuitBreaker>> = None;
        let (mut backend_stream, addr, _backend_inflight_guard) = loop {
            if let Some(termination) =
                crate::proxy::auth_lifetime::expired_authorization(stream_auth_deadline)
            {
                return Err(settle_stream_auth_setup_expiry(
                    termination,
                    stream_ctx,
                    &stream_auth_expired,
                ));
            }
            let _ = admitted_cb.take();
            let mut retryable = true;
            let result: anyhow::Result<_> = async {
                // Circuit breaker check — reject before DNS resolution or backend
                // connect if the passthrough target is open. This mirrors the
                // terminating TCP path; passthrough still records backend outcomes
                // below, so it must also honor breaker admission and preserve the
                // half-open probe guard for the matching record_success/failure call.
                // Keep the admitted Arc so post-admission PROXY write failures settle
                // the exact selected breaker rather than a get_or_create miss/transient.
                if let Some(cb_config) = cb_info.cb_config {
                    match circuit_breaker_cache.can_execute(
                        &cb_info.namespace,
                        proxy_id,
                        cb_info.cb_target_key.as_deref(),
                        cb_config,
                    ) {
                        Ok((cb, probe_ticket, _admission_generation)) => {
                            if attempt == 0 {
                                cb_info.cb_probe =
                                    HalfOpenProbeGuard::for_admitted_probe(&cb, probe_ticket);
                            } else {
                                cb_info.cb_probe.rearm(&cb, probe_ticket);
                            }
                            admitted_cb = Some(cb);
                        }
                        Err(_) => {
                            warn!(
                                proxy_id = %proxy_id,
                                client = %remote_addr,
                                "TCP passthrough connection rejected: circuit breaker open"
                            );
                            return Err(StreamSetupError::new(
                                StreamSetupKind::CircuitBreakerOpen,
                                format!("for {}:{}", params.backend_host, params.backend_port),
                            )
                            .into());
                        }
                    }
                }

                // Resolve backend IP via DNS. A resolution failure is a backend
                // reachability failure: record it against the breaker (mirrors the
                // non-passthrough path) so the failure counts toward opening AND any
                // half-open probe slot claimed by can_execute above is released —
                // otherwise an unresolvable passthrough hostname wedges HALF_OPEN
                // until reload.
                let resolved_candidates = within_stream_auth_deadline(
                    stream_auth_deadline,
                    dns_cache.resolve_candidates(
                        &params.backend_host,
                        params.dns_override,
                        params.dns_cache_ttl_seconds,
                    ),
                )
                .await;
                let candidates = match resolved_candidates {
                    Err(termination) => {
                        cb_info.cb_probe.release_neutral();
                        retryable = false;
                        return Err(settle_stream_auth_setup_expiry(
                            termination,
                            stream_ctx,
                            &stream_auth_expired,
                        ));
                    }
                    Ok(Ok(addresses)) => addresses,
                    Ok(Err(e)) => {
                        if let Some(cb) = cb_info.cb_probe.current_breaker(
                                circuit_breaker_cache,
                                &cb_info.namespace,
                                proxy_id,
                                cb_info.cb_target_key.as_deref(),
                            )
                        {
                            // A gateway-side egress-policy denial (literal / dns_override /
                            // rebound passthrough host blocked) dialed no backend, so it
                            // must NOT trip the breaker as a connect failure — release any
                            // HALF_OPEN probe slot NEUTRALLY (mirrors the non-passthrough
                            // TCP/UDP paths). Genuine DNS/transport failures still count.
                            if crate::dns::is_egress_policy_denial(&e) {
                                cb_info.cb_probe.release_neutral();
                            } else {
                                cb.settle(
                                    cb_info.cb_probe.take_slot(),
                                    BreakerOutcome::Failure {
                                        status_code: 502,
                                        connection_error: true,
                                    },
                                );
                            }
                        }
                        return Err(stream_dns_setup_error(&params.backend_host, e));
                    }
                };
                // DestinationRule `connectionPool.tcp.maxConnections` enforcement on
                // the passthrough path. The cap is checked before connect so we don't
                // count failed handshakes against the cap. The guard's RAII drop
                // covers every relay exit (graceful EOF, idle timeout, error).
                let passthrough_port_override =
                    resolve_port_override(&params, params.backend_policy_port);
                let _backend_inflight_guard = match acquire_backend_inflight_slot(
                    passthrough_port_override,
                    metrics,
                    &params.backend_host,
                    params.backend_policy_port,
                ) {
                    Ok(guard) => guard,
                    Err(reason) => {
                        warn!(
                            proxy_id = %proxy_id,
                            backend = %format_backend_target(&params.backend_host, params.backend_port),
                            reason = %reason,
                            "TCP passthrough rejected: backend maxConnections reached"
                        );
                        // This is a gateway-local policy rejection, not a backend
                        // outcome. If the breaker admission above claimed a
                        // half-open probe slot, release it neutrally so passthrough
                        // traffic cannot wedge HALF_OPEN.
                        cb_info.cb_probe.release_neutral();
                        return Err(StreamSetupError::with_source(
                            StreamSetupKind::BackendMaxConnectionsExceeded,
                            format!(
                                "for {}",
                                format_backend_target(&params.backend_host, params.backend_port)
                            ),
                            reason,
                        )
                        .into());
                    }
                };

                // Target rotation can cross DestinationRule policy-port lanes.
                // Resolve the connect budget for every attempt rather than
                // retaining the failed target's per-port policy.
                let (backend_connect_timeout_ms, _) = tcp_timeout_policy(
                    &params,
                    params.backend_policy_port,
                    proxy,
                    global_tcp_idle_timeout,
                );
                let connect_timeout = Duration::from_millis(backend_connect_timeout_ms);

                // Connect plain TCP to backend (no TLS origination — the client's encrypted
                // stream passes through directly to the backend which terminates TLS).
                let connect_attempt = crate::dns::connect_candidates(
                    &candidates,
                    params.backend_port,
                    connect_timeout,
                    |addr| {
                        connect_backend_plain(
                            addr,
                            connect_timeout,
                            params.tcp_fastopen_enabled,
                            overload,
                        )
                    },
                );
                // Same stream latency sampling as the terminating path (issue #4514).
                // Sample the current attempt, including a rotated target.
                let dial_started = Instant::now();
                let bounded_connect =
                    within_stream_auth_deadline(stream_auth_deadline, connect_attempt).await;
                let (backend_stream, addr) = match bounded_connect {
                    Err(termination) => {
                        cb_info.cb_probe.release_neutral();
                        retryable = false;
                        return Err(settle_stream_auth_setup_expiry(
                            termination,
                            stream_ctx,
                            &stream_auth_expired,
                        ));
                    }
                    Ok(result) => result
                        .map_err(|error| match error {
                            crate::dns::CandidateConnectError::TimedOut { last_addr } => anyhow::anyhow!(
                                "Backend TCP connect budget exhausted after {}ms (last={})",
                                backend_connect_timeout_ms,
                                last_addr
                            ),
                            crate::dns::CandidateConnectError::Failed { source, .. } => source,
                        })
                        .inspect_err(|_| {
                            if lb_passive_latency && let Some(balancer) = lb_balancer.as_ref() {
                                balancer.record_failed_attempt(&stream_lb_accounting_target(
                                    &params.backend_host,
                                    params.backend_port,
                                    params.backend_policy_port,
                                ));
                            }
                            if let Some(cb) = cb_info.cb_probe.current_breaker(
                                    circuit_breaker_cache,
                                    &cb_info.namespace,
                                    proxy_id,
                                    cb_info.cb_target_key.as_deref(),
                                )
                            {
                                cb.settle(
                                    cb_info.cb_probe.take_slot(),
                                    BreakerOutcome::Failure {
                                        status_code: 502,
                                        connection_error: true,
                                    },
                                );
                            }
                        })?,
                };
                if lb_passive_latency && let Some(balancer) = lb_balancer.as_ref() {
                    balancer.record_latency(
                        &stream_lb_accounting_target(
                            &params.backend_host,
                            params.backend_port,
                            params.backend_policy_port,
                        ),
                        dial_started.elapsed().as_micros() as u64,
                    );
                }
                Ok((backend_stream, addr, _backend_inflight_guard))
            }
            .await;
            match result {
                Ok(connected) => break connected,
                Err(error) => {
                    if !retryable || !can_retry || attempt >= max_retries {
                        return Err(error);
                    }
                    let Some((host, port, policy_port)) = try_next_enforced_target(
                        &params,
                        proxy,
                        health_checker,
                        &params.backend_host,
                        params.backend_port,
                        params.backend_policy_port,
                        &epoch.load_balancer,
                        mesh_outbound_enforcement,
                        stream_ctx.listen_port,
                        proxy_id,
                        remote_addr.ip(),
                    )?
                    else {
                        return Err(error);
                    };
                    warn!(
                        proxy_id = %proxy_id,
                        attempt,
                        error = %error,
                        "TCP passthrough setup failed for {}:{}, retrying with {}:{}",
                        params.backend_host, params.backend_port, host, port
                    );
                    _lb_guard = arm_lb_guard(&host, port, policy_port);
                    params.backend_host = host;
                    params.backend_port = port;
                    params.backend_policy_port = policy_port;
                    cb_info.cb_target_key = params.upstream_id.map(|_| {
                        crate::circuit_breaker::target_key(
                            &params.backend_host,
                            params.backend_port,
                        )
                    });
                    backend_info.backend_target =
                        format_backend_target(&params.backend_host, params.backend_port);
                    backend_info.backend_resolved_ip = None;
                    attempt += 1;
                    if let Some(retry_config) = params.retry {
                        let backoff = crate::retry::retry_delay(retry_config, attempt);
                        if let Err(termination) =
                            retry_backoff_within_stream_auth_deadline(stream_auth_deadline, backoff)
                                .await
                        {
                            return Err(settle_stream_auth_setup_expiry(
                                termination,
                                stream_ctx,
                                &stream_auth_expired,
                            ));
                        }
                    }
                }
            }
        };
        backend_info.backend_resolved_ip = Some(addr.ip().to_string());
        let passthrough_port_override = resolve_port_override(&params, params.backend_policy_port);
        // The relay belongs to the target that ultimately connected, so its
        // idle watchdog must use that target's policy lane as well.
        let (_, tcp_idle_timeout_seconds) = tcp_timeout_policy(
            &params,
            params.backend_policy_port,
            proxy,
            global_tcp_idle_timeout,
        );
        let idle_timeout =
            (tcp_idle_timeout_seconds > 0).then(|| Duration::from_secs(tcp_idle_timeout_seconds));

        // Apply DR `connectionPool.tcp.tcpKeepalive` on the freshly connected
        // backend socket. Best-effort: a `setsockopt` failure logs and
        // continues rather than dropping the connection.
        apply_backend_tcp_keepalive(
            proxy_id,
            &backend_stream,
            passthrough_port_override.and_then(|o| o.tcp_keepalive.as_ref()),
        );

        // Outbound PROXY v2 must precede every relayed byte — including the
        // client's encrypted ClientHello on the splice/kTLS-free passthrough
        // fast path — so write it before handing the sockets to the kernel.
        // Resolution already ran pre-admission; only the post-connect write can
        // still fail here, and that I/O failure must release the admitted probe
        // on the already-selected breaker (once) before we return.
        if let Some(ref header) = outbound_proxy_v2_header {
            let write_res = match within_stream_auth_deadline(
                stream_auth_deadline,
                write_outbound_proxy_v2_header(&mut backend_stream, header),
            )
            .await
            {
                Err(termination) => {
                    cb_info.cb_probe.release_neutral();
                    return Err(settle_stream_auth_setup_expiry(
                        termination,
                        stream_ctx,
                        &stream_auth_expired,
                    ));
                }
                Ok(write_res) => write_res,
            };
            write_res.inspect_err(|_| {
                record_admitted_cb_proxy_v2_write_failure(
                    admitted_cb.as_deref(),
                    cb_info.cb_probe.take_slot(),
                );
            })?;
        }

        let _backend_session_guard = TcpBackendSessionGuard::new(metrics);
        let buf_size = adaptive_buffer.get_buffer_size(&proxy.namespace, proxy_id);

        if let Some(termination) =
            crate::proxy::auth_lifetime::expired_authorization(stream_auth_deadline)
        {
            cb_info.cb_probe.release_neutral();
            return Err(settle_stream_auth_setup_expiry(
                termination,
                stream_ctx,
                &stream_auth_expired,
            ));
        }

        // Authenticated passthrough uses the userspace deadline-aware relay.
        // Unauthenticated Linux passthrough keeps splice/IORING byte-for-byte.
        let copy_result = if let Some(plan) = stream_auth_deadline {
            bidirectional_copy_with_stream_auth(
                client_stream,
                backend_stream,
                StreamAuthCopyParams {
                    idle_timeout,
                    half_close_cap,
                    backend_read_timeout,
                    backend_write_timeout,
                    buf_size,
                    plan,
                    expired: Arc::clone(&stream_auth_expired),
                },
            )
            .await
        } else {
            // On Linux, use splice(2) for zero-copy relay between raw TCP sockets.
            // Unauthenticated passthrough is always plain-to-plain (no TLS
            // termination/origination). When io_uring is enabled, use
            // IORING_OP_SPLICE on dedicated blocking threads. Both splice paths
            // enforce backend_{read,write}_timeout_ms via per-direction
            // watermarks inside their loops, so we no longer fall back to
            // bidirectional_copy.
            #[cfg(target_os = "linux")]
            {
                if io_uring_splice_enabled {
                    bidirectional_splice_io_uring_bounded_or_async(
                        client_stream,
                        backend_stream,
                        idle_timeout,
                        half_close_cap,
                        backend_read_timeout,
                        backend_write_timeout,
                        buf_size,
                    )
                    .await
                } else {
                    bidirectional_splice(
                        client_stream,
                        backend_stream,
                        idle_timeout,
                        half_close_cap,
                        backend_read_timeout,
                        backend_write_timeout,
                        buf_size,
                        None,
                    )
                    .await
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                bidirectional_copy(
                    client_stream,
                    backend_stream,
                    idle_timeout,
                    half_close_cap,
                    backend_read_timeout,
                    backend_write_timeout,
                    buf_size,
                    None,
                )
                .await
            }
        };

        publish_stream_tcp_auth_termination(stream_auth_deadline, &stream_auth_expired, stream_ctx);

        // Only feed SUCCESSFUL relay sizes into the adaptive buffer tracker.
        // Failed relays (connect error, TLS failure, mid-stream RST) contribute
        // zero or partial-byte samples that would pull the EWMA down during
        // outage bursts and hurt buffer sizing after recovery. The circuit
        // breaker below separately records the success/failure outcome — this
        // gate only affects buffer-size adaptation.
        if copy_result.first_failure.is_none() {
            adaptive_buffer.record_connection(
                &proxy.namespace,
                proxy_id,
                copy_result
                    .bytes_client_to_backend
                    .saturating_add(copy_result.bytes_backend_to_client),
            );
        }

        // Record circuit breaker outcome from the typed relay ending (#7030):
        // idle and half-close-cap endings are clean, client-side endings are
        // neutral, backend-socket failures trip.
        if let Some(cb) = cb_info.cb_probe.current_breaker(
            circuit_breaker_cache,
            &cb_info.namespace,
            proxy_id,
            cb_info.cb_target_key.as_deref(),
        ) {
            cb.settle(
                cb_info.cb_probe.take_slot(),
                RelayEndReason::from_first_failure(copy_result.first_failure.as_ref())
                    .breaker_outcome(),
            );
        }

        return Ok(TcpConnectionSuccess {
            bytes_in: copy_result.bytes_client_to_backend,
            bytes_out: copy_result.bytes_backend_to_client,
            duration: start.elapsed(),
            splice_used,
            first_failure: copy_result.first_failure,
        });
    }

    let is_backend_tls = params.backend_scheme == BackendScheme::Tcps;
    let half_close_cap = if params.tcp_half_close_max_wait_seconds > 0 {
        Some(Duration::from_secs(params.tcp_half_close_max_wait_seconds))
    } else {
        None
    };
    let backend_read_timeout = if params.backend_read_timeout_ms > 0 {
        Some(Duration::from_millis(params.backend_read_timeout_ms))
    } else {
        None
    };
    let backend_write_timeout = if params.backend_write_timeout_ms > 0 {
        Some(Duration::from_millis(params.backend_write_timeout_ms))
    } else {
        None
    };
    // Terminating TCP-TLS should complete the downstream TLS handshake before
    // opening an upstream connection. This avoids spending backend sockets or
    // handshakes on clients that fail frontend TLS or are rejected by
    // stream-connect plugins, matching the conservative enterprise proxy
    // ordering for TLS-terminating TCP listeners.
    // Carries the decrypted opening bytes consumed from a TLS-terminated client
    // so they can be forwarded to the backend before the relay starts. `Some`
    // (even when empty) means we read plaintext from the TLS session and must
    // therefore use a userspace relay (kTLS splice is no longer possible).
    let mut client_first_bytes_forward: Option<Vec<u8>> = None;
    // Issue #3857. Captured before the handshake runs, but — unlike the
    // HTTPS/H2 and admin accept paths, which read the generation and only then
    // load their slot — AFTER the accept loop already snapshotted
    // `frontend_tls_slot` for this connection. The "captured generation is at
    // or older than the material actually served" ordering therefore does NOT
    // hold on this path: a publication landing between that snapshot and this
    // read hands us the new generation beside the old `ServerConfig`, and the
    // fence alone would then not retire this connection.
    //
    // What closes that window is the post-handshake re-verification against the
    // live published verifier below (`armed_handshake_der_chain_still_trusted`).
    // The publication transaction installs the live verifier BEFORE it advances
    // the generation, so a connection that observed generation G is re-checked
    // against a verifier at or newer than G: a credential withdrawn at or
    // before G is refused there, and one withdrawn after G is still caught by
    // the fence. That check is load-bearing here, not defence in depth — do not
    // drop it without first capturing the generation ahead of the slot
    // snapshot in `run_tcp_accept_loop`.
    //
    // `None` (and therefore zero per-connection cost) unless the proxy frontend
    // trust domain has accepted material, which only happens under
    // `FERRUM_FRONTEND_TLS_LIVE_RELOAD_ENABLED`.
    //
    // TCP+TLS shares the proxy HTTPS/H2 `ServerConfig`, so it is the same trust
    // domain: an operator CRL or client-CA change retires both listener families
    // together.
    let client_trust_admission = if frontend_tls_config.is_some() {
        crate::tls::client_trust::capture(crate::tls::ClientTrustScope::ProxyFrontend)
    } else {
        None
    };
    // Latches the ONE client-trust settlement for this connection (issue
    // #3857). Every admission fence, every post-admission setup stage, and the
    // final pre-relay gate settle through it, so the fixed-cardinality fence
    // counter is recorded once no matter how many of them observe the same
    // withdrawal.
    let client_trust_settled = AtomicBool::new(false);
    // Produced by the frontend-TLS setup block below and held for the
    // entire relay so a successful admission deregisters exactly once on
    // teardown (issue #3857). Plaintext and kTLS paths yield `None`.
    let (client_stream, client_trust_guard) = 'frontend_tls: {
        let Some(tls_config) = frontend_tls_config else {
            // Plaintext client: peek (non-destructively) the opening bytes. These are
            // the application bytes on the wire, so they are fully L7-inspectable and
            // the relay (including splice) still forwards them unchanged.
            if scan_first_bytes {
                stream_ctx.first_bytes =
                    peek_tcp_first_bytes(&client_stream, sni_peek_timeout, first_bytes_min_len)
                        .await;
                // Preserve the wire kind even when the timed peek observes no bytes:
                // an enforcing stream WAF must fail closed instead of letting an
                // idle client send unchecked bytes after the relay starts.
                stream_ctx.first_bytes_kind = Some(StreamBytesKind::PlaintextWire);
            }
            if !plugins.is_empty() {
                run_tcp_stream_connect_plugins(
                    plugins.as_ref(),
                    stream_ctx,
                    &client_stream,
                    proxy_id,
                    remote_addr.ip(),
                    "TCP",
                    "(TCP)",
                    // Plaintext: no frontend handshake, so nothing registered.
                    None,
                )
                .await?;
            }
            break 'frontend_tls (ClientRelayStream::Plain(client_stream), None);
        };
        // Linux kTLS handoff eligibility, decided before the handshake starts.
        // A plain backend is required (splice needs both ends raw), and a
        // decrypted first-bytes read is disqualifying because those plaintext
        // bytes have already left the TLS session. Everything else that can
        // refuse — kernel/cipher probes, TLS 1.3, secret-extraction opt-in —
        // is decided inside `try_ktls_accept` while the socket is still
        // pristine, so a refusal costs nothing but a ClientHello peek.
        //
        // The kTLS fast path is additionally declined whenever this listener's
        // client-trust domain is armed (issue #3857). A kernel-terminated leg is
        // spliced, so there is no userspace poll seam at which a trust
        // withdrawal could end the session; the buffered rustls relay is
        // fence-aware and is used instead. Nothing is refused and no
        // authentication is skipped — only the optional optimization is
        // declined. The scope is armed only when the accepted frontend candidate
        // actually performs verified client-certificate authentication, so a
        // listener with no client-CA bundle (or with no-verify) keeps its
        // existing kTLS eligibility unchanged even under live reload. Deciding
        // it here, before the handshake, keeps the socket pristine.
        // `ktls_handoff_eligible` also refuses when a configured stream plugin
        // can admit an authenticated principal (issue #3816): splice cannot
        // carry the authorization deadline.
        // Decline kTLS handoff for SNI-routed terminating listeners
        // (`shared_port_uses_sni`): `UnbufferedServerConnection` in
        // `ktls_accept.rs` does not expose a post-handshake `server_name()`
        // accessor, so SNI-routed terminating listeners stay on the buffered
        // rustls path where post-handshake `server_name()` verification is
        // enforced. Non-SNI terminating listeners keep full kTLS eligibility.
        let ktls_eligible = ktls_handoff_eligible(
            ktls_enabled,
            is_backend_tls,
            scan_first_bytes_decrypted,
            plugins.as_ref(),
        ) && client_trust_admission.is_none()
            && !shared_port_uses_sni;

        // Frontend TLS failures return before any backend dispatch — no backend
        // circuit-breaker, pool, or socket interaction.
        // The typed `StreamSetupError` carries the kind so
        // `pre_copy_disconnect_cause` reads `Frontend` directly from
        // `StreamSetupKind::FrontendTlsHandshake`, no string match. The accept
        // helper bounds the handshake under the configured timeout so a stalled
        // peer cannot wedge a frontend slot indefinitely.
        let accepted = accept_frontend_tls(
            client_stream,
            tls_config,
            frontend_tls_handshake_timeout_seconds,
            &remote_addr,
            record_mesh_mtls_metric,
            ktls_eligible,
        )
        .await
        .map_err(|e| -> anyhow::Error {
            StreamSetupError::with_source(
                StreamSetupKind::FrontendTlsHandshake,
                format!("from {remote_addr}: {e}"),
                e,
            )
            .into()
        })?;

        let mut tls_stream = match accepted {
            FrontendTlsAccepted::Buffered(tls_stream) => *tls_stream,
            #[cfg(target_os = "linux")]
            FrontendTlsAccepted::Ktls(accepted) => {
                // Kernel-terminated TLS. Peer identity, SNI, and the plugin
                // lifecycle are populated exactly as on the buffered branch;
                // the only difference is that the relay socket is plaintext.
                let mut accepted = *accepted;
                let peer_chain_der = accepted.peer_certificates.take();
                let peer_cert_der = peer_chain_der
                    .as_ref()
                    .and_then(|certs| certs.first().cloned())
                    .map(Arc::new);
                let peer_chain_tail_der = peer_chain_der.and_then(|mut certs| {
                    if certs.len() <= 1 {
                        None
                    } else {
                        certs.remove(0);
                        Some(Arc::new(certs))
                    }
                });
                stream_ctx.tls_client_cert_der = peer_cert_der;
                stream_ctx.tls_client_cert_chain_der = peer_chain_tail_der;
                stream_ctx.sni_hostname = accepted.sni_hostname.take();

                // Mark the connection as TLS-terminated for any first-bytes-aware
                // plugin (see the buffered branch below for the rationale). The
                // decrypted first-bytes read never reaches this branch — it is
                // disqualifying for kTLS — so no application byte is consumed.
                if scan_first_bytes {
                    stream_ctx.first_bytes_kind = Some(StreamBytesKind::DecryptedApp);
                }

                if !plugins.is_empty() {
                    run_tcp_stream_connect_plugins(
                        plugins.as_ref(),
                        stream_ctx,
                        &accepted.stream,
                        proxy_id,
                        remote_addr.ip(),
                        "TCP/TLS",
                        "(TCP/TLS)",
                        // kTLS hands both sockets to the kernel and registers
                        // no session; `ktls_handoff_eligible` already refuses
                        // the handoff for any listener that can admit an
                        // authenticated principal.
                        None,
                    )
                    .await?;
                }

                let policy = accepted.confidentiality;
                break 'frontend_tls (ClientRelayStream::Ktls(accepted.stream, policy), None);
            }
        };

        // Extract peer certificate DER from TLS handshake for plugin use.
        let peer_chain_der = tls_stream.get_ref().1.peer_certificates().map(|certs| {
            certs
                .iter()
                .map(|cert| cert.to_vec())
                .collect::<Vec<Vec<u8>>>()
        });
        // Fail-closed live-verifier fence (issue #3857). LOAD-BEARING on this
        // path: the generation above was captured after the accept loop
        // snapshotted the TLS slot, so a connection can hold a post-withdrawal
        // generation while having handshaked against the withdrawn
        // `ServerConfig`. Re-verifying the presented chain against the verifier
        // published with that generation is what refuses it. A missing chain on
        // an armed listener is untrusted (an armed proxy frontend scope means a
        // client-CA bundle is configured, so client authentication is
        // mandatory). Returns before registration, first-byte inspection, and
        // the stream-connect chain.
        if let Some(admission) = client_trust_admission
            && !crate::tls::client_trust::armed_handshake_der_chain_still_trusted(
                admission.scope(),
                peer_chain_der.as_deref(),
            )
        {
            // The typed client-side `ClientTrustWithdrawn` refusal every later
            // withdrawal fence returns, so disconnect metrics and logs never
            // read it as a TLS error. No session is registered yet, so there
            // is no fence counter to settle.
            return Err(settle_stream_trust_withdrawal(None, &client_trust_settled));
        }
        let peer_cert_der = peer_chain_der
            .as_ref()
            .and_then(|certs| certs.first().cloned())
            .map(Arc::new);
        let peer_chain_tail_der = peer_chain_der.and_then(|mut certs| {
            if certs.len() <= 1 {
                None
            } else {
                certs.remove(0);
                Some(Arc::new(certs))
            }
        });
        stream_ctx.tls_client_cert_der = peer_cert_der;
        stream_ctx.tls_client_cert_chain_der = peer_chain_tail_der;
        let negotiated_sni = tls_stream
            .get_ref()
            .1
            .server_name()
            .and_then(crate::proxy::sni::normalize_received_server_name);
        if shared_port_uses_sni {
            let expected_sni = shared_port_sni
                .as_deref()
                .and_then(crate::proxy::sni::normalize_received_server_name);
            if negotiated_sni != expected_sni {
                return Err(StreamSetupError::new(
                    StreamSetupKind::FrontendTlsHandshake,
                    format!(
                        "from {remote_addr}: TLS handshake server_name disagreed with pre-handshake SNI route selection"
                    ),
                )
                .into());
            }
        }
        stream_ctx.sni_hostname = negotiated_sni;

        // Register immediately after the handshake exposes its verified peer
        // certificate, before decrypted first-byte inspection or stream-connect
        // plugins can admit work. Registration re-checks a withdrawal that
        // raced the handshake; fail that already-retired admission here rather
        // than letting it reach policy evaluation or backend selection.
        let client_trust_guard = client_trust_admission
            .and_then(|admission| admission.register(stream_ctx.tls_client_cert_der.is_some()));
        let trust_session = client_trust_guard.as_ref().map(|guard| guard.session());
        if trust_session.is_some_and(|session| session.is_retired()) {
            return Err(settle_stream_trust_withdrawal(
                trust_session,
                &client_trust_settled,
            ));
        }

        // Mark the connection as TLS-terminated for any first-bytes-aware
        // plugin, even when we don't read application bytes below. This lets a
        // transport-shape guard like `tcp_require_tls` recognize the stream as
        // already-TLS (the handshake proved it) instead of failing closed on the
        // absent bytes.
        if scan_first_bytes {
            stream_ctx.first_bytes_kind = Some(StreamBytesKind::DecryptedApp);
        }

        // Capture the opening *decrypted* application bytes for L7 inspection
        // before on_stream_connect runs, so a plugin can reject before any
        // backend is dialed. This consumes the bytes from the TLS session, so
        // we forward them to the backend below and fall back to a userspace
        // relay (kTLS splice needs the raw, undisturbed TLS record stream).
        //
        // Gated on the decrypted-specific signal: a transport-shape guard like
        // `tcp_require_tls` is already satisfied by the completed handshake, so
        // it must not trigger this blocking read on a server-first backend.
        //
        // Raced against retirement as well (issue #3857): this read waits for
        // the client to speak, and `FERRUM_FRONTEND_TLS_HANDSHAKE_TIMEOUT_SECONDS`
        // can be `0`, so a peer that says nothing would otherwise hold a retired
        // session for as long as it liked. No authorization plan exists yet — it
        // is derived from the post-admission context below — so the deadline
        // input is `None` and a withdrawal is the only interruption possible.
        // Dropping the read discards nothing that was accounted for.
        if scan_first_bytes_decrypted {
            let read = read_decrypted_first_bytes(&mut tls_stream, sni_peek_timeout);
            let prefix = match within_stream_setup_bounds(None, trust_session, read).await {
                Ok(prefix) => prefix,
                Err(_) => {
                    return Err(settle_stream_trust_withdrawal(
                        trust_session,
                        &client_trust_settled,
                    ));
                }
            };
            if !prefix.is_empty() {
                stream_ctx.first_bytes = Some(bytes::Bytes::copy_from_slice(&prefix));
            }
            client_first_bytes_forward = Some(prefix);
        }

        // Run on_stream_connect plugins after TLS handshake so client cert is
        // available. The chain itself races this registered session's
        // retirement (issue #3857): a blocked or slow hook is dropped mid-poll,
        // no later hook runs, and the chain settles its own admission permits
        // and mesh opened/closed finalizer before returning the typed refusal.
        if !plugins.is_empty() {
            run_tcp_stream_connect_plugins(
                plugins.as_ref(),
                stream_ctx,
                tls_stream.get_ref().0,
                proxy_id,
                remote_addr.ip(),
                "TCP/TLS",
                "(TCP/TLS)",
                trust_session
                    .map(|session| StreamConnectTrustFence::new(session, &client_trust_settled)),
            )
            .await?;
        }

        // Backstop for a withdrawal that landed with no chain to interrupt (no
        // configured stream plugin) or in the gap after the chain returned.
        // Settled through the same lifecycle path so permits and the finalizer
        // stay balanced however the fence is reached; the shared latch keeps
        // the fence counter at one per connection. From here every
        // post-admission setup stage runs under `within_stream_setup_bounds`,
        // and the relay wrapper below handles every later withdrawal for the
        // established session.
        if let Some(session) = trust_session
            && session.is_retired()
        {
            return Err(settle_stream_connect_trust_withdrawal(
                stream_ctx,
                StreamConnectTrustFence::new(session, &client_trust_settled),
            ));
        }

        // Wrap the client leg so a withdrawal surfaces as an ordinary
        // client-side transport failure (issue #3857). Routing it through the
        // relay's own error path means byte counters, first-failure attribution,
        // circuit-breaker classification, `on_stream_disconnect`, and the
        // stream summary all complete exactly once through paths that already
        // exist. A connection with no verified client certificate registered
        // nothing above, so the wrapper is a pass-through.
        let fenced = crate::tls::TrustFencedStream::new(tls_stream, trust_session);
        (ClientRelayStream::Tls(Box::new(fenced)), client_trust_guard)
    };

    // Authorization lifetime for the admitted stream session (issue #3816).
    //
    // Computed HERE — immediately after `on_stream_connect` admission, before
    // any post-admission async work — rather than just before the relay. Every
    // stage between admission and the first relayed byte (DNS resolution, retry
    // backoff, backend connect, backend TLS handshake, outbound PROXY framing,
    // and forwarding the inspected client prefix) is asynchronous and can
    // outlast the credential; computing the plan late would let those stages
    // write application bytes to a backend on behalf of an expired credential.
    //
    // `on_stream_connect` ran once at admission and is never repeated, so
    // without this the session would outlive the certificate that admitted it.
    // The bound is the EARLIEST of the accepted credential's own deadline (for
    // `mtls_auth`, the leaf `notAfter`) and the finite authenticated-stream
    // maximum, anchored at admission and never refreshed by relayed bytes,
    // retries, or backoff sleeps.
    // Unauthenticated stream connections get `None` and are unaffected.
    let stream_auth_deadline = admitted_stream_auth_deadline(stream_ctx, start);
    let stream_auth_expired = Arc::new(AtomicBool::new(false));

    // The established transport's retirement handle (issue #3857), borrowed for
    // every post-admission setup stage below. The guard itself stays alive for
    // the whole relay, so the domain entry remains sweepable; this is only a
    // reference to the session it registered. `None` for a plaintext, kTLS, or
    // anonymous-TLS connection — those register nothing and pay nothing.
    let client_trust_session = client_trust_guard.as_ref().map(|guard| guard.session());

    // Helper: record circuit breaker failure for the current target.
    let record_cb_failure =
        |cb_cache: &CircuitBreakerCache, proxy_id: &str, cb_info: &TcpConnCbInfo<'_>| {
            if let Some(cb) = cb_info.cb_probe.current_breaker(
                cb_cache,
                &cb_info.namespace,
                proxy_id,
                cb_info.cb_target_key.as_deref(),
            ) {
                cb.settle(
                    cb_info.cb_probe.take_slot(),
                    BreakerOutcome::Failure {
                        status_code: 502,
                        connection_error: true,
                    },
                );
            }
        };

    // Connection-phase retry loop. Retries DNS resolution + backend connect
    // with a different load-balanced target on each attempt. Once a backend
    // connection is established, bidirectional_copy begins and no further
    // retries are possible (bytes may have been exchanged).
    //
    // Resolve outbound PROXY framing once before the loop — the advertised
    // client/destination 4-tuple does not change across connect retries.
    let outbound_proxy_v2_header = resolve_outbound_proxy_v2_header(
        params.backend_proxy_protocol,
        stream_ctx,
        client_local_addr,
    )?;
    let can_retry = params.retry.is_some_and(|r| r.retry_on_connect_failure);
    let max_retries = params.retry.map(|r| r.max_retries).unwrap_or(0);
    let mut current_host = params.backend_host.clone();
    let mut current_port = params.backend_port;
    let mut current_policy_port = params.backend_policy_port;
    let mut current_cb_info = cb_info;

    let mut attempt = 0u32;
    let backend_addr = loop {
        // Post-admission bounds: re-check at the top of EVERY attempt. Retries,
        // backoff sleeps, and target rotation must not buy an admitted stream
        // any additional authorized lifetime (#3816) — nor any authorized
        // lifetime at all once the operator withdrew the trust decision that
        // admitted it (#3857) — so either one refuses the next attempt before a
        // circuit-breaker probe slot is claimed, a target is selected, or a
        // socket is dialed. Trust is checked first: an authority decision
        // outranks a timer that merely also elapsed. No probe slot is
        // outstanding at this point (each attempt settles its own before
        // `continue`), so nothing has to be released here.
        if client_trust_session.is_some_and(|session| session.is_retired()) {
            return Err(settle_stream_trust_withdrawal(
                client_trust_session,
                &client_trust_settled,
            ));
        }
        if let Some(termination) =
            crate::proxy::auth_lifetime::expired_authorization(stream_auth_deadline)
        {
            return Err(settle_stream_auth_setup_expiry(
                termination,
                stream_ctx,
                &stream_auth_expired,
            ));
        }
        // Circuit breaker check — reject before attempting backend connection if open.
        // Own the admitted probe through setup and relay, including cancellation.
        // A retry rearms the consumed guard on the newly admitted target.
        if let Some(cb_config) = current_cb_info.cb_config {
            match circuit_breaker_cache.can_execute(
                &current_cb_info.namespace,
                proxy_id,
                current_cb_info.cb_target_key.as_deref(),
                cb_config,
            ) {
                Ok((cb, probe_ticket, _admission_generation)) => {
                    if attempt == 0 {
                        current_cb_info.cb_probe =
                            HalfOpenProbeGuard::for_admitted_probe(&cb, probe_ticket);
                    } else {
                        current_cb_info.cb_probe.rearm(&cb, probe_ticket);
                    }
                }
                Err(_) => {
                    if can_retry && attempt < max_retries {
                        // Circuit open on this target — try another
                        if let Some(next) = try_next_enforced_target(
                            &params,
                            proxy,
                            health_checker,
                            &current_host,
                            current_port,
                            current_policy_port,
                            &epoch.load_balancer,
                            mesh_outbound_enforcement,
                            stream_ctx.listen_port,
                            proxy_id,
                            remote_addr.ip(),
                        )? {
                            warn!(
                                proxy_id = %proxy_id,
                                attempt,
                                "TCP circuit breaker open for {}:{}, trying {}:{}",
                                current_host, current_port, next.0, next.1
                            );
                            current_host = next.0;
                            current_port = next.1;
                            current_policy_port = next.2;
                            // Re-arm stream connection accounting on the new target before the
                            // previous guard drops the abandoned one (issue #4514).
                            _lb_guard =
                                arm_lb_guard(&current_host, current_port, current_policy_port);
                            current_cb_info.cb_target_key = params.upstream_id.map(|_| {
                                crate::circuit_breaker::target_key(&current_host, current_port)
                            });
                            // Update backend info to reflect the retry target.
                            backend_info.backend_target =
                                format_backend_target(&current_host, current_port);
                            backend_info.backend_resolved_ip = None;
                            attempt += 1;
                            continue;
                        }
                    }
                    warn!(proxy_id = %proxy_id, client = %remote_addr, "TCP connection rejected: circuit breaker open");
                    return Err(StreamSetupError::new(
                        StreamSetupKind::CircuitBreakerOpen,
                        format!("for {}:{}", current_host, current_port),
                    )
                    .into());
                }
            }
        }

        // Resolve backend IP via DNS, bounded by the admitted stream's
        // authorization lifetime AND by its client-trust retirement: a resolver
        // that stalls (or a chain of resolver retries) must not carry an expired
        // credential — or a withdrawn trust decision — into a backend dial.
        // Awaited in its own statement so the resolver future (which borrows the
        // current target) is dropped before the retry arms below rotate it.
        let resolved_candidates = within_stream_setup_bounds(
            stream_auth_deadline,
            client_trust_session,
            dns_cache.resolve_candidates(
                &current_host,
                params.dns_override,
                params.dns_cache_ttl_seconds,
            ),
        )
        .await;
        let candidates = match resolved_candidates {
            Err(interrupt) => {
                // A HALF_OPEN probe slot claimed by `can_execute` above is
                // released NEUTRALLY: neither an expired client credential nor
                // a withdrawn client-trust decision is a backend outcome, and
                // leaking the slot would wedge the breaker in HALF_OPEN.
                current_cb_info.cb_probe.release_neutral();
                return Err(settle_stream_setup_interrupt(
                    interrupt,
                    stream_ctx,
                    &stream_auth_expired,
                    client_trust_session,
                    &client_trust_settled,
                ));
            }
            Ok(Ok(addresses)) => addresses,
            Ok(Err(e)) => {
                // A backend-egress-policy denial means no backend was dialed, so
                // keep circuit-breaker accounting neutral (a denied literal/rebound
                // target must not trip the breaker as a connect failure). Genuine
                // DNS/transport failures still record a CB failure. Either way we
                // must settle a HALF_OPEN probe slot `can_execute` admitted — a
                // policy denial releases it NEUTRALLY (no count) rather than
                // leaking it, else `half_open_in_flight` stays consumed and the
                // breaker can never recover.
                if crate::dns::is_egress_policy_denial(&e) {
                    current_cb_info.cb_probe.release_neutral();
                } else {
                    record_cb_failure(circuit_breaker_cache, proxy_id, &current_cb_info);
                }
                let setup_err: anyhow::Error = stream_dns_setup_error(&current_host, e);
                if can_retry
                    && attempt < max_retries
                    && let Some(next) = try_next_enforced_target(
                        &params,
                        proxy,
                        health_checker,
                        &current_host,
                        current_port,
                        current_policy_port,
                        &epoch.load_balancer,
                        mesh_outbound_enforcement,
                        stream_ctx.listen_port,
                        proxy_id,
                        remote_addr.ip(),
                    )?
                {
                    warn!(
                        proxy_id = %proxy_id,
                        attempt,
                        "TCP DNS failed for {}:{}, retrying with {}:{}",
                        current_host, current_port, next.0, next.1
                    );
                    current_host = next.0;
                    current_port = next.1;
                    current_policy_port = next.2;
                    // Re-arm stream connection accounting on the new target before the
                    // previous guard drops the abandoned one (issue #4514).
                    _lb_guard = arm_lb_guard(&current_host, current_port, current_policy_port);
                    current_cb_info.cb_target_key = params
                        .upstream_id
                        .map(|_| crate::circuit_breaker::target_key(&current_host, current_port));
                    // Update backend info to reflect the retry target.
                    backend_info.backend_target =
                        format_backend_target(&current_host, current_port);
                    backend_info.backend_resolved_ip = None;
                    attempt += 1;
                    // The backoff is part of the admitted session's setup, so
                    // it is bounded by the same absolute plan — and the same
                    // client-trust retirement — every other setup stage uses.
                    // No circuit-breaker settlement is owed here: this attempt's
                    // outcome already consumed `current_cb_info.cb_probe`, so
                    // no HALF_OPEN probe slot is held across the wait. Nothing
                    // has been written to a backend, so the interruption is
                    // settled exactly once and returned.
                    if let Some(retry_config) = params.retry {
                        let backoff = crate::retry::retry_delay(retry_config, attempt);
                        if let Err(interrupt) = retry_backoff_within_stream_setup_bounds(
                            stream_auth_deadline,
                            client_trust_session,
                            backoff,
                        )
                        .await
                        {
                            return Err(settle_stream_setup_interrupt(
                                interrupt,
                                stream_ctx,
                                &stream_auth_expired,
                                client_trust_session,
                                &client_trust_settled,
                            ));
                        }
                    }
                    continue;
                }
                return Err(setup_err);
            }
        };
        // DestinationRule `connectionPool.tcp.maxConnections` enforcement on
        // the non-passthrough connect path. Checked once per retry attempt
        // so failed dials don't consume slots; the guard's `Drop` impl
        // releases the slot when the relay future ends.
        //
        // The slot is rebuilt on each retry against `current_host` and the
        // current target's policy port, so sibling service-port lanes that
        // share a workload dial port keep independent caps. The actual socket
        // still dials `current_port`. `_backend_inflight_guard_attempt` is
        // shadowed at every loop entry — only the latest successful guard
        // survives past the `break`.
        let current_port_override = resolve_port_override(&params, current_policy_port);
        let backend_inflight_guard_attempt = match acquire_backend_inflight_slot(
            current_port_override,
            metrics,
            &current_host,
            current_policy_port,
        ) {
            Ok(guard) => guard,
            Err(reason) => {
                warn!(
                    proxy_id = %proxy_id,
                    backend = %format_backend_target(&current_host, current_port),
                    reason = %reason,
                    "TCP backend rejected: maxConnections reached"
                );
                // Release any half-open probe slot claimed for this target
                // before retrying (which rearms the guard) or
                // returning (which records no outcome). A gateway-local
                // maxConnections rejection must not leak the probe slot —
                // otherwise a HALF_OPEN breaker stays wedged (always rejecting)
                // until a config reload. This is neutral: the cap is not a
                // backend failure.
                current_cb_info.cb_probe.release_neutral();
                if can_retry
                    && attempt < max_retries
                    && let Some(next) = try_next_enforced_target(
                        &params,
                        proxy,
                        health_checker,
                        &current_host,
                        current_port,
                        current_policy_port,
                        &epoch.load_balancer,
                        mesh_outbound_enforcement,
                        stream_ctx.listen_port,
                        proxy_id,
                        remote_addr.ip(),
                    )?
                {
                    current_host = next.0;
                    current_port = next.1;
                    current_policy_port = next.2;
                    // Re-arm stream connection accounting on the new target before the
                    // previous guard drops the abandoned one (issue #4514).
                    _lb_guard = arm_lb_guard(&current_host, current_port, current_policy_port);
                    current_cb_info.cb_target_key = params
                        .upstream_id
                        .map(|_| crate::circuit_breaker::target_key(&current_host, current_port));
                    backend_info.backend_target =
                        format_backend_target(&current_host, current_port);
                    backend_info.backend_resolved_ip = None;
                    attempt += 1;
                    // The backoff is part of the admitted session's setup, so
                    // it is bounded by the same absolute plan — and the same
                    // client-trust retirement — every other setup stage uses.
                    // No circuit-breaker settlement is owed here: this attempt's
                    // outcome already consumed `current_cb_info.cb_probe`, so
                    // no HALF_OPEN probe slot is held across the wait. Nothing
                    // has been written to a backend, so the interruption is
                    // settled exactly once and returned.
                    if let Some(retry_config) = params.retry {
                        let backoff = crate::retry::retry_delay(retry_config, attempt);
                        if let Err(interrupt) = retry_backoff_within_stream_setup_bounds(
                            stream_auth_deadline,
                            client_trust_session,
                            backoff,
                        )
                        .await
                        {
                            return Err(settle_stream_setup_interrupt(
                                interrupt,
                                stream_ctx,
                                &stream_auth_expired,
                                client_trust_session,
                                &client_trust_settled,
                            ));
                        }
                    }
                    continue;
                }
                return Err(StreamSetupError::with_source(
                    StreamSetupKind::BackendMaxConnectionsExceeded,
                    format!("for {}", format_backend_target(&current_host, current_port)),
                    reason,
                )
                .into());
            }
        };

        // Resolve every attempt from the selected policy lane, including retries
        // after DNS, circuit-breaker, or connection-limit rejection.
        let (backend_connect_timeout_ms, _) =
            tcp_timeout_policy(&params, current_policy_port, proxy, global_tcp_idle_timeout);
        let connect_timeout = Duration::from_millis(backend_connect_timeout_ms);
        // The authenticated TLS name is independent of the socket dial host.
        // Keep the cached verifier (including mesh identity policy) unchanged.
        let tls_server_name = proxy.resolved_tls.sni.as_deref().unwrap_or(&current_host);
        let params_ref = &params;
        let outbound_pp = outbound_proxy_v2_header.as_deref();
        let connect_attempt = crate::dns::connect_candidates(
            &candidates,
            current_port,
            connect_timeout,
            |addr| async move {
                if is_backend_tls {
                    connect_backend_tls_cached(
                        addr,
                        tls_server_name,
                        connect_timeout,
                        cached_backend_tls,
                        params_ref.tcp_fastopen_enabled,
                        overload,
                        current_port_override.and_then(|o| o.tcp_keepalive.as_ref()),
                        proxy_id,
                        outbound_pp,
                    )
                    .await
                    .map(|stream| BackendStream::Tls(Box::new(stream)))
                } else {
                    let mut stream = connect_backend_plain(
                        addr,
                        connect_timeout,
                        params_ref.tcp_fastopen_enabled,
                        overload,
                    )
                    .await?;
                    apply_backend_tcp_keepalive(
                        proxy_id,
                        &stream,
                        current_port_override.and_then(|o| o.tcp_keepalive.as_ref()),
                    );
                    // Plain backends: write PROXY before any application bytes
                    // (including the inspected first-bytes prefix below).
                    if let Some(header) = outbound_pp {
                        write_outbound_proxy_v2_header(&mut stream, header).await?;
                    }
                    Ok(BackendStream::Plain(stream))
                }
            },
        );
        // Bound the whole dial — TCP connect across every candidate, the
        // backend TLS handshake, and the outbound PROXY v2 header write — by
        // the admitted stream's authorization lifetime and by its client-trust
        // retirement. Cancelling the future at either bound is what keeps the
        // outbound PROXY header (the first backend-visible byte on a plain
        // backend) from being written on behalf of an expired credential or a
        // withdrawn trust decision; a half-completed dial is dropped, closing
        // the socket, rather than finished.
        // One clock read for the dial; `least_latency` on streams is otherwise
        // fed only by active health-check probe RTT (issue #4514).
        let dial_started = Instant::now();
        let bounded_connect =
            within_stream_setup_bounds(stream_auth_deadline, client_trust_session, connect_attempt)
                .await;
        let connect_result = match bounded_connect {
            Err(interrupt) => {
                // Health-neutral: release the HALF_OPEN probe slot without
                // recording a backend outcome. `backend_inflight_guard_attempt`
                // is dropped by this return, so the per-target inflight slot is
                // released too.
                current_cb_info.cb_probe.release_neutral();
                return Err(settle_stream_setup_interrupt(
                    interrupt,
                    stream_ctx,
                    &stream_auth_expired,
                    client_trust_session,
                    &client_trust_settled,
                ));
            }
            Ok(result) => result.map_err(|error| match error {
                crate::dns::CandidateConnectError::TimedOut { last_addr } => anyhow::anyhow!(
                    "Backend TCP connect budget exhausted after {}ms (last={})",
                    backend_connect_timeout_ms,
                    last_addr
                ),
                crate::dns::CandidateConnectError::Failed { source, .. } => source,
            }),
        };

        match connect_result {
            Ok((_stream, addr)) => {
                if lb_passive_latency && let Some(balancer) = lb_balancer.as_ref() {
                    balancer.record_latency(
                        &stream_lb_accounting_target(
                            &current_host,
                            current_port,
                            current_policy_port,
                        ),
                        dial_started.elapsed().as_micros() as u64,
                    );
                }
                backend_info.backend_resolved_ip = Some(addr.ip().to_string());
                // Connection succeeded — break out of retry loop with the
                // address, carrying the inflight guard so the per-target
                // counter is decremented at relay exit.
                break (addr, _stream, backend_inflight_guard_attempt);
            }
            Err(e) => {
                if lb_passive_latency && let Some(balancer) = lb_balancer.as_ref() {
                    balancer.record_failed_attempt(&stream_lb_accounting_target(
                        &current_host,
                        current_port,
                        current_policy_port,
                    ));
                }
                record_cb_failure(circuit_breaker_cache, proxy_id, &current_cb_info);
                if can_retry
                    && attempt < max_retries
                    && let Some(next) = try_next_enforced_target(
                        &params,
                        proxy,
                        health_checker,
                        &current_host,
                        current_port,
                        current_policy_port,
                        &epoch.load_balancer,
                        mesh_outbound_enforcement,
                        stream_ctx.listen_port,
                        proxy_id,
                        remote_addr.ip(),
                    )?
                {
                    warn!(
                        proxy_id = %proxy_id,
                        attempt,
                        error = %e,
                        "TCP connect failed to {}:{}, retrying with {}:{}",
                        current_host, current_port, next.0, next.1
                    );
                    current_host = next.0;
                    current_port = next.1;
                    current_policy_port = next.2;
                    // Re-arm stream connection accounting on the new target before the
                    // previous guard drops the abandoned one (issue #4514).
                    _lb_guard = arm_lb_guard(&current_host, current_port, current_policy_port);
                    current_cb_info.cb_target_key = params
                        .upstream_id
                        .map(|_| crate::circuit_breaker::target_key(&current_host, current_port));
                    // Update backend info to reflect the retry target.
                    backend_info.backend_target =
                        format_backend_target(&current_host, current_port);
                    backend_info.backend_resolved_ip = None;
                    attempt += 1;
                    // The backoff is part of the admitted session's setup, so
                    // it is bounded by the same absolute plan — and the same
                    // client-trust retirement — every other setup stage uses.
                    // No circuit-breaker settlement is owed here: this attempt's
                    // outcome already consumed `current_cb_info.cb_probe`, so
                    // no HALF_OPEN probe slot is held across the wait. Nothing
                    // has been written to a backend, so the interruption is
                    // settled exactly once and returned.
                    if let Some(retry_config) = params.retry {
                        let backoff = crate::retry::retry_delay(retry_config, attempt);
                        if let Err(interrupt) = retry_backoff_within_stream_setup_bounds(
                            stream_auth_deadline,
                            client_trust_session,
                            backoff,
                        )
                        .await
                        {
                            return Err(settle_stream_setup_interrupt(
                                interrupt,
                                stream_ctx,
                                &stream_auth_expired,
                                client_trust_session,
                                &client_trust_settled,
                            ));
                        }
                    }
                    continue;
                }
                return Err(e);
            }
        }
    };
    let (_, tcp_idle_timeout_seconds) =
        tcp_timeout_policy(&params, current_policy_port, proxy, global_tcp_idle_timeout);
    let idle_timeout =
        (tcp_idle_timeout_seconds > 0).then(|| Duration::from_secs(tcp_idle_timeout_seconds));
    let (_backend_socket_addr, mut backend_stream, _backend_inflight_guard) = backend_addr;
    let _backend_session_guard = TcpBackendSessionGuard::new(metrics);

    // If first-bytes inspection consumed a decrypted opening prefix from a
    // TLS-terminated client, forward it to the backend now — re-encrypting when
    // the backend leg is TLS — before the relay starts, so no application bytes
    // are lost. Reading plaintext also rules out the zero-copy kTLS splice path,
    // so force the userspace relay for this connection.
    let forwarded_prefix_len = match client_first_bytes_forward.as_deref() {
        Some(prefix) if !prefix.is_empty() => {
            // These are APPLICATION bytes from the client, held in a plain
            // buffer since before admission finished — the one backend-visible
            // side effect that wrapping the client leg cannot reach. Both
            // post-admission bounds are therefore enforced around the write
            // itself: an already-elapsed credential or an already-withdrawn
            // trust decision never forwards them, a write that parks on a
            // non-reading backend is cancelled at the deadline, and the trust
            // fence is re-checked before every poll of the underlying write so
            // a withdrawal racing the write abandons the remainder instead of
            // completing it (issues #3816, #3857).
            // One dynamic writer for both backend legs: the prefix forward runs
            // once per connection on the cold setup path, so the indirection is
            // free and the fence has a single implementation to reason about.
            let writer: &mut (dyn AsyncWrite + Unpin + Send) = match &mut backend_stream {
                BackendStream::Tls(bs) => bs.as_mut(),
                BackendStream::Plain(bs) => bs,
            };
            // Driven through the SAME combined bound every other paired
            // observation uses, so an already-retired session plus an
            // already-elapsed credential reports the operator's withdrawal
            // rather than the timer that merely also fired. The inner
            // `TrustFencedStream` stays: the outer bound decides the cause once
            // per await, the inner fence re-checks before every poll of the
            // underlying write.
            let bounded = forward_inspected_prefix_within_stream_setup_bounds(
                stream_auth_deadline,
                client_trust_session,
                writer,
                prefix,
            )
            .await;
            let write_res = match bounded {
                Err(interrupt) => {
                    // Settle the HALF_OPEN probe slot claimed for the connect
                    // that succeeded above. Neutral: neither an expired client
                    // credential nor a withdrawn client-trust decision is a
                    // backend outcome, so the breaker, passive health, and the
                    // adaptive buffer tracker are all left untouched.
                    current_cb_info.cb_probe.release_neutral();
                    return Err(settle_stream_setup_interrupt(
                        interrupt,
                        stream_ctx,
                        &stream_auth_expired,
                        client_trust_session,
                        &client_trust_settled,
                    ));
                }
                Ok(write_res) => write_res,
            };
            match write_res {
                Ok(()) => {}
                Err(PrefixForwardReject::TrustWithdrawn) => {
                    // Same neutral settlement as an expiry: a withdrawn client
                    // trust decision is a local authorization event, never
                    // evidence about the upstream.
                    current_cb_info.cb_probe.release_neutral();
                    return Err(settle_stream_trust_withdrawal(
                        client_trust_session,
                        &client_trust_settled,
                    ));
                }
                Err(PrefixForwardReject::Io(error)) => {
                    // Genuine backend evidence (the fence did not fire): the
                    // dial succeeded and the backend then failed the first
                    // write, exactly like a failed outbound PROXY header write
                    // or a relay `BackendFailure`. Settle the admitted breaker
                    // ticket as a failure instead of letting the probe guard
                    // release it neutrally on drop.
                    record_cb_failure(circuit_breaker_cache, proxy_id, &current_cb_info);
                    return Err(backend_first_bytes_forward_error(error));
                }
            }
            prefix.len() as u64
        }
        _ => 0,
    };

    // Final pre-relay gate. The dial, handshake, and prefix forward are each
    // bounded above; this catches a bound that fired in the gap between them
    // (or one that was already elapsed / already withdrawn when a stream with
    // no inspected prefix reached here) before the relay moves a single byte.
    // Trust first, for the same reason it leads every other pairing.
    if client_trust_session.is_some_and(|session| session.is_retired()) {
        current_cb_info.cb_probe.release_neutral();
        return Err(settle_stream_trust_withdrawal(
            client_trust_session,
            &client_trust_settled,
        ));
    }
    if let Some(termination) =
        crate::proxy::auth_lifetime::expired_authorization(stream_auth_deadline)
    {
        current_cb_info.cb_probe.release_neutral();
        return Err(settle_stream_auth_setup_expiry(
            termination,
            stream_ctx,
            &stream_auth_expired,
        ));
    }

    // Start bidirectional copy. From here, no retries — bytes may be exchanged.
    let mut used_splice = false;
    let copy_result = match client_stream {
        // Defensive invariant, not a live path. A kernel-TLS frontend leg is
        // relayed by `splice(2)`, which owns the sockets and cannot be wrapped
        // by `AuthorizationDeadlineStream`. `ktls_handoff_eligible` therefore
        // refuses the handoff BEFORE the handshake for any listener carrying a
        // plugin that can admit an authenticated principal, so such a
        // connection reaches the `ClientRelayStream::Tls` arm below on the
        // buffered userspace path and is relayed normally with its deadline.
        //
        // Reaching here would mean a plugin admitted a principal without
        // declaring `admits_authenticated_stream_principal`. That is a
        // composition bug, and the only safe response is to fail closed rather
        // than relay an authenticated session with no authorization bound: the
        // session cannot be converted back to userspace TLS at this point.
        #[cfg(target_os = "linux")]
        ClientRelayStream::Ktls(..) if stream_auth_deadline.is_some() => {
            used_splice = false;
            authenticated_ktls_relay_fail_closed()
        }
        ClientRelayStream::Tls(tls_stream) => {
            // Userspace rustls relay. This is the fallback for every kTLS
            // refusal (non-Linux, TLS 1.3, unsupported/unprobed cipher, kernel
            // setup failure, decrypted first-bytes inspection) as well as the
            // only path for TLS backends. Never splice a TLS stream that the
            // kernel does not own.
            let tls_stream = *tls_stream;
            let buf_size = match &backend_stream {
                BackendStream::Tls(_) => {
                    adaptive_buffer.get_tls_relay_buffer_size(&proxy.namespace, proxy_id)
                }
                BackendStream::Plain(_) => {
                    adaptive_buffer.get_buffer_size(&proxy.namespace, proxy_id)
                }
            };
            // Wrap the frontend leg when the session carries an authorization
            // deadline. Expiry surfaces to the relay as an ordinary client-side
            // transport failure, so byte counters, first-failure attribution,
            // circuit-breaker classification, `on_stream_disconnect`, and the
            // stream transaction summary all run exactly once through their
            // existing paths and the backend direction is drained under the
            // relay's own bounded grace window.
            let client_leg = match stream_auth_deadline {
                Some(plan) => StreamClientLeg::Deadline(AuthorizationDeadlineStream::new(
                    tls_stream,
                    plan.at,
                    Arc::clone(&stream_auth_expired),
                )),
                None => StreamClientLeg::Plain(tls_stream),
            };
            match (client_leg, backend_stream) {
                (StreamClientLeg::Plain(cs), BackendStream::Tls(bs)) => {
                    bidirectional_copy(
                        cs,
                        bs,
                        idle_timeout,
                        half_close_cap,
                        backend_read_timeout,
                        backend_write_timeout,
                        buf_size,
                        None,
                    )
                    .await
                }
                (StreamClientLeg::Plain(cs), BackendStream::Plain(bs)) => {
                    bidirectional_copy(
                        cs,
                        bs,
                        idle_timeout,
                        half_close_cap,
                        backend_read_timeout,
                        backend_write_timeout,
                        buf_size,
                        None,
                    )
                    .await
                }
                (StreamClientLeg::Deadline(cs), BackendStream::Tls(bs)) => {
                    bidirectional_copy(
                        cs,
                        bs,
                        idle_timeout,
                        half_close_cap,
                        backend_read_timeout,
                        backend_write_timeout,
                        buf_size,
                        stream_auth_deadline.map(|plan| AuthorizationCopyBound {
                            at: plan.at,
                            expired: Arc::clone(&stream_auth_expired),
                        }),
                    )
                    .await
                }
                (StreamClientLeg::Deadline(cs), BackendStream::Plain(bs)) => {
                    bidirectional_copy(
                        cs,
                        bs,
                        idle_timeout,
                        half_close_cap,
                        backend_read_timeout,
                        backend_write_timeout,
                        buf_size,
                        stream_auth_deadline.map(|plan| AuthorizationCopyBound {
                            at: plan.at,
                            expired: Arc::clone(&stream_auth_expired),
                        }),
                    )
                    .await
                }
            }
        }
        #[cfg(target_os = "linux")]
        ClientRelayStream::Ktls(client_stream, ktls_policy) => {
            // The kernel TLS ULP owns this socket's record layer: reads yield
            // decrypted application bytes and writes are encrypted on the way
            // out. That makes the frontend leg indistinguishable from a plain
            // socket to the relay, so `splice(2)` is legal against a plain
            // backend.
            let buf_size = adaptive_buffer.get_buffer_size(&proxy.namespace, proxy_id);
            match backend_stream {
                BackendStream::Plain(bs) => {
                    used_splice = true;
                    bidirectional_splice(
                        client_stream,
                        bs,
                        idle_timeout,
                        half_close_cap,
                        backend_read_timeout,
                        backend_write_timeout,
                        buf_size,
                        Some(ktls_policy),
                    )
                    .await
                }
                BackendStream::Tls(_bs) => {
                    // Not reachable today: `ktls_eligible` requires a plain
                    // backend. If that gate ever widens, fail closed rather
                    // than relay a kernel-TLS socket through `bidirectional_copy`,
                    // which enforces neither the TLS close handshake nor the
                    // traffic-key confidentiality budget.
                    used_splice = false;
                    let error = anyhow::anyhow!(
                        "kTLS client leg cannot be relayed to a TLS backend: the userspace \
                         copy path enforces neither the close handshake nor the traffic-key \
                         confidentiality limit"
                    );
                    StreamCopyResult {
                        bytes_client_to_backend: 0,
                        bytes_backend_to_client: 0,
                        first_failure: Some((
                            Direction::Unknown,
                            classify_stream_error(&error),
                            None,
                            error.to_string(),
                        )),
                    }
                }
            }
        }
        ClientRelayStream::Plain(client_stream) => {
            let buf_size = adaptive_buffer.get_buffer_size(&proxy.namespace, proxy_id);
            match (stream_auth_deadline, backend_stream) {
                (Some(plan), BackendStream::Tls(bs)) => {
                    used_splice = false;
                    bidirectional_copy_with_stream_auth(
                        client_stream,
                        bs,
                        StreamAuthCopyParams {
                            idle_timeout,
                            half_close_cap,
                            backend_read_timeout,
                            backend_write_timeout,
                            buf_size,
                            plan,
                            expired: Arc::clone(&stream_auth_expired),
                        },
                    )
                    .await
                }
                (Some(plan), BackendStream::Plain(bs)) => {
                    // An admitted plaintext identity never takes splice/IORING:
                    // the kernel owns the sockets and cannot carry the session's
                    // authorization deadline (issue #3816).
                    used_splice = false;
                    bidirectional_copy_with_stream_auth(
                        client_stream,
                        bs,
                        StreamAuthCopyParams {
                            idle_timeout,
                            half_close_cap,
                            backend_read_timeout,
                            backend_write_timeout,
                            buf_size,
                            plan,
                            expired: Arc::clone(&stream_auth_expired),
                        },
                    )
                    .await
                }
                (None, BackendStream::Tls(bs)) => {
                    used_splice = false;
                    bidirectional_copy(
                        client_stream,
                        bs,
                        idle_timeout,
                        half_close_cap,
                        backend_read_timeout,
                        backend_write_timeout,
                        buf_size,
                        None,
                    )
                    .await
                }
                (None, BackendStream::Plain(bs)) => {
                    // On Linux, use splice(2) for zero-copy relay when both sides
                    // are raw TCP (no frontend TLS, no backend TLS) AND the
                    // session is unauthenticated. When io_uring is enabled, use
                    // IORING_OP_SPLICE on blocking threads. Both splice paths
                    // enforce backend_{read,write}_timeout_ms via per-direction
                    // watermarks inside their loops.
                    debug_assert!(tcp_plain_splice_eligible(stream_auth_deadline));
                    #[cfg(target_os = "linux")]
                    {
                        used_splice = true;
                        if io_uring_splice_enabled {
                            bidirectional_splice_io_uring_bounded_or_async(
                                client_stream,
                                bs,
                                idle_timeout,
                                half_close_cap,
                                backend_read_timeout,
                                backend_write_timeout,
                                buf_size,
                            )
                            .await
                        } else {
                            bidirectional_splice(
                                client_stream,
                                bs,
                                idle_timeout,
                                half_close_cap,
                                backend_read_timeout,
                                backend_write_timeout,
                                buf_size,
                                None,
                            )
                            .await
                        }
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        used_splice = false;
                        bidirectional_copy(
                            client_stream,
                            bs,
                            idle_timeout,
                            half_close_cap,
                            backend_read_timeout,
                            backend_write_timeout,
                            buf_size,
                            None,
                        )
                        .await
                    }
                }
            }
        }
    };

    publish_stream_tcp_auth_termination(stream_auth_deadline, &stream_auth_expired, stream_ctx);

    // Record adaptive buffer stats for the TLS/non-passthrough path.
    // Only feed SUCCESSFUL relay sizes into the adaptive buffer tracker — see
    // the passthrough-path site above for the full rationale. Failed relays
    // contribute zero/partial-byte samples that would poison the EWMA during
    // outage bursts.
    if copy_result.first_failure.is_none() {
        adaptive_buffer.record_connection(
            &proxy.namespace,
            proxy_id,
            copy_result
                .bytes_client_to_backend
                .saturating_add(copy_result.bytes_backend_to_client),
        );
    }

    // Record circuit breaker outcome from the typed relay ending (#7030), the
    // same settlement the passthrough relay above makes.
    if let Some(cb) = current_cb_info.cb_probe.current_breaker(
        circuit_breaker_cache,
        &current_cb_info.namespace,
        proxy_id,
        current_cb_info.cb_target_key.as_deref(),
    ) {
        cb.settle(
            current_cb_info.cb_probe.take_slot(),
            RelayEndReason::from_first_failure(copy_result.first_failure.as_ref())
                .breaker_outcome(),
        );
    }

    Ok(TcpConnectionSuccess {
        // Include the inspected prefix forwarded out-of-band above so the
        // client→backend byte count in the transaction summary stays accurate.
        bytes_in: copy_result
            .bytes_client_to_backend
            .saturating_add(forwarded_prefix_len),
        bytes_out: copy_result.bytes_backend_to_client,
        duration: start.elapsed(),
        splice_used: used_splice,
        first_failure: copy_result.first_failure,
    })
}

/// Return source-IP evidence only from the stream context's authoritative
/// client identity. The accept path sets `client_ip` to a trusted PROXY source
/// only after validating the direct peer; otherwise it is the socket peer.
/// Parsing also folds IPv4-mapped IPv6 before CIDR matching.
#[inline]
fn authoritative_stream_match_source_ip(
    stream_ctx: &StreamConnectionContext,
) -> Option<std::net::IpAddr> {
    stream_ctx.canonical_client_ip()
}

fn mesh_tcp_protocol_label(backend_scheme: BackendScheme) -> &'static str {
    if matches!(backend_scheme, BackendScheme::Tcps) {
        PROTOCOL_TCP_TLS
    } else {
        PROTOCOL_TCP
    }
}

fn enforce_mesh_tcp_outbound_target(
    enforcement: Option<&Arc<MeshOutboundEnforcement>>,
    listen_port: u16,
    backend_host: &str,
    backend_port: u16,
    backend_scheme: BackendScheme,
    proxy_id: &str,
    client_ip: IpAddr,
) -> Result<(), anyhow::Error> {
    let Some(enforcement) = enforcement else {
        return Ok(());
    };
    let protocol_label = mesh_tcp_protocol_label(backend_scheme);
    match enforcement.check_destination(listen_port, backend_host, backend_port) {
        Decision::Admit => {
            enforcement.record_stream_decision(protocol_label, Decision::Admit);
            Ok(())
        }
        Decision::Deny => {
            enforcement.record_stream_decision(protocol_label, Decision::Deny);
            warn!(
                proxy_id = %proxy_id,
                client = %client_ip,
                listen_port = listen_port,
                backend_target = %format_backend_target(backend_host, backend_port),
                protocol = protocol_label,
                "Mesh REGISTRY_ONLY: rejecting TCP egress to unadmitted destination"
            );
            Err(
                StreamSetupError::new(StreamSetupKind::RejectedByPlugin, "(mesh REGISTRY_ONLY)")
                    .into(),
            )
        }
        Decision::Skip => Ok(()),
    }
}

type TcpResolvedBackendTarget = (String, u16, u16, Option<u16>, Option<u16>);

/// Resolve the backend target — either direct from proxy config or via load balancer.
///
/// Per-port DestinationRule policy (LB algorithm, locality-LB) is engaged only when
/// every upstream target shares a single dispatch port (a non-zero
/// `initial_dispatch_port_override`) — the same pre-selection semantics the HTTP
/// dispatch path uses for single-port upstreams. The HTTP path's `backend_port`
/// fallback (`backend_dispatch::initial_dispatch_port`) is deliberately NOT used
/// here: for a stream proxy referencing an upstream, `backend_port` is a
/// placeholder, and a coincidental match with one overridden port of a mixed-port
/// upstream would silently pin selection to that port's targets.
///
/// Returns `(host, port, policy_port, port_lane, health_port_scope)` where
/// `port_lane` is the engaged per-port selection lane (if any) — connection-phase
/// retries must rotate inside the same lane (`try_next_target`). `health_port_scope`
/// records the per-port health/ejection scope independently from lane selection.
/// Stream target selection respects active health checks and passive ejection
/// state recorded by HTTP-family traffic.
///
/// A selected target that requires a transport other than a plain TCP
/// connection is refused ([`StreamSetupKind::TargetTransportRequired`]): its
/// host and port must not be dialed directly.
fn resolve_backend_target(
    proxy: &Proxy,
    lb_snapshot: &LoadBalancerCacheInner,
    health_checker: &HealthChecker,
    lb_hash_key: &str,
) -> Result<TcpResolvedBackendTarget, anyhow::Error> {
    if let Some(upstream_id) = &proxy.upstream_id {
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
        // TCP selects inside the route's `upstream_subset`, so the shared lane
        // policy sees that subset; UDP/DTLS and mesh egress pass `None`.
        let port_lane = crate::proxy::backend_dispatch::stream_port_lane(
            proxy,
            lb_snapshot,
            upstream_id,
            health_port_scope,
            proxy.upstream_subset.as_deref(),
        )
        .map_err(|refusal| tcp_port_lane_refusal(proxy, override_port, refusal))?;
        let health_ctx = crate::proxy::backend_dispatch::health_context_for_selection(
            proxy,
            health_checker,
            lb_snapshot,
            upstream_id,
            health_port_scope,
        );

        let selection = if let Some(subset_name) = proxy.upstream_subset.as_deref() {
            if let Some(port) = port_lane {
                LoadBalancerCache::select_target_for_port_subset_from(
                    lb_snapshot,
                    &proxy.namespace,
                    upstream_id,
                    lb_hash_key,
                    port,
                    subset_name,
                    Some(&health_ctx),
                )
            } else {
                LoadBalancerCache::select_target_subset_from(
                    lb_snapshot,
                    &proxy.namespace,
                    upstream_id,
                    lb_hash_key,
                    subset_name,
                    Some(&health_ctx),
                )
            }
        } else if let Some(port) = port_lane {
            LoadBalancerCache::select_target_for_port_from(
                lb_snapshot,
                &proxy.namespace,
                upstream_id,
                lb_hash_key,
                port,
                Some(&health_ctx),
            )
        } else {
            LoadBalancerCache::select_target_from(
                lb_snapshot,
                &proxy.namespace,
                upstream_id,
                lb_hash_key,
                Some(&health_ctx),
            )
        }
        .ok_or_else(|| -> anyhow::Error {
            let scope = proxy
                .upstream_subset
                .as_deref()
                .map(|subset| format!("for upstream {upstream_id} subset {subset}"))
                .unwrap_or_else(|| format!("for upstream {upstream_id}"));
            StreamSetupError::new(StreamSetupKind::NoHealthyTargets, scope).into()
        })?;
        crate::proxy::backend_dispatch::admit_stream_target(upstream_id, &selection.target)?;
        Ok((
            selection.target.host.clone(),
            selection.target.port,
            selection.target.dispatch_policy_port(),
            port_lane,
            health_port_scope,
        ))
    } else {
        Ok((
            proxy.backend_host.clone(),
            proxy.backend_port,
            proxy.backend_port,
            None,
            None,
        ))
    }
}

/// Map a refused per-port lane onto the TCP stream-setup error surface.
fn tcp_port_lane_refusal(
    proxy: &Proxy,
    port: u16,
    refusal: crate::proxy::backend_dispatch::StreamPortLaneRefusal,
) -> anyhow::Error {
    use crate::proxy::backend_dispatch::StreamPortLaneRefusal;
    // Both arms name the route's own scheme (`tcp` or `tcps`) so an operator
    // reading a TLS-origination refusal is not told it was plain TCP.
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

fn stream_lb_hash_key_for_client_ip(ip: std::net::IpAddr) -> String {
    crate::util::client_identity::canonical_ip_string(ip)
}

#[cfg(test)]
mod backend_target_selection_tests {
    use super::*;
    use crate::config::types::UpstreamTarget;
    use serde_json::json;
    use std::collections::HashMap;

    fn proxy_with_subset(subset: Option<&str>) -> Proxy {
        serde_json::from_value(json!({
            "id": "tcp-proxy",
            "backend_host": "unused.local",
            "backend_port": 0,
            "backend_scheme": "tcp",
            "listen_port": 7000,
            "upstream_id": "orders",
            "upstream_subset": subset,
        }))
        .expect("proxy should deserialize")
    }

    fn config_with_subset() -> GatewayConfig {
        serde_json::from_value(json!({
            "version": "1",
            "proxies": [],
            "consumers": [],
            "plugin_configs": [],
            "upstreams": [{
                "id": "orders",
                "targets": [
                    {
                        "host": "stable.local",
                        "port": 1001,
                        "tags": { "version": "stable" }
                    },
                    {
                        "host": "canary.local",
                        "port": 1002,
                        "tags": { "version": "canary" }
                    }
                ],
                "subsets": [{
                    "name": "canary",
                    "labels": { "version": "canary" }
                }]
            }]
        }))
        .expect("gateway config should deserialize")
    }

    fn config_with_two_targets() -> GatewayConfig {
        serde_json::from_value(json!({
            "version": "1",
            "proxies": [],
            "consumers": [],
            "plugin_configs": [],
            "upstreams": [{
                "id": "orders",
                "targets": [
                    { "host": "allowed.local", "port": 5432 },
                    { "host": "blocked.local", "port": 5432 }
                ]
            }]
        }))
        .expect("gateway config should deserialize")
    }

    fn retry_params<'p>() -> TcpConnParams<'p> {
        TcpConnParams {
            backend_host: "allowed.local".to_string(),
            backend_port: 5432,
            backend_policy_port: 5432,
            backend_scheme: BackendScheme::Tcp,
            dns_override: None,
            dns_cache_ttl_seconds: None,
            backend_read_timeout_ms: 0,
            backend_write_timeout_ms: 0,
            tcp_half_close_max_wait_seconds: 0,
            retry: None,
            upstream_id: Some("orders"),
            upstream_subset: None,
            lb_hash_key: "192.0.2.10".to_string(),
            passthrough: false,
            tcp_fastopen_enabled: false,
            dispatch_port_overrides: None,
            lb_port_lane: None,
            health_port_scope: None,
            backend_proxy_protocol: None,
        }
    }

    #[test]
    fn tcp_retry_timeouts_follow_current_policy_port() {
        let mut proxy = proxy_with_subset(None);
        proxy.backend_connect_timeout_ms = 5_000;
        proxy.tcp_idle_timeout_seconds = Some(300);
        proxy.dispatch_port_overrides = Some(HashMap::from([
            (
                6379,
                crate::config::types::ResolvedPortOverride {
                    connect_timeout_ms: Some(9_000),
                    tcp_idle_timeout_seconds: Some(0),
                    ..Default::default()
                },
            ),
            (
                6380,
                crate::config::types::ResolvedPortOverride {
                    connect_timeout_ms: Some(250),
                    tcp_idle_timeout_seconds: Some(2),
                    ..Default::default()
                },
            ),
        ]));
        let mut params = retry_params();
        params.backend_policy_port = 6379;
        params.dispatch_port_overrides = proxy.dispatch_port_overrides.as_ref();

        assert_eq!(
            tcp_timeout_policy(&params, params.backend_policy_port, &proxy, 600),
            (9_000, 0)
        );

        params.backend_policy_port = 6380;
        assert_eq!(
            tcp_timeout_policy(&params, params.backend_policy_port, &proxy, 600),
            (250, 2)
        );

        params.backend_policy_port = 6381;
        assert_eq!(
            tcp_timeout_policy(&params, params.backend_policy_port, &proxy, 600),
            (5_000, 300),
            "a lane without overrides must not inherit the initial target's values"
        );
    }

    #[test]
    fn stream_lb_hash_key_canonicalizes_ipv4_mapped_clients() {
        let mapped: std::net::IpAddr = "::ffff:192.0.2.10".parse().expect("mapped IPv4");
        let plain: std::net::IpAddr = "192.0.2.10".parse().expect("plain IPv4");
        let v6: std::net::IpAddr = "2001:db8::10".parse().expect("plain IPv6");

        assert_eq!(
            stream_lb_hash_key_for_client_ip(mapped),
            stream_lb_hash_key_for_client_ip(plain),
            "IPv4-mapped clients must hash like their plain IPv4 form"
        );
        assert_eq!(stream_lb_hash_key_for_client_ip(v6), "2001:db8::10");
    }

    fn enforcement(entries: &[&str]) -> std::sync::Arc<MeshOutboundEnforcement> {
        let registry = crate::plugins::mesh::outbound_registry::OutboundRegistry::new(&json!({
            "registry": entries
        }))
        .expect("valid registry");
        std::sync::Arc::new(MeshOutboundEnforcement::from_registry(
            "default",
            vec![15001],
            registry,
        ))
    }

    #[test]
    fn resolve_backend_target_honors_upstream_subset() {
        let config = config_with_subset();
        let cache = LoadBalancerCache::new(&config);
        let snapshot = cache.load();
        let proxy = proxy_with_subset(Some("canary"));

        let (host, port, policy_port, port_lane, _) =
            resolve_backend_target(&proxy, &snapshot, &HealthChecker::new(), "192.0.2.10")
                .expect("target selected");

        assert_eq!(host, "canary.local");
        assert_eq!(port, 1002);
        assert_eq!(policy_port, 1002);
        assert_eq!(port_lane, None, "no port override configured");
    }

    #[test]
    fn resolve_backend_target_errors_for_unknown_subset() {
        let config = config_with_subset();
        let cache = LoadBalancerCache::new(&config);
        let snapshot = cache.load();
        let proxy = proxy_with_subset(Some("missing"));

        let err = resolve_backend_target(&proxy, &snapshot, &HealthChecker::new(), "192.0.2.10")
            .expect_err("missing subset rejected");

        assert!(err.to_string().contains("subset missing"));
    }

    #[test]
    fn resolve_backend_target_skips_active_unhealthy_targets() {
        let mut config = config_with_two_targets();
        config.upstreams[0].algorithm = crate::config::types::LoadBalancerAlgorithm::RoundRobin;
        let unhealthy_target = config.upstreams[0].targets[0].clone();
        let cache = LoadBalancerCache::new(&config);
        let snapshot = cache.load();
        let mut proxy = proxy_with_subset(None);
        proxy.upstream_id = Some("orders".to_string());
        let health_checker = HealthChecker::new();
        health_checker.active_unhealthy_targets.insert(
            crate::load_balancer::target_key("ferrum|orders", &unhealthy_target),
            1,
        );

        let (host, port, _, _, _) =
            resolve_backend_target(&proxy, &snapshot, &health_checker, "192.0.2.10")
                .expect("healthy target selected");

        assert_eq!(host, "blocked.local");
        assert_eq!(port, 5432);
    }

    #[test]
    fn resolve_backend_target_skips_passively_ejected_targets() {
        let mut config = config_with_two_targets();
        config.upstreams[0].algorithm = crate::config::types::LoadBalancerAlgorithm::RoundRobin;
        let unhealthy_target = config.upstreams[0].targets[0].clone();
        let cache = LoadBalancerCache::new(&config);
        let snapshot = cache.load();
        let mut proxy = proxy_with_subset(None);
        proxy.id = "orders-stream".to_string();
        proxy.upstream_id = Some("orders".to_string());
        let health_checker = HealthChecker::new();
        let passive = crate::config::types::PassiveHealthCheck {
            unhealthy_threshold: 1,
            ..Default::default()
        };
        health_checker.report_response(
            &proxy.namespace,
            &proxy.id,
            "tcp-upstream",
            &unhealthy_target,
            500,
            false,
            Some(&passive),
        );

        let (host, port, _, _, _) =
            resolve_backend_target(&proxy, &snapshot, &health_checker, "192.0.2.10")
                .expect("healthy target selected");

        assert_eq!(host, "blocked.local");
        assert_eq!(port, 5432);
    }

    #[test]
    fn tcp_retry_target_is_checked_against_mesh_registry() {
        let config = config_with_two_targets();
        let cache = LoadBalancerCache::new(&config);
        let snapshot = cache.load();
        let params = retry_params();
        let proxy = proxy_with_subset(None);
        let health_checker = HealthChecker::new();
        let enforcement = enforcement(&["allowed.local:5432"]);

        let err = try_next_enforced_target(
            &params,
            &proxy,
            &health_checker,
            "allowed.local",
            5432,
            5432,
            &snapshot,
            Some(&enforcement),
            15001,
            "tcp-proxy",
            "127.0.0.1".parse().unwrap(),
        )
        .expect_err("unadmitted retry target must fail closed");

        assert!(err.to_string().contains("mesh REGISTRY_ONLY"));
    }

    #[test]
    fn tcp_retry_target_skips_mesh_registry_on_non_capture_listener() {
        let config = config_with_two_targets();
        let cache = LoadBalancerCache::new(&config);
        let snapshot = cache.load();
        let params = retry_params();
        let proxy = proxy_with_subset(None);
        let health_checker = HealthChecker::new();
        let enforcement = enforcement(&["allowed.local:5432"]);

        let (host, port, policy_port) = try_next_enforced_target(
            &params,
            &proxy,
            &health_checker,
            "allowed.local",
            5432,
            5432,
            &snapshot,
            Some(&enforcement),
            8080,
            "tcp-proxy",
            "127.0.0.1".parse().unwrap(),
        )
        .expect("non-capture listener should skip enforcement")
        .expect("alternate target should be selected");

        assert_eq!(host, "blocked.local");
        assert_eq!(port, 5432);
        assert_eq!(policy_port, 5432);
    }

    #[test]
    fn tcp_retry_exclusion_uses_current_policy_port() {
        let mut config = config_with_two_targets();
        config.upstreams[0].targets = vec![
            UpstreamTarget {
                host: "shared.local".into(),
                port: 6380,
                service_port_policy_key: Some(6379),
                weight: 1,
                tags: HashMap::new(),
                locality: None,
                path: None,
            },
            UpstreamTarget {
                host: "shared.local".into(),
                port: 6380,
                service_port_policy_key: Some(6381),
                weight: 1,
                tags: HashMap::new(),
                locality: None,
                path: None,
            },
        ];
        let cache = LoadBalancerCache::new(&config);
        let snapshot = cache.load();
        let params = retry_params();
        let proxy = proxy_with_subset(None);
        let health_checker = HealthChecker::new();

        let next = try_next_target(
            &params,
            &proxy,
            &health_checker,
            "shared.local",
            6380,
            6379,
            &snapshot,
        );

        assert!(
            next.is_some(),
            "the sibling policy lane remains selectable when excluding lane 6379"
        );
        let (host, port, policy_port) = next.expect("sibling lane selected");
        assert_eq!(host, "shared.local");
        assert_eq!(port, 6380);
        assert_eq!(policy_port, 6381);

        assert!(
            try_next_target(
                &params,
                &proxy,
                &health_checker,
                "shared.local",
                6380,
                6381,
                &snapshot
            )
            .is_some(),
            "lane 6379 remains selectable when excluding lane 6381"
        );
    }

    /// Ordinary configured targets carry `service_port_policy_key = None` while
    /// TCP reconstructs the exclude with `Some(effective_policy_port)`. Full
    /// sticky-identity equality would miss the just-tried entry; endpoint-lane
    /// matching via `dispatch_policy_port()` must still rotate away.
    #[test]
    fn tcp_retry_excludes_none_policy_key_via_effective_lane() {
        let mut config = config_with_two_targets();
        config.upstreams[0].algorithm = crate::config::types::LoadBalancerAlgorithm::RoundRobin;
        let configured = config.upstreams[0].targets[0].clone();
        assert!(
            configured.service_port_policy_key.is_none(),
            "fixture must use an ordinary None policy key"
        );
        assert_eq!(configured.dispatch_policy_port(), 5432);

        let cache = LoadBalancerCache::new(&config);
        let snapshot = cache.load();
        let params = retry_params();
        let proxy = proxy_with_subset(None);
        let health_checker = HealthChecker::new();

        // Reconstruct the TCP exclude the same way try_next_target does:
        // Some(policy_port) against configured None.
        let exclude = UpstreamTarget {
            host: "allowed.local".into(),
            port: 5432,
            service_port_policy_key: Some(5432),
            weight: 1,
            path: None,
            tags: HashMap::new(),
            locality: None,
        };
        assert!(
            !crate::load_balancer::same_sticky_identity(&configured, &exclude),
            "sticky identity must not equate None-keyed configured target with Some(port) reconstruct"
        );

        let next = LoadBalancerCache::select_next_target_excluding_endpoint_lane_from(
            &snapshot,
            "ferrum",
            "orders",
            "retry",
            RetryCandidateFilter::excluding(&exclude),
            None,
        )
        .expect("endpoint-lane exclude must recognize the None-keyed target");
        assert_eq!(next.host, "blocked.local");
        assert_eq!(next.port, 5432);

        let (host, port, policy_port) = try_next_target(
            &params,
            &proxy,
            &health_checker,
            "allowed.local",
            5432,
            5432,
            &snapshot,
        )
        .expect("try_next_target must rotate via endpoint-lane exclude");
        assert_eq!(host, "blocked.local");
        assert_eq!(port, 5432);
        assert_eq!(policy_port, 5432);
    }

    /// Same dial endpoint and policy lane, distinct Service identity tags:
    /// TCP retains only the endpoint/lane tuple, so both ambiguous entries must
    /// be excluded (fail closed) rather than pretending empty reconstructed
    /// tags identify one of them.
    #[test]
    fn tcp_retry_excludes_ambiguous_same_endpoint_lane_identities() {
        let mut config = config_with_two_targets();
        config.upstreams[0].algorithm = crate::config::types::LoadBalancerAlgorithm::RoundRobin;
        config.upstreams[0].targets = vec![
            UpstreamTarget {
                host: "shared.local".into(),
                port: 5432,
                service_port_policy_key: None,
                weight: 1,
                tags: HashMap::from([(
                    crate::config::types::UPSTREAM_TARGET_SERVICE_NAME_TAG.to_string(),
                    "svc-a".to_string(),
                )]),
                locality: None,
                path: None,
            },
            UpstreamTarget {
                host: "shared.local".into(),
                port: 5432,
                service_port_policy_key: None,
                weight: 1,
                tags: HashMap::from([(
                    crate::config::types::UPSTREAM_TARGET_SERVICE_NAME_TAG.to_string(),
                    "svc-b".to_string(),
                )]),
                locality: None,
                path: None,
            },
            UpstreamTarget {
                host: "other.local".into(),
                port: 5432,
                service_port_policy_key: None,
                weight: 1,
                tags: HashMap::new(),
                locality: None,
                path: None,
            },
        ];
        let cache = LoadBalancerCache::new(&config);
        let snapshot = cache.load();
        let params = retry_params();
        let proxy = proxy_with_subset(None);
        let health_checker = HealthChecker::new();

        let (host, port, policy_port) = try_next_target(
            &params,
            &proxy,
            &health_checker,
            "shared.local",
            5432,
            5432,
            &snapshot,
        )
        .expect("alternate host outside the excluded lane must remain selectable");
        assert_eq!(host, "other.local");
        assert_eq!(port, 5432);
        assert_eq!(policy_port, 5432);

        // Only the ambiguous shared.local lane remains — rotation must stop.
        let mut only_shared = config;
        only_shared.upstreams[0].targets.truncate(2);
        let cache = LoadBalancerCache::new(&only_shared);
        let snapshot = cache.load();
        assert_eq!(
            try_next_target(
                &params,
                &proxy,
                &health_checker,
                "shared.local",
                5432,
                5432,
                &snapshot,
            ),
            None,
            "ambiguous same-endpoint/lane entries must not be reselected"
        );
    }

    /// One tag of each transport that a plain TCP connection cannot provide.
    fn transport_tags() -> [(&'static str, &'static str); 4] {
        use crate::proxy::{hbone_pool, mesh_mtls_pool, unix_backend};
        [
            (hbone_pool::HBONE_TARGET_TAG, "true"),
            (mesh_mtls_pool::MESH_MTLS_TARGET_TAG, "true"),
            (mesh_mtls_pool::MESH_CROSS_CLUSTER_TAG, "true"),
            (unix_backend::MESH_UNIX_SOCKET_TAG, "/run/app.sock"),
        ]
    }

    fn require_transport(target: &mut UpstreamTarget, (tag, value): (&str, &str)) {
        target.tags.insert(tag.to_string(), value.to_string());
    }

    #[test]
    fn a_selected_target_with_a_transport_of_its_own_is_refused() {
        for tag in transport_tags() {
            let mut config = config_with_two_targets();
            config.upstreams[0].targets.truncate(1);
            require_transport(&mut config.upstreams[0].targets[0], tag);
            let cache = LoadBalancerCache::new(&config);

            let refused = resolve_backend_target(
                &proxy_with_subset(None),
                &cache.load(),
                &HealthChecker::new(),
                "192.0.2.10",
            )
            .expect_err("a TCP proxy must not dial this target");

            let setup = find_stream_setup_error(&refused).expect("typed stream setup error");
            assert_eq!(
                setup.kind,
                StreamSetupKind::TargetTransportRequired,
                "{tag:?}"
            );
            assert!(
                refused
                    .to_string()
                    .starts_with("Backend target refused: allowed.local:5432 of upstream orders: "),
                "{refused}"
            );
        }
    }

    /// Both hosts carry the subset label and one port, so each of the four retry
    /// lanes reaches the same candidates.
    #[test]
    fn a_connect_retry_skips_targets_with_a_transport_of_their_own() {
        for tag in transport_tags() {
            let mut config: GatewayConfig = serde_json::from_value(json!({
                "version": "1",
                "proxies": [],
                "consumers": [],
                "plugin_configs": [],
                "upstreams": [{
                    "id": "orders",
                    "targets": [
                        { "host": "allowed.local", "port": 5432, "tags": { "track": "live" } },
                        { "host": "tagged-a.local", "port": 5432, "tags": { "track": "live" } },
                        { "host": "tagged-b.local", "port": 5432, "tags": { "track": "live" } },
                        { "host": "spare.local", "port": 5432, "tags": { "track": "live" } }
                    ],
                    "subsets": [{ "name": "live", "labels": { "track": "live" } }]
                }]
            }))
            .expect("gateway config should deserialize");
            config.upstreams[0].port_overrides.insert(
                5432,
                crate::config::types::UpstreamPortOverride {
                    algorithm: Some(crate::config::types::LoadBalancerAlgorithm::RoundRobin),
                    ..Default::default()
                },
            );
            for index in [1, 2] {
                require_transport(&mut config.upstreams[0].targets[index], tag);
            }
            let mut without_spare = config.clone();
            without_spare.upstreams[0].targets.truncate(3);
            let cache = LoadBalancerCache::new(&config);
            let cache_without_spare = LoadBalancerCache::new(&without_spare);

            for (subset, lane) in [
                (None, None),
                (None, Some(5432)),
                (Some("live"), None),
                (Some("live"), Some(5432)),
            ] {
                let mut params = retry_params();
                params.upstream_subset = subset;
                params.lb_port_lane = lane;
                let next = |snapshot: &LoadBalancerCacheInner| {
                    try_next_target(
                        &params,
                        &proxy_with_subset(subset),
                        &HealthChecker::new(),
                        "allowed.local",
                        5432,
                        5432,
                        snapshot,
                    )
                };
                for _ in 0..8 {
                    assert_eq!(
                        next(&cache.load()),
                        Some(("spare.local".to_string(), 5432, 5432)),
                        "{tag:?} subset={subset:?} lane={lane:?}"
                    );
                }
                assert_eq!(
                    next(&cache_without_spare.load()),
                    None,
                    "no dialable target is left: {tag:?} subset={subset:?} lane={lane:?}"
                );
            }
        }
    }

    /// Anti-drift: every TCP connect-retry selection site must use the
    /// endpoint-lane exclude helpers, never the HTTP sticky-identity variants.
    #[test]
    fn tcp_retry_call_sites_use_endpoint_lane_exclude_helpers() {
        let src = include_str!("tcp_proxy.rs");
        // Build the markers from fragments so this source-scanning test cannot
        // match its own string literal before it reaches the production body.
        let try_next_marker = concat!("fn try_next", "_target(");
        let try_next = src
            .split(try_next_marker)
            .nth(1)
            .and_then(|rest| rest.split("\nfn ").next())
            .expect("try_next_target body");
        assert!(
            try_next.contains("excluding_endpoint_lane"),
            "try_next_target must call endpoint-lane exclude helpers"
        );
        assert!(
            !try_next.contains("select_next_target_from(")
                && !try_next.contains("select_next_target_for_port_from(")
                && !try_next.contains("select_next_target_subset_from(")
                && !try_next.contains("select_next_target_for_port_subset_from("),
            "try_next_target must not call sticky-identity select_next helpers"
        );
        // try_next_enforced_target is the only other retry rotator and must
        // delegate to try_next_target (not open-code a second selection path).
        let enforced_marker = concat!("fn try_next_enforced", "_target(");
        let enforced = src
            .split(enforced_marker)
            .nth(1)
            .and_then(|rest| rest.split("\nfn ").next())
            .expect("try_next_enforced_target body");
        assert!(
            enforced.contains("try_next_target("),
            "enforced retry must reuse try_next_target"
        );
        assert!(
            !enforced.contains("select_next_target"),
            "enforced retry must not open-code select_next"
        );
    }

    #[test]
    fn tcp_retry_target_skips_unhealthy_alternate_target() {
        let mut config = config_with_two_targets();
        config.upstreams[0].algorithm = crate::config::types::LoadBalancerAlgorithm::RoundRobin;
        let unhealthy_target = config.upstreams[0].targets[1].clone();
        let cache = LoadBalancerCache::new(&config);
        let snapshot = cache.load();
        let params = retry_params();
        let proxy = proxy_with_subset(None);
        let health_checker = HealthChecker::new();
        health_checker.active_unhealthy_targets.insert(
            crate::load_balancer::target_key("ferrum|orders", &unhealthy_target),
            1,
        );

        let next = try_next_target(
            &params,
            &proxy,
            &health_checker,
            "allowed.local",
            5432,
            5432,
            &snapshot,
        );

        assert_eq!(
            next, None,
            "connect retry must not rotate to an unhealthy alternate target"
        );
    }

    /// A stream proxy's `backend_port` is a placeholder when an upstream is
    /// configured. On a mixed-port upstream it must NOT engage the per-port
    /// lane even when it coincides with an overridden target port (codex
    /// round-1 P2 on PR #2016).
    #[test]
    fn resolve_backend_target_ignores_backend_port_placeholder_on_mixed_port_upstream() {
        let mut config = config_with_subset();
        // Targets sit on 1001 and 1002; add a per-port override on 1001 and
        // make the proxy's placeholder backend_port coincide with it.
        config.upstreams[0].port_overrides.insert(
            1001,
            crate::config::types::UpstreamPortOverride {
                algorithm: Some(crate::config::types::LoadBalancerAlgorithm::RoundRobin),
                ..Default::default()
            },
        );
        // `resolve_dispatch_port_overrides` projects upstream overrides onto
        // every referencing proxy — mirror the load path.
        let cache = LoadBalancerCache::new(&config);
        let snapshot = cache.load();
        let mut proxy = proxy_with_subset(None);
        proxy.backend_port = 1001;
        config.proxies.push(proxy);
        config.resolve_dispatch_port_overrides();
        let proxy = config.proxies.pop().expect("proxy pushed above");
        assert!(
            proxy
                .dispatch_port_overrides
                .as_ref()
                .is_some_and(|o| o.contains_key(&1001)),
            "projection must land the 1001 override on the proxy"
        );

        let mut hosts = std::collections::HashSet::new();
        for _ in 0..8 {
            let (host, _, _, port_lane, _) =
                resolve_backend_target(&proxy, &snapshot, &HealthChecker::new(), "192.0.2.10")
                    .expect("target selected");
            assert_eq!(
                port_lane, None,
                "mixed-port upstream must not resolve a per-port lane from the placeholder"
            );
            hosts.insert(host);
        }
        assert!(
            hosts.contains("stable.local") && hosts.contains("canary.local"),
            "selection must rotate across ALL targets, not pin to the placeholder port: {hosts:?}"
        );
    }

    /// Connection-phase retry rotation must stay inside the engaged per-port
    /// lane (codex round-1 P2 on PR #2016): with `lb_port_lane` set, the
    /// port-scoped next-target variant is used and still rotates to the
    /// sibling target on that port.
    #[test]
    fn tcp_retry_rotation_stays_in_port_lane() {
        let mut config = config_with_two_targets();
        config.upstreams[0].port_overrides.insert(
            5432,
            crate::config::types::UpstreamPortOverride {
                algorithm: Some(crate::config::types::LoadBalancerAlgorithm::RoundRobin),
                ..Default::default()
            },
        );
        let cache = LoadBalancerCache::new(&config);
        let snapshot = cache.load();
        let mut params = retry_params();
        params.lb_port_lane = Some(5432);
        let proxy = proxy_with_subset(None);
        let health_checker = HealthChecker::new();

        let (host, port, policy_port) = try_next_target(
            &params,
            &proxy,
            &health_checker,
            "allowed.local",
            5432,
            5432,
            &snapshot,
        )
        .expect("alternate target inside the port lane");
        assert_eq!(host, "blocked.local");
        assert_eq!(port, 5432);
        assert_eq!(policy_port, 5432);
    }

    #[test]
    fn tcp_port_lane_retry_reuses_original_hash_key() {
        let mut config = config_with_two_targets();
        config.upstreams[0].targets.push(UpstreamTarget {
            host: "backup.local".into(),
            port: 5432,
            service_port_policy_key: None,
            weight: 1,
            tags: HashMap::new(),
            locality: None,
            path: None,
        });
        config.upstreams[0].algorithm = crate::config::types::LoadBalancerAlgorithm::RoundRobin;
        config.upstreams[0].port_overrides.insert(
            5432,
            crate::config::types::UpstreamPortOverride {
                algorithm: Some(crate::config::types::LoadBalancerAlgorithm::ConsistentHashing),
                ..Default::default()
            },
        );
        let cache = LoadBalancerCache::new(&config);
        let snapshot = cache.load();

        let (flow_key, failed) = (1..=256)
            .find_map(|i| {
                let key = format!("198.51.100.{i}");
                let initial = LoadBalancerCache::select_target_for_port_from(
                    &snapshot, "ferrum", "orders", &key, 5432, None,
                )?;
                let exclude = UpstreamTarget {
                    host: initial.target.host.clone(),
                    port: initial.target.port,
                    service_port_policy_key: Some(initial.target.dispatch_policy_port()),
                    weight: 1,
                    path: None,
                    tags: HashMap::new(),
                    locality: None,
                };
                let expected =
                    LoadBalancerCache::select_next_target_for_port_excluding_endpoint_lane_from(
                        &snapshot,
                        "ferrum",
                        "orders",
                        &key,
                        5432,
                        RetryCandidateFilter::excluding(&exclude),
                        None,
                    )?;
                let failed_host_key =
                    LoadBalancerCache::select_next_target_for_port_excluding_endpoint_lane_from(
                        &snapshot,
                        "ferrum",
                        "orders",
                        &initial.target.host,
                        5432,
                        RetryCandidateFilter::excluding(&exclude),
                        None,
                    )?;
                (expected.host != failed_host_key.host)
                    .then(|| (key, (initial.target.host.clone(), initial.target.port)))
            })
            .expect("test fixture should expose distinct retry hash outcomes");

        let mut params = retry_params();
        params.lb_port_lane = Some(5432);
        params.lb_hash_key = flow_key.clone();
        let proxy = proxy_with_subset(None);
        let health_checker = HealthChecker::new();

        let (host, port, policy_port) = try_next_target(
            &params,
            &proxy,
            &health_checker,
            &failed.0,
            failed.1,
            5432,
            &snapshot,
        )
        .expect("alternate target inside the port lane");

        let exclude = UpstreamTarget {
            host: failed.0,
            port: failed.1,
            service_port_policy_key: Some(5432),
            weight: 1,
            path: None,
            tags: HashMap::new(),
            locality: None,
        };
        let expected = LoadBalancerCache::select_next_target_for_port_excluding_endpoint_lane_from(
            &snapshot,
            "ferrum",
            "orders",
            &flow_key,
            5432,
            RetryCandidateFilter::excluding(&exclude),
            None,
        )
        .expect("expected retry target");
        assert_eq!(host, expected.host);
        assert_eq!(port, expected.port);
        assert_eq!(policy_port, expected.dispatch_policy_port());
    }

    #[test]
    fn resolve_backend_target_hashes_port_lane_by_client_key() {
        let mut config = config_with_two_targets();
        config.upstreams[0].algorithm = crate::config::types::LoadBalancerAlgorithm::RoundRobin;
        config.upstreams[0].port_overrides.insert(
            5432,
            crate::config::types::UpstreamPortOverride {
                algorithm: Some(crate::config::types::LoadBalancerAlgorithm::ConsistentHashing),
                ..Default::default()
            },
        );
        let mut proxy = proxy_with_subset(None);
        proxy.upstream_id = Some("orders".to_string());
        config.proxies.push(proxy);
        config.resolve_dispatch_port_overrides();
        let proxy = config.proxies.pop().expect("proxy pushed above");
        let cache = LoadBalancerCache::new(&config);
        let snapshot = cache.load();

        let mut hosts = std::collections::HashSet::new();
        for i in 1..=64 {
            let key = format!("192.0.2.{i}");
            let (host, _, _, port_lane, _) =
                resolve_backend_target(&proxy, &snapshot, &HealthChecker::new(), &key)
                    .expect("target selected");
            assert_eq!(port_lane, Some(5432));
            hosts.insert(host);
        }

        assert!(
            hosts.contains("allowed.local") && hosts.contains("blocked.local"),
            "per-port consistent hashing must use the per-flow key, not a constant proxy id: {hosts:?}"
        );
    }

    #[test]
    fn resolve_backend_target_engages_tcp_port_lane_for_least_connections() {
        let mut config = config_with_two_targets();
        config.upstreams[0].algorithm = crate::config::types::LoadBalancerAlgorithm::RoundRobin;
        config.upstreams[0].port_overrides.insert(
            5432,
            crate::config::types::UpstreamPortOverride {
                algorithm: Some(crate::config::types::LoadBalancerAlgorithm::LeastConnections),
                ..Default::default()
            },
        );
        let mut proxy = proxy_with_subset(None);
        proxy.upstream_id = Some("orders".to_string());
        config.proxies.push(proxy);
        config.resolve_dispatch_port_overrides();
        let proxy = config.proxies.pop().expect("proxy pushed above");
        let cache = LoadBalancerCache::new(&config);
        let snapshot = cache.load();

        let (_host, _port, _policy_port, port_lane, _health_port_scope) =
            resolve_backend_target(&proxy, &snapshot, &HealthChecker::new(), "192.0.2.10")
                .expect("per-port LEAST_CONN is supported once stream accounting exists");

        assert_eq!(
            port_lane,
            Some(5432),
            "per-port LEAST_CONN must engage the port lane now that TCP connections \
             feed the balancer's active-connection counters (issue #4514)"
        );
    }

    #[test]
    fn resolve_backend_target_rejects_tcp_port_lane_for_least_latency() {
        let mut config = config_with_two_targets();
        config.upstreams[0].algorithm = crate::config::types::LoadBalancerAlgorithm::RoundRobin;
        config.upstreams[0].port_overrides.insert(
            5432,
            crate::config::types::UpstreamPortOverride {
                algorithm: Some(crate::config::types::LoadBalancerAlgorithm::LeastLatency),
                ..Default::default()
            },
        );
        let mut proxy = proxy_with_subset(None);
        proxy.upstream_id = Some("orders".to_string());
        config.proxies.push(proxy);
        config.resolve_dispatch_port_overrides();
        let proxy = config.proxies.pop().expect("proxy pushed above");
        let cache = LoadBalancerCache::new(&config);
        let snapshot = cache.load();

        let err = resolve_backend_target(&proxy, &snapshot, &HealthChecker::new(), "192.0.2.10")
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

    /// Issue #7072: both refusal arms name the route's own scheme, so a
    /// `tcps` route is never reported as plain TCP.
    #[test]
    fn resolve_backend_target_port_lane_refusals_name_the_route_scheme() {
        let refusing_overrides = [
            (
                "least_latency",
                crate::config::types::UpstreamPortOverride {
                    algorithm: Some(crate::config::types::LoadBalancerAlgorithm::LeastLatency),
                    ..Default::default()
                },
                "per-port LEAST_LATENCY requires stream latency sampling",
            ),
            (
                "non_ip_hash_on",
                crate::config::types::UpstreamPortOverride {
                    algorithm: Some(crate::config::types::LoadBalancerAlgorithm::ConsistentHashing),
                    hash_on: Some("header:x-user-id".to_string()),
                    ..Default::default()
                },
                "supports only source-IP hash keys",
            ),
        ];
        for (scheme, label) in [(BackendScheme::Tcp, "tcp"), (BackendScheme::Tcps, "tcps")] {
            for (case, port_override, reason) in &refusing_overrides {
                let mut config = config_with_two_targets();
                config.upstreams[0].algorithm =
                    crate::config::types::LoadBalancerAlgorithm::RoundRobin;
                config.upstreams[0]
                    .port_overrides
                    .insert(5432, port_override.clone());
                let mut proxy = proxy_with_subset(None);
                proxy.upstream_id = Some("orders".to_string());
                proxy.backend_scheme = Some(scheme);
                config.proxies.push(proxy);
                config.resolve_dispatch_port_overrides();
                let proxy = config.proxies.pop().expect("proxy pushed above");
                let cache = LoadBalancerCache::new(&config);
                let snapshot = cache.load();

                let err =
                    resolve_backend_target(&proxy, &snapshot, &HealthChecker::new(), "192.0.2.10")
                        .expect_err("refusing per-port policy must fail setup");
                let setup = find_stream_setup_error(&err).expect("typed stream setup error");

                assert_eq!(setup.kind, StreamSetupKind::UnsupportedStreamPolicy);
                assert!(
                    setup.message.contains(&format!("for {label} port 5432:")),
                    "{label}/{case}: refusal must name the route scheme: {}",
                    setup.message
                );
                assert!(
                    setup.message.contains(reason),
                    "{label}/{case}: refusal must keep its reason: {}",
                    setup.message
                );
            }
        }
    }

    /// The whole change rests on one assumption: a synthetic target carrying
    /// only the dialled `host:port` keys the same accounting slot the real
    /// selected target does, so the guard can be built without threading the
    /// selected `UpstreamTarget` through `resolve_backend_target`.
    #[test]
    fn stream_lb_accounting_target_keys_the_selected_targets_counter() {
        let mut config = config_with_two_targets();
        let mut proxy = proxy_with_subset(None);
        proxy.upstream_id = Some("orders".to_string());
        config.proxies.push(proxy);
        config.resolve_dispatch_port_overrides();
        let proxy = config.proxies.pop().expect("proxy pushed above");
        let cache = LoadBalancerCache::new(&config);
        let snapshot = cache.load();

        let (host, port, policy_port, _port_lane, _health_port_scope) =
            resolve_backend_target(&proxy, &snapshot, &HealthChecker::new(), "192.0.2.10")
                .expect("target selected");

        let balancer = snapshot
            .balancer(&proxy.namespace, "orders")
            .expect("balancer for upstream");
        let synthetic = stream_lb_accounting_target(&host, port, policy_port);
        balancer.record_connection_start(&synthetic);

        let selected = config.upstreams[0]
            .targets
            .iter()
            .find(|t| t.host == host && t.port == port)
            .expect("synthetic target must correspond to a configured target");
        let expected_key = crate::load_balancer::target_host_port_key(selected);
        let counted = balancer
            .target_runtime_state(selected)
            .map(|state| state.active_connections());
        assert_eq!(
            counted,
            Some(1),
            "synthetic accounting target must increment the selected target's counter \
             ({expected_key})"
        );

        balancer.record_connection_end(&synthetic);
        let counted = balancer
            .target_runtime_state(selected)
            .map(|state| state.active_connections());
        assert_eq!(counted, Some(0), "guard drop must return the gauge to zero");
    }

    #[test]
    fn resolve_backend_target_rejects_tcp_port_lane_for_non_ip_hash_on() {
        let mut config = config_with_two_targets();
        config.upstreams[0].algorithm = crate::config::types::LoadBalancerAlgorithm::RoundRobin;
        config.upstreams[0].port_overrides.insert(
            5432,
            crate::config::types::UpstreamPortOverride {
                algorithm: Some(crate::config::types::LoadBalancerAlgorithm::ConsistentHashing),
                hash_on: Some("header:x-user-id".to_string()),
                ..Default::default()
            },
        );
        let mut proxy = proxy_with_subset(None);
        proxy.upstream_id = Some("orders".to_string());
        config.proxies.push(proxy);
        config.resolve_dispatch_port_overrides();
        let proxy = config.proxies.pop().expect("proxy pushed above");
        let cache = LoadBalancerCache::new(&config);
        let snapshot = cache.load();

        let err = resolve_backend_target(&proxy, &snapshot, &HealthChecker::new(), "192.0.2.10")
            .expect_err("stream hash_on header must be rejected explicitly");
        let setup = find_stream_setup_error(&err).expect("typed stream setup error");

        assert_eq!(setup.kind, StreamSetupKind::UnsupportedStreamPolicy);
        assert!(
            setup.message.contains("source-IP hash keys"),
            "error should make the unsupported hash key explicit: {}",
            setup.message
        );
    }

    #[test]
    fn resolve_backend_target_rejects_tcp_port_lane_for_inherited_non_ip_hash_on() {
        let mut config = config_with_two_targets();
        config.upstreams[0].algorithm = crate::config::types::LoadBalancerAlgorithm::RoundRobin;
        config.upstreams[0].hash_on = Some("cookie:ferrum-affinity".to_string());
        config.upstreams[0].port_overrides.insert(
            5432,
            crate::config::types::UpstreamPortOverride {
                algorithm: Some(crate::config::types::LoadBalancerAlgorithm::ConsistentHashing),
                ..Default::default()
            },
        );
        let mut proxy = proxy_with_subset(None);
        proxy.upstream_id = Some("orders".to_string());
        config.proxies.push(proxy);
        config.resolve_dispatch_port_overrides();
        let proxy = config.proxies.pop().expect("proxy pushed above");
        let cache = LoadBalancerCache::new(&config);
        let snapshot = cache.load();

        let err = resolve_backend_target(&proxy, &snapshot, &HealthChecker::new(), "192.0.2.10")
            .expect_err("inherited stream hash_on cookie must be rejected explicitly");
        let setup = find_stream_setup_error(&err).expect("typed stream setup error");

        assert_eq!(setup.kind, StreamSetupKind::UnsupportedStreamPolicy);
        assert!(
            setup.message.contains("source-IP hash keys"),
            "error should make the inherited unsupported hash key explicit: {}",
            setup.message
        );
    }

    #[test]
    fn resolve_backend_target_preserves_subset_lb_for_non_lb_port_override() {
        let mut config: GatewayConfig = serde_json::from_value(json!({
            "version": "1",
            "proxies": [{
                "id": "orders-proxy",
                "backend_scheme": "tcp",
                "backend_host": "unused.local",
                "backend_port": 0,
                "listen_port": 15432,
                "upstream_id": "orders",
                "upstream_subset": "canary"
            }],
            "consumers": [],
            "plugin_configs": [],
            "upstreams": [{
                "id": "orders",
                "algorithm": "round_robin",
                "targets": [
                    {
                        "host": "canary-a.local",
                        "port": 5432,
                        "tags": { "version": "canary" }
                    },
                    {
                        "host": "canary-b.local",
                        "port": 5432,
                        "tags": { "version": "canary" }
                    }
                ],
                "subsets": [{
                    "name": "canary",
                    "labels": { "version": "canary" },
                    "traffic_policy": { "load_balancer_algorithm": "consistent_hashing" }
                }],
                "port_overrides": {
                    "5432": { "connect_timeout_ms": 250 }
                }
            }]
        }))
        .expect("gateway config should deserialize");
        config.resolve_dispatch_port_overrides();
        let proxy = config.proxies[0].clone();
        let cache = LoadBalancerCache::new(&config);
        let snapshot = cache.load();

        let (_, _, _, port_lane, _) =
            resolve_backend_target(&proxy, &snapshot, &HealthChecker::new(), "192.0.2.10")
                .expect("target selected");

        assert_eq!(
            port_lane, None,
            "a connect-timeout-only port override must not bypass the subset LB lane"
        );
    }

    #[test]
    fn resolve_backend_target_honors_hash_only_subset_port_override() {
        let mut config: GatewayConfig = serde_json::from_value(json!({
            "version": "1",
            "proxies": [{
                "id": "orders-proxy",
                "backend_scheme": "tcp",
                "backend_host": "unused.local",
                "backend_port": 0,
                "listen_port": 15432,
                "upstream_id": "orders",
                "upstream_subset": "canary"
            }],
            "consumers": [],
            "plugin_configs": [],
            "upstreams": [{
                "id": "orders",
                "algorithm": "round_robin",
                "targets": [
                    {
                        "host": "canary-a.local",
                        "port": 5432,
                        "tags": { "version": "canary" }
                    },
                    {
                        "host": "canary-b.local",
                        "port": 5432,
                        "tags": { "version": "canary" }
                    }
                ],
                "subsets": [{
                    "name": "canary",
                    "labels": { "version": "canary" },
                    "traffic_policy": { "load_balancer_algorithm": "consistent_hashing" }
                }],
                "port_overrides": {
                    "5432": { "hash_on": "ip" }
                }
            }]
        }))
        .expect("gateway config should deserialize");
        config.resolve_dispatch_port_overrides();
        let proxy = config.proxies[0].clone();
        let cache = LoadBalancerCache::new(&config);
        let snapshot = cache.load();

        let (_, _, _, port_lane, _) =
            resolve_backend_target(&proxy, &snapshot, &HealthChecker::new(), "192.0.2.10")
                .expect("target selected");

        assert_eq!(
            port_lane,
            Some(5432),
            "a source-IP hash-only port override should engage the port lane while preserving the subset algorithm"
        );
    }

    #[test]
    fn resolve_backend_target_rejects_hash_only_subset_port_override_for_non_ip_hash() {
        let mut config: GatewayConfig = serde_json::from_value(json!({
            "version": "1",
            "proxies": [{
                "id": "orders-proxy",
                "backend_scheme": "tcp",
                "backend_host": "unused.local",
                "backend_port": 0,
                "listen_port": 15432,
                "upstream_id": "orders",
                "upstream_subset": "canary"
            }],
            "consumers": [],
            "plugin_configs": [],
            "upstreams": [{
                "id": "orders",
                "algorithm": "round_robin",
                "targets": [
                    {
                        "host": "canary-a.local",
                        "port": 5432,
                        "tags": { "version": "canary" }
                    },
                    {
                        "host": "canary-b.local",
                        "port": 5432,
                        "tags": { "version": "canary" }
                    }
                ],
                "subsets": [{
                    "name": "canary",
                    "labels": { "version": "canary" },
                    "traffic_policy": { "load_balancer_algorithm": "consistent_hashing" }
                }],
                "port_overrides": {
                    "5432": { "hash_on": "cookie:session" }
                }
            }]
        }))
        .expect("gateway config should deserialize");
        config.resolve_dispatch_port_overrides();
        let proxy = config.proxies[0].clone();
        let cache = LoadBalancerCache::new(&config);
        let snapshot = cache.load();

        let err = resolve_backend_target(&proxy, &snapshot, &HealthChecker::new(), "192.0.2.10")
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
    fn resolve_backend_target_honors_locality_only_port_lane_without_bypassing_subset_lb() {
        let mut config: GatewayConfig = serde_json::from_value(json!({
            "version": "1",
            "proxies": [{
                "id": "orders-proxy",
                "backend_scheme": "tcp",
                "backend_host": "unused.local",
                "backend_port": 0,
                "listen_port": 15432,
                "upstream_id": "orders",
                "upstream_subset": "canary"
            }],
            "consumers": [],
            "plugin_configs": [],
            "upstreams": [{
                "id": "orders",
                "algorithm": "round_robin",
                "targets": [
                    {
                        "host": "canary-a.local",
                        "port": 5432,
                        "tags": { "version": "canary" },
                        "locality": "region-a/zone-a"
                    },
                    {
                        "host": "canary-b.local",
                        "port": 5432,
                        "tags": { "version": "canary" },
                        "locality": "region-b/zone-b"
                    }
                ],
                "subsets": [{
                    "name": "canary",
                    "labels": { "version": "canary" },
                    "traffic_policy": { "load_balancer_algorithm": "consistent_hashing" }
                }],
                "port_overrides": {
                    "5432": { "locality_lb_setting": { "enabled": true } }
                }
            }]
        }))
        .expect("gateway config should deserialize");
        config.resolve_dispatch_port_overrides();
        let proxy = config.proxies[0].clone();
        let cache = LoadBalancerCache::new(&config);
        let snapshot = cache.load();

        let (first_host, _, _, port_lane, _) =
            resolve_backend_target(&proxy, &snapshot, &HealthChecker::new(), "192.0.2.10")
                .expect("target selected");
        let (second_host, _, _, second_port_lane, _) =
            resolve_backend_target(&proxy, &snapshot, &HealthChecker::new(), "192.0.2.10")
                .expect("target selected");

        assert_eq!(
            port_lane,
            Some(5432),
            "locality-only port policy must engage the port lane"
        );
        assert_eq!(second_port_lane, Some(5432));
        assert_eq!(
            first_host, second_host,
            "port+subset selection must keep the subset consistent-hash algorithm when the \
             port override supplies only locality policy"
        );
    }

    #[test]
    fn resolve_backend_target_preserves_subset_lb_for_passive_health_only_port_override() {
        let mut config: GatewayConfig = serde_json::from_value(json!({
            "version": "1",
            "proxies": [{
                "id": "orders-proxy",
                "backend_scheme": "tcp",
                "backend_host": "unused.local",
                "backend_port": 0,
                "listen_port": 15432,
                "upstream_id": "orders",
                "upstream_subset": "canary"
            }],
            "consumers": [],
            "plugin_configs": [],
            "upstreams": [{
                "id": "orders",
                "algorithm": "round_robin",
                "targets": [
                    {
                        "host": "canary-a.local",
                        "port": 5432,
                        "tags": { "version": "canary" }
                    },
                    {
                        "host": "canary-b.local",
                        "port": 5432,
                        "tags": { "version": "canary" }
                    }
                ],
                "subsets": [{
                    "name": "canary",
                    "labels": { "version": "canary" },
                    "traffic_policy": { "load_balancer_algorithm": "consistent_hashing" }
                }],
                "port_overrides": {
                    "5432": {
                        "passive_health_check": {
                            "unhealthy_threshold": 3,
                            "max_ejection_percent": 50
                        }
                    }
                }
            }]
        }))
        .expect("gateway config should deserialize");
        config.resolve_dispatch_port_overrides();
        let proxy = config.proxies[0].clone();
        let cache = LoadBalancerCache::new(&config);
        let snapshot = cache.load();

        let (_, _, _, port_lane, health_port_scope) =
            resolve_backend_target(&proxy, &snapshot, &HealthChecker::new(), "192.0.2.10")
                .expect("target selected");

        assert_eq!(
            port_lane, None,
            "a passive-health-only port override must not bypass the subset LB lane"
        );
        assert_eq!(
            health_port_scope,
            Some(5432),
            "passive-health-only port overrides must still scope stream health selection"
        );
    }
}

/// Backend stream type for the connection-phase retry loop.
/// Wraps either a plain TCP or TLS stream so the retry loop can return
/// a single type regardless of backend TLS configuration.
enum BackendStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

/// Client-side stream after optional frontend TLS termination.
enum ClientRelayStream {
    Plain(TcpStream),
    /// Buffered userspace rustls termination, wrapped by
    /// [`crate::tls::TrustFencedStream`] so a frontend client-certificate trust
    /// withdrawal ends the session through the relay's ordinary failure path
    /// (issue #3857). The wrapper is a transparent pass-through when the
    /// connection holds no withdrawable trust decision.
    Tls(Box<crate::tls::TrustFencedStream<tokio_rustls::server::TlsStream<TcpStream>>>),
    /// Frontend TLS terminated by the **kernel**: rustls handed its TLS 1.2
    /// traffic secrets to the kTLS ULP after an unbuffered handshake reached
    /// `WriteTraffic` (issue #3619). The socket now reads decrypted plaintext
    /// and encrypts on write, so `splice(2)` is legal on it.
    ///
    /// The policy travels with the socket: rustls no longer counts the records
    /// each traffic key protects, so the relay enforces the negotiated suite's
    /// confidentiality limit per direction from the kernel's own sequence
    /// numbers.
    #[cfg(target_os = "linux")]
    Ktls(
        TcpStream,
        crate::proxy::ktls_confidentiality::KtlsConfidentialityPolicy,
    ),
}

/// Outcome of the frontend TLS accept for a terminating TCP listener.
enum FrontendTlsAccepted {
    /// Ordinary buffered tokio-rustls termination; TLS stays in userspace.
    Buffered(Box<tokio_rustls::server::TlsStream<TcpStream>>),
    /// Keys installed in the kernel; the returned socket carries plaintext.
    #[cfg(target_os = "linux")]
    Ktls(Box<crate::proxy::ktls_accept::KtlsAccepted>),
}

/// Terminate frontend TLS, preferring the Linux kTLS handoff when the
/// connection is eligible for it.
///
/// The kTLS attempt is strictly additive: it only ever peeks the ClientHello
/// before deciding, and any refusal returns the socket untouched so the
/// buffered tokio-rustls accept below runs exactly as it did before. Frontend
/// admission ordering, mTLS peer verification, and the mesh handshake metrics
/// are identical on both branches.
///
/// `FERRUM_FRONTEND_TLS_HANDSHAKE_TIMEOUT_SECONDS` is **one budget for the
/// whole admission**, not one per stage: the deadline is computed once here and
/// shared by the ClientHello peek, the unbuffered kTLS handshake, and the
/// buffered fallback. A peer that dribbles a partial hello therefore cannot
/// spend the budget on the kTLS attempt and then receive a fresh full timer on
/// the fallback. Exactly one path records the timeout/failure metric: a kTLS
/// refusal before the point of no return records nothing and leaves the socket
/// pristine, and everything after it is terminal for the connection.
async fn accept_frontend_tls(
    client_stream: TcpStream,
    tls_config: &Arc<rustls::ServerConfig>,
    frontend_tls_handshake_timeout_seconds: u64,
    remote_addr: &SocketAddr,
    record_mesh_mtls_metric: bool,
    ktls_eligible: bool,
) -> std::io::Result<FrontendTlsAccepted> {
    let deadline =
        crate::tls::frontend_tls_handshake_deadline(frontend_tls_handshake_timeout_seconds);

    #[cfg(target_os = "linux")]
    let client_stream = if ktls_eligible {
        match crate::proxy::ktls_accept::try_ktls_accept(
            client_stream,
            tls_config,
            deadline,
            frontend_tls_handshake_timeout_seconds,
            remote_addr,
            record_mesh_mtls_metric,
        )
        .await
        {
            crate::proxy::ktls_accept::KtlsAcceptOutcome::Installed(accepted) => {
                return Ok(FrontendTlsAccepted::Ktls(accepted));
            }
            crate::proxy::ktls_accept::KtlsAcceptOutcome::Declined(stream) => stream,
            crate::proxy::ktls_accept::KtlsAcceptOutcome::Failed(e) => return Err(e),
        }
    } else {
        client_stream
    };
    #[cfg(not(target_os = "linux"))]
    let _ = ktls_eligible;

    let acceptor = tokio_rustls::TlsAcceptor::from(tls_config.clone());
    let tls_stream = crate::tls::accept_with_optional_deadline(
        &acceptor,
        client_stream,
        deadline,
        frontend_tls_handshake_timeout_seconds,
        remote_addr,
        record_mesh_mtls_metric,
    )
    .await?;
    Ok(FrontendTlsAccepted::Buffered(Box::new(tls_stream)))
}

/// Try to select a different upstream target for retry, excluding the current one.
/// Returns `None` if no upstream is configured or no alternate target is available.
///
/// Stream connect-retry retains only the live `(host, dial port, policy lane)`
/// tuple — not the full sticky/routing identity HTTP/H3 exclusion uses — so
/// selection goes through the endpoint-lane exclude contract. That contract
/// matches `dispatch_policy_port()` (covering both `service_port_policy_key =
/// None` ordinary targets and stamped mesh policy keys) and drops every
/// configured entry on that effective lane, so ambiguous same-endpoint
/// siblings cannot be reselected from a reconstructed empty-tags exclude.
///
/// Targets that require a transport other than a plain TCP connection are not
/// candidates: a retry rotates to the next target it can dial, or to none.
fn try_next_target(
    params: &TcpConnParams<'_>,
    proxy: &Proxy,
    health_checker: &HealthChecker,
    current_host: &str,
    current_port: u16,
    current_policy_port: u16,
    lb_snapshot: &LoadBalancerCacheInner,
) -> Option<(String, u16, u16)> {
    let upstream_id = params.upstream_id?;
    let health_ctx = crate::proxy::backend_dispatch::health_context_for_selection(
        proxy,
        health_checker,
        lb_snapshot,
        upstream_id,
        params.health_port_scope,
    );
    let exclude = crate::config::types::UpstreamTarget {
        host: current_host.to_string(),
        port: current_port,
        // Stamp the effective policy lane the dial used. Endpoint-lane matching
        // compares via `dispatch_policy_port()`, so this matches both ordinary
        // targets (`service_port_policy_key = None`, policy port == dial port)
        // and mesh targets that carry an explicit policy key.
        service_port_policy_key: Some(current_policy_port),
        weight: 1,
        path: None,
        tags: std::collections::HashMap::new(),
        locality: None,
    };
    let dialable = |target: &crate::config::types::UpstreamTarget| {
        crate::proxy::backend_dispatch::direct_socket_transport_refusal(target).is_none()
    };
    let filter = RetryCandidateFilter::excluding_eligible(&exclude, &dialable);
    // Rotate inside the per-port lane the initial selection used (if any), so
    // a per-port algorithm/locality override is not escaped on connect retry.
    let lb_hash_key = params.lb_hash_key.as_str();
    let next = match (params.upstream_subset, params.lb_port_lane) {
        (Some(subset_name), Some(port)) => {
            LoadBalancerCache::select_next_target_for_port_subset_excluding_endpoint_lane_from(
                lb_snapshot,
                &proxy.namespace,
                upstream_id,
                lb_hash_key,
                port,
                subset_name,
                filter,
                Some(&health_ctx),
            )
        }
        (Some(subset_name), None) => {
            LoadBalancerCache::select_next_target_subset_excluding_endpoint_lane_from(
                lb_snapshot,
                &proxy.namespace,
                upstream_id,
                lb_hash_key,
                subset_name,
                filter,
                Some(&health_ctx),
            )
        }
        (None, Some(port)) => {
            LoadBalancerCache::select_next_target_for_port_excluding_endpoint_lane_from(
                lb_snapshot,
                &proxy.namespace,
                upstream_id,
                lb_hash_key,
                port,
                filter,
                Some(&health_ctx),
            )
        }
        (None, None) => LoadBalancerCache::select_next_target_excluding_endpoint_lane_from(
            lb_snapshot,
            &proxy.namespace,
            upstream_id,
            lb_hash_key,
            filter,
            Some(&health_ctx),
        ),
    }?;
    Some((next.host.clone(), next.port, next.dispatch_policy_port()))
}

#[allow(clippy::too_many_arguments)]
fn try_next_enforced_target(
    params: &TcpConnParams<'_>,
    proxy: &Proxy,
    health_checker: &HealthChecker,
    current_host: &str,
    current_port: u16,
    current_policy_port: u16,
    lb_snapshot: &LoadBalancerCacheInner,
    enforcement: Option<&Arc<MeshOutboundEnforcement>>,
    listen_port: u16,
    proxy_id: &str,
    client_ip: IpAddr,
) -> Result<Option<(String, u16, u16)>, anyhow::Error> {
    let Some((next_host, next_port, next_policy_port)) = try_next_target(
        params,
        proxy,
        health_checker,
        current_host,
        current_port,
        current_policy_port,
        lb_snapshot,
    ) else {
        return Ok(None);
    };
    enforce_mesh_tcp_outbound_target(
        enforcement,
        listen_port,
        &next_host,
        next_port,
        params.backend_scheme,
        proxy_id,
        client_ip,
    )?;
    Ok(Some((next_host, next_port, next_policy_port)))
}

fn resolve_port_override<'p>(
    params: &TcpConnParams<'p>,
    port: u16,
) -> Option<&'p crate::config::types::ResolvedPortOverride> {
    params.dispatch_port_overrides.and_then(|m| m.get(&port))
}

/// Resolve TCP timeouts for the selected policy port on either relay path.
/// A lane without overrides uses proxy/global defaults, never the first lane.
fn tcp_timeout_policy(
    params: &TcpConnParams<'_>,
    policy_port: u16,
    proxy: &Proxy,
    global_tcp_idle_timeout: u64,
) -> (u64, u64) {
    let port_override = resolve_port_override(params, policy_port);
    let connect_timeout_ms = port_override
        .and_then(|override_config| override_config.connect_timeout_ms)
        .unwrap_or(proxy.backend_connect_timeout_ms);
    let idle_timeout_seconds = port_override
        .and_then(|override_config| override_config.tcp_idle_timeout_seconds)
        .or(proxy.tcp_idle_timeout_seconds)
        .unwrap_or(global_tcp_idle_timeout);
    (connect_timeout_ms, idle_timeout_seconds)
}

/// Try to acquire a per-target open-connection slot for DR
/// `connectionPool.tcp.maxConnections`, delegating to the shared
/// `BackendConnectionLimiter`. Returns:
///   * `Ok(None)` when no cap is configured (hot path: zero overhead, no
///     `DashMap` touch).
///   * `Ok(Some(guard))` when a slot was acquired. The guard's `Drop` impl
///     decrements the counter.
///   * `Err(BackendConnectionLimitExceeded)` when the cap is already reached.
fn acquire_backend_inflight_slot(
    port_override: Option<&crate::config::types::ResolvedPortOverride>,
    metrics: &TcpProxyMetrics,
    host: &str,
    port: u16,
) -> Result<Option<BackendConnectionGuard>, BackendConnectionLimitExceeded> {
    let cap = port_override.and_then(|override_config| override_config.max_connections);
    metrics.backend_inflight.try_acquire(host, port, cap)
}

/// Apply DestinationRule `connectionPool.tcp.tcpKeepalive` on a freshly
/// connected backend `TcpStream`. Best-effort: a `setsockopt` failure logs
/// at `warn!` and continues rather than dropping the backend connection —
/// keepalive is an operational hint, not a correctness requirement.
fn apply_backend_tcp_keepalive(
    proxy_id: &str,
    stream: &TcpStream,
    cfg: Option<&crate::config::types::TcpKeepaliveCfg>,
) {
    let Some(cfg) = cfg else {
        return;
    };
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        if let Err(e) = crate::socket_opts::apply_tcp_keepalive(stream.as_raw_fd(), cfg) {
            warn!(
                proxy_id = %proxy_id,
                error = %e,
                "Failed to apply DestinationRule TCP keepalive on backend socket; continuing"
            );
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        if let Err(e) = crate::socket_opts::apply_tcp_keepalive(stream.as_raw_socket(), cfg) {
            warn!(
                proxy_id = %proxy_id,
                error = %e,
                "Failed to apply DestinationRule TCP keepalive on backend socket; continuing"
            );
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        // Other platforms: keepalive is unreachable via socket2 here, but the
        // K8s translator still accepts the configuration. Surface that the
        // operator intent landed in slice apply but cannot take effect on
        // this build target.
        debug!(
            proxy_id = %proxy_id,
            "DestinationRule TCP keepalive configured but unsupported on this platform; skipping"
        );
        let _ = (stream, cfg);
    }
}

/// Connect to a plain TCP backend with the given connect timeout.
///
/// On Linux, applies `IP_BIND_ADDRESS_NO_PORT` and `TCP_FASTOPEN_CONNECT`
/// BEFORE `connect()` so they take effect on the connection attempt. These
/// must be set pre-connect: `IP_BIND_ADDRESS_NO_PORT` defers ephemeral port
/// allocation to `connect()` for 4-tuple co-selection, and `TCP_FASTOPEN_CONNECT`
/// sends data in the SYN packet.
async fn connect_backend_plain(
    addr: SocketAddr,
    connect_timeout: Duration,
    tcp_fastopen: bool,
    overload: &crate::overload::OverloadState,
) -> Result<TcpStream, anyhow::Error> {
    // Use TcpSocket to set socket options BEFORE connect(). This is the same
    // pattern as socket_opts::connect_with_socket_opts() but adds TFO and
    // port exhaustion detection.
    let socket = if addr.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };

    // Apply pre-connect options on the raw fd.
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let fd = socket.as_raw_fd();
        if let Err(e) = crate::socket_opts::set_ip_bind_address_no_port(fd, true) {
            warn!(
                backend = %addr,
                "Failed to enable IP_BIND_ADDRESS_NO_PORT on outbound TCP socket: {}",
                e
            );
        }
        if tcp_fastopen && let Err(e) = crate::socket_opts::set_tcp_fastopen_client(fd) {
            warn!(
                backend = %addr,
                "Failed to enable TCP_FASTOPEN_CONNECT on outbound TCP socket: {}",
                e
            );
        }
    }
    #[cfg(not(unix))]
    let _ = tcp_fastopen;

    let stream = tokio::time::timeout(connect_timeout, socket.connect(addr))
        .await
        .map_err(|_| anyhow::anyhow!("Backend connect timeout to {}", addr))?
        .map_err(|e| {
            if crate::retry::is_port_exhaustion(&e) {
                tracing::error!(
                    "tcp_proxy: PORT EXHAUSTION connecting to backend {}: {} — \
                     reduce outbound connection rate or increase net.ipv4.ip_local_port_range",
                    addr,
                    e
                );
                overload.record_port_exhaustion();
            }
            anyhow::anyhow!("Backend connect failed to {}: {}", addr, e)
        })?;

    if let Err(e) = stream.set_nodelay(true) {
        warn!(
            backend = %addr,
            "Failed to set TCP_NODELAY on outbound TCP stream: {}",
            e
        );
    }
    Ok(stream)
}

/// Connect to a TLS-enabled backend using the listener's cached TLS config.
/// The cache is required: a missing cache fails the attempt.
///
/// `keepalive` carries DestinationRule `connectionPool.tcp.tcpKeepalive`. We
/// apply it to the underlying `TcpStream` BEFORE the TLS handshake starts so
/// the kernel begins counting idle time from connection establishment, not
/// from handshake completion. Best-effort: `setsockopt` failures log and
/// continue rather than aborting the connection (keepalive is an operational
/// hint).
#[allow(clippy::too_many_arguments)]
async fn connect_backend_tls_cached(
    addr: SocketAddr,
    hostname: &str,
    connect_timeout: Duration,
    cached_tls: Option<&CachedBackendTlsConfig>,
    tcp_fastopen: bool,
    overload: &crate::overload::OverloadState,
    keepalive: Option<&crate::config::types::TcpKeepaliveCfg>,
    proxy_id: &str,
    outbound_proxy_v2_header: Option<&[u8]>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, anyhow::Error> {
    let connect_started = Instant::now();
    let mut tcp_stream =
        connect_backend_plain(addr, connect_timeout, tcp_fastopen, overload).await?;
    apply_backend_tcp_keepalive(proxy_id, &tcp_stream, keepalive);

    // PROXY protocol is TCP-borne framing that precedes the TLS handshake
    // (HAProxy / nginx `send-proxy-v2` semantics). Write it on the raw socket
    // before rustls starts the ClientHello.
    if let Some(header) = outbound_proxy_v2_header {
        write_outbound_proxy_v2_header(&mut tcp_stream, header).await?;
    }

    let tls_config = cached_tls
        .map(|c| c.config.clone())
        .ok_or_else(|| anyhow::anyhow!("Backend TLS config not available for {}", addr))?;

    let connector = tokio_rustls::TlsConnector::from(tls_config);
    let server_name = rustls::pki_types::ServerName::try_from(hostname.to_string())
        .map_err(|e| anyhow::anyhow!("Invalid server name '{}': {}", hostname, e))?;

    // Typed `StreamSetupError::BackendTlsHandshake` lets cause mappers read
    // the side directly from the kind — no substring match against the
    // legacy `STREAM_ERR_BACKEND_TLS_HANDSHAKE_FAILED` prefix. Both timeout
    // arms below funnel through the same kind so a handshake-budget
    // exhaustion classifies identically to a handshake-error failure.
    let remaining = crate::pool::remaining_connect_timeout(connect_started, connect_timeout)
        .ok_or_else(|| -> anyhow::Error {
            StreamSetupError::new(
                StreamSetupKind::BackendTlsHandshake,
                format!("to {addr}: connect budget exhausted before TLS handshake started"),
            )
            .into()
        })?;

    let tls_stream = tokio::time::timeout(remaining, connector.connect(server_name, tcp_stream))
        .await
        .map_err(|_| -> anyhow::Error {
            StreamSetupError::new(
                StreamSetupKind::BackendTlsHandshake,
                format!(
                    "to {addr}: handshake timeout after {}ms",
                    connect_timeout.as_millis()
                ),
            )
            .into()
        })?
        .map_err(|e| -> anyhow::Error {
            StreamSetupError::with_source(
                StreamSetupKind::BackendTlsHandshake,
                format!("to {addr}: {e}"),
                e,
            )
            .into()
        })?;

    Ok(tls_stream)
}

/// Build an outbound PROXY protocol v2 header for the trusted stream identity,
/// or `None` when the feature is disabled. Fails closed when enabled but the
/// client/destination addresses cannot be resolved — inventing addresses would
/// mislead backend IP allowlists and audit logs.
fn resolve_outbound_proxy_v2_header(
    enabled: Option<crate::config::types::BackendProxyProtocol>,
    stream_ctx: &StreamConnectionContext,
    client_local_addr: Option<SocketAddr>,
) -> Result<Option<Vec<u8>>, anyhow::Error> {
    match enabled {
        None => Ok(None),
        Some(crate::config::types::BackendProxyProtocol::V2) => {
            let client_ip = stream_ctx.canonical_client_ip().ok_or_else(|| {
                anyhow::anyhow!(
                    "outbound PROXY v2 enabled but client_ip {:?} is not a valid IP",
                    stream_ctx.client_ip
                )
            })?;
            if stream_ctx.client_port == 0 {
                return Err(anyhow::anyhow!(
                    "outbound PROXY v2 enabled but client_port is unset"
                ));
            }
            let (src, dst) = crate::proxy::proxy_protocol::outbound_v2_addrs(
                client_ip,
                stream_ctx.client_port,
                stream_ctx.destination_ip,
                stream_ctx.destination_port,
                client_local_addr,
            )
            .ok_or_else(|| {
                anyhow::anyhow!("outbound PROXY v2 enabled but destination address is unavailable")
            })?;
            Ok(Some(crate::proxy::proxy_protocol::encode_v2_proxy_header(
                src, dst,
            )))
        }
    }
}

async fn write_outbound_proxy_v2_header(
    stream: &mut TcpStream,
    header: &[u8],
) -> Result<(), anyhow::Error> {
    use tokio::io::AsyncWriteExt;
    stream.write_all(header).await.map_err(|e| {
        anyhow::anyhow!("failed writing outbound PROXY protocol v2 header to backend: {e}")
    })?;
    stream.flush().await.map_err(|e| {
        anyhow::anyhow!("failed flushing outbound PROXY protocol v2 header to backend: {e}")
    })?;
    Ok(())
}

/// Settle a post-admission outbound PROXY v2 *write* failure on the breaker that
/// already admitted this request.
///
/// Must use the admitted Arc (not `get_or_create`): under cache pressure a fresh
/// lookup can return a transient breaker that does not hold the half-open probe
/// slot, leaving the real lane wedged. Write I/O is a backend connection-class
/// failure (`connection_error = true`); client/config resolution errors are
/// handled pre-admission and never reach this helper.
fn record_admitted_cb_proxy_v2_write_failure(
    admitted_cb: Option<&crate::circuit_breaker::CircuitBreaker>,
    ticket: crate::circuit_breaker::ProbeTicket,
) {
    if let Some(cb) = admitted_cb {
        cb.settle(
            ticket,
            BreakerOutcome::Failure {
                status_code: 502,
                connection_error: true,
            },
        );
    }
}

#[cfg(test)]
mod outbound_proxy_v2_passthrough_cb_tests {
    //! Passthrough PROXY v2 + circuit-breaker settlement: resolve before
    //! admission, write-failure releases the admitted probe on the selected
    //! breaker, and a successful resolve/write leaves the probe held for the
    //! later relay outcome (no double-record).

    use std::net::SocketAddr;
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::{
        record_admitted_cb_proxy_v2_write_failure, resolve_outbound_proxy_v2_header,
        write_outbound_proxy_v2_header,
    };
    use crate::circuit_breaker::CircuitBreaker;
    use crate::config::types::{BackendProxyProtocol, BackendScheme, CircuitBreakerConfig};
    use crate::consumer_index::ConsumerIndex;
    use crate::plugins::StreamConnectionContext;
    use crate::proxy::proxy_protocol::encode_v2_proxy_header;

    fn stream_ctx(
        client_ip: &str,
        client_port: u16,
        dst: Option<SocketAddr>,
    ) -> StreamConnectionContext {
        let mut ctx = StreamConnectionContext::new(
            client_ip.to_string(),
            client_ip.to_string(),
            "proxy".to_string(),
            None,
            443,
            BackendScheme::Tcp,
            Arc::new(ConsumerIndex::new(&[])),
        );
        ctx.client_port = client_port;
        if let Some(dst) = dst {
            ctx.destination_ip = Some(dst.ip());
            ctx.destination_port = Some(dst.port());
        }
        ctx
    }

    fn probe_breaker() -> Arc<CircuitBreaker> {
        let config = CircuitBreakerConfig {
            failure_threshold: 1,
            success_threshold: 1,
            timeout_seconds: 0,
            failure_status_codes: vec![500],
            half_open_max_requests: 1,
            trip_on_connection_errors: true,
        };
        Arc::new(CircuitBreaker::new(config))
    }

    #[test]
    fn resolve_disabled_returns_none_without_error() {
        let ctx = stream_ctx("10.0.0.1", 12345, None);
        let header = resolve_outbound_proxy_v2_header(None, &ctx, None)
            .expect("disabled PROXY must resolve to Ok(None)");
        assert!(header.is_none());
    }

    #[test]
    fn resolve_success_builds_v2_header() {
        let dst: SocketAddr = "10.0.0.2:443".parse().unwrap();
        let local: SocketAddr = "10.0.0.9:8443".parse().unwrap();
        let ctx = stream_ctx("10.0.0.1", 12345, Some(dst));
        let header =
            resolve_outbound_proxy_v2_header(Some(BackendProxyProtocol::V2), &ctx, Some(local))
                .expect("valid identity must resolve")
                .expect("V2 enabled must produce a header");
        assert!(
            header.starts_with(b"\r\n\r\n\x00\r\nQUIT\n"),
            "header must carry the PROXY v2 signature"
        );
    }

    #[test]
    fn resolve_failure_is_client_config_error() {
        let ctx = stream_ctx("not-an-ip", 12345, None);
        let err = resolve_outbound_proxy_v2_header(Some(BackendProxyProtocol::V2), &ctx, None)
            .expect_err("invalid client_ip must fail closed");
        let msg = err.to_string();
        assert!(
            msg.contains("client_ip"),
            "resolution failure must name the client identity gap: {msg}"
        );

        let unset_port = stream_ctx("10.0.0.1", 0, Some("10.0.0.2:443".parse().unwrap()));
        let err =
            resolve_outbound_proxy_v2_header(Some(BackendProxyProtocol::V2), &unset_port, None)
                .expect_err("unset client_port must fail closed");
        assert!(
            err.to_string().contains("client_port"),
            "port failure must be classified as client/config: {err}"
        );

        let missing_dst = stream_ctx("10.0.0.1", 12345, None);
        let err =
            resolve_outbound_proxy_v2_header(Some(BackendProxyProtocol::V2), &missing_dst, None)
                .expect_err("missing destination must fail closed");
        assert!(
            err.to_string().contains("destination address"),
            "destination failure must be classified as client/config: {err}"
        );
    }

    #[tokio::test]
    async fn write_failure_releases_admitted_half_open_probe_exactly_once() {
        let admitted = probe_breaker();
        // Trip open, then admit the single half-open probe.
        admitted.record_failure(502, true, false);
        assert_eq!(admitted.state_name(), "open");
        let (ticket, _) = admitted.admit().expect("probe admission");
        assert!(ticket.is_probe());
        assert_eq!(admitted.half_open_in_flight(), 1);

        // Accept then abortively close so the PROXY write hits a reset/closed peer.
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let peer = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.expect("accept");
            sock.set_zero_linger().expect("abortive close");
            drop(sock);
        });
        let mut backend = tokio::net::TcpStream::connect(addr).await.expect("connect");
        peer.await.expect("peer");
        // Give the RST a moment to land before writing.
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        let header = encode_v2_proxy_header(
            "10.0.0.1:12345".parse().unwrap(),
            "10.0.0.2:443".parse().unwrap(),
        );
        let write_err = write_outbound_proxy_v2_header(&mut backend, &header)
            .await
            .expect_err("closed peer must fail the PROXY write");
        assert!(
            write_err.to_string().contains("PROXY protocol v2 header"),
            "write failure must be I/O-classified: {write_err}"
        );

        record_admitted_cb_proxy_v2_write_failure(Some(admitted.as_ref()), ticket);
        assert_eq!(
            admitted.half_open_in_flight(),
            0,
            "write failure must release the admitted probe slot"
        );
        assert_eq!(admitted.state_name(), "open");
        // Settling again must not reuse the probe ticket (that would be a
        // double-record). A non-probe failure leaves the slot at zero so the
        // next OPEN→HALF_OPEN cycle can admit.
        record_admitted_cb_proxy_v2_write_failure(
            Some(admitted.as_ref()),
            crate::circuit_breaker::ProbeTicket::NonProbe,
        );
        assert_eq!(admitted.half_open_in_flight(), 0);
        assert!(
            admitted.can_execute().is_ok(),
            "next half-open cycle must admit a fresh probe after exact release"
        );
    }

    #[tokio::test]
    async fn write_success_does_not_settle_breaker() {
        let admitted = probe_breaker();
        admitted.record_failure(502, true, false);
        let (ticket, _) = admitted.admit().expect("probe admission");
        assert!(ticket.is_probe());
        assert_eq!(admitted.half_open_in_flight(), 1);

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let received = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let received_task = Arc::clone(&received);
        let peer = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut buf = vec![0u8; 64];
            let n = sock.read(&mut buf).await.expect("read");
            received_task.lock().await.extend_from_slice(&buf[..n]);
            // Hold the socket open until the writer finishes.
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        });

        let dst: SocketAddr = "10.0.0.2:443".parse().unwrap();
        let ctx = stream_ctx("10.0.0.1", 12345, Some(dst));
        let header = resolve_outbound_proxy_v2_header(
            Some(BackendProxyProtocol::V2),
            &ctx,
            Some("10.0.0.9:8443".parse().unwrap()),
        )
        .expect("resolve")
        .expect("header");

        let mut backend = tokio::net::TcpStream::connect(addr).await.expect("connect");
        write_outbound_proxy_v2_header(&mut backend, &header)
            .await
            .expect("write must succeed");
        // Drop our write half so the peer read can finish cleanly.
        let _ = backend.shutdown().await;
        peer.await.expect("peer");

        assert!(
            !received.lock().await.is_empty(),
            "backend must observe the PROXY v2 bytes"
        );
        assert_eq!(
            admitted.half_open_in_flight(),
            1,
            "successful write must not settle the probe — relay records the outcome once"
        );
        // Production success path records success once after relay.
        admitted.settle(ticket, crate::circuit_breaker::BreakerOutcome::Success);
        assert_eq!(admitted.half_open_in_flight(), 0);
        assert_eq!(admitted.state_name(), "closed");
    }
}

/// How long to wait for the opposite direction to drain after the first half
/// finishes (cleanly or with an error). Matches the splice-path grace window.
const BIDIRECTIONAL_DRAIN_GRACE: Duration = Duration::from_millis(100);

const TCP_COPY_BUFFER_MIN_SIZE: usize = 4096;
const TCP_COPY_BUFFER_POOL_MAX_BUFFERS: usize = 64;
const TCP_COPY_BUFFER_POOL_MAX_RETAIN: usize = 512 * 1024;

thread_local! {
    static TCP_COPY_BUFFER_POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

/// The smallest pooled buffer that holds `buf_size`, unless it is more than
/// twice as large: a relay keeps its buffer for as long as it runs, so a much
/// larger one would undo the size that was chosen for it.
fn take_pooled_copy_buffer(buf_size: usize) -> Option<Vec<u8>> {
    TCP_COPY_BUFFER_POOL.with(|pool| {
        let mut pool = pool.borrow_mut();
        let best_fit = pool
            .iter()
            .enumerate()
            .filter(|(_, buf)| (buf_size..=buf_size * 2).contains(&buf.capacity()))
            .min_by_key(|(_, buf)| buf.capacity())
            .map(|(idx, _)| idx);
        if let Some(idx) = best_fit {
            return Some(pool.swap_remove(idx));
        }

        // The pool is thread-local rather than task-local. Tokio may move a
        // relay future before drop, so a miss on a full worker-local pool
        // evicts the least useful retained buffer without returning one here;
        // the current allocation can then be retained on drop if it is reusable.
        if buf_size <= TCP_COPY_BUFFER_POOL_MAX_RETAIN
            && pool.len() >= TCP_COPY_BUFFER_POOL_MAX_BUFFERS
            && let Some(idx) = pool
                .iter()
                .enumerate()
                .min_by_key(|(_, buf)| buf.capacity())
                .map(|(idx, _)| idx)
        {
            let _ = pool.swap_remove(idx);
        }

        None
    })
}

struct PooledCopyBuffer {
    buf: Vec<u8>,
}

impl PooledCopyBuffer {
    fn new(buf_size: usize) -> Self {
        let buf_size = buf_size.max(TCP_COPY_BUFFER_MIN_SIZE);
        let mut buf =
            take_pooled_copy_buffer(buf_size).unwrap_or_else(|| Vec::with_capacity(buf_size));
        buf.resize(buf_size, 0);
        Self { buf }
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        self.buf.as_mut_slice()
    }

    fn as_slice(&self) -> &[u8] {
        self.buf.as_slice()
    }
}

impl Drop for PooledCopyBuffer {
    fn drop(&mut self) {
        let mut buf = std::mem::take(&mut self.buf);
        if buf.capacity() > TCP_COPY_BUFFER_POOL_MAX_RETAIN {
            return;
        }
        buf.clear();
        TCP_COPY_BUFFER_POOL.with(move |pool| {
            let mut pool = pool.borrow_mut();
            if pool.len() < TCP_COPY_BUFFER_POOL_MAX_BUFFERS {
                pool.push(buf);
            }
        });
    }
}

#[cfg(test)]
mod pooled_copy_buffer_tests {
    use super::{
        PooledCopyBuffer, TCP_COPY_BUFFER_POOL, TCP_COPY_BUFFER_POOL_MAX_BUFFERS,
        TCP_COPY_BUFFER_POOL_MAX_RETAIN,
    };

    fn clear_pool() {
        TCP_COPY_BUFFER_POOL.with(|pool| pool.borrow_mut().clear());
    }

    fn pool_capacities() -> Vec<usize> {
        TCP_COPY_BUFFER_POOL
            .with(|pool| pool.borrow().iter().map(Vec::capacity).collect::<Vec<_>>())
    }

    #[test]
    fn new_reuses_smallest_sufficient_pooled_capacity() {
        clear_pool();

        let small = Vec::<u8>::with_capacity(4 * 1024);
        let medium = Vec::<u8>::with_capacity(64 * 1024);
        let large = Vec::<u8>::with_capacity(256 * 1024);
        let medium_capacity = medium.capacity();
        TCP_COPY_BUFFER_POOL.with(|pool| {
            let mut pool = pool.borrow_mut();
            pool.push(small);
            pool.push(large);
            pool.push(medium);
        });

        let buf = PooledCopyBuffer::new(32 * 1024);
        assert_eq!(
            buf.buf.capacity(),
            medium_capacity,
            "the pool should choose the smallest retained buffer that satisfies the request"
        );
        assert_eq!(buf.buf.len(), 32 * 1024);

        drop(buf);
        clear_pool();
    }

    #[test]
    fn new_does_not_hold_a_much_larger_pooled_buffer() {
        clear_pool();
        drop(PooledCopyBuffer::new(256 * 1024));
        assert_eq!(pool_capacities(), [256 * 1024]);

        let buf = PooledCopyBuffer::new(64 * 1024);
        assert_eq!(buf.buf.capacity(), 64 * 1024);
        assert_eq!(pool_capacities(), [256 * 1024], "kept for a bulk relay");

        drop(buf);
        clear_pool();
    }

    #[test]
    fn full_pool_evicts_undersized_buffer_so_larger_reusable_capacity_can_enter() {
        clear_pool();

        TCP_COPY_BUFFER_POOL.with(|pool| {
            let mut pool = pool.borrow_mut();
            for _ in 0..TCP_COPY_BUFFER_POOL_MAX_BUFFERS {
                pool.push(Vec::<u8>::with_capacity(4 * 1024));
            }
        });

        let buf = PooledCopyBuffer::new(64 * 1024);
        assert_eq!(
            pool_capacities().len(),
            TCP_COPY_BUFFER_POOL_MAX_BUFFERS - 1,
            "taking a miss from a full undersized pool should make room for the new capacity"
        );
        drop(buf);

        let capacities = pool_capacities();
        assert_eq!(capacities.len(), TCP_COPY_BUFFER_POOL_MAX_BUFFERS);
        assert!(
            capacities.iter().any(|&capacity| capacity >= 64 * 1024),
            "dropping the larger buffer should retain it for future matching requests"
        );

        clear_pool();
    }

    #[test]
    fn oversized_buffer_is_not_retained_or_evicted_into_pool() {
        clear_pool();

        TCP_COPY_BUFFER_POOL.with(|pool| {
            let mut pool = pool.borrow_mut();
            for _ in 0..TCP_COPY_BUFFER_POOL_MAX_BUFFERS {
                pool.push(Vec::<u8>::with_capacity(4 * 1024));
            }
        });

        let buf = PooledCopyBuffer::new(TCP_COPY_BUFFER_POOL_MAX_RETAIN + 1);
        assert_eq!(
            pool_capacities().len(),
            TCP_COPY_BUFFER_POOL_MAX_BUFFERS,
            "oversized allocations are not reusable, so they should not evict retained buffers"
        );
        drop(buf);

        let capacities = pool_capacities();
        assert_eq!(capacities.len(), TCP_COPY_BUFFER_POOL_MAX_BUFFERS);
        assert!(
            capacities.iter().all(|&capacity| capacity < 64 * 1024),
            "oversized buffers should be discarded instead of retained in the pool"
        );

        clear_pool();
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CopyPhase {
    Reading,
    Writing,
    ShuttingDown,
    Done,
}

struct CopyDirectionState {
    phase: CopyPhase,
    buf: PooledCopyBuffer,
    pos: usize,
    cap: usize,
    terminal_read_error: Option<std::io::Error>,
    /// Whether the writer has accepted bytes it may still be holding.
    ///
    /// `poll_write` returning `Ok(n)` does not mean `n` bytes reached the
    /// peer. A buffering writer takes the bytes and keeps them: tokio's
    /// `BufWriter` copies into its own buffer, and `tokio-rustls`'
    /// `poll_write` hands the plaintext to rustls and returns `Ok(n)` even
    /// when the resulting ciphertext could not be pushed to the transport
    /// (`common::Stream::poll_write`'s `(n, would_block)` arm). Until a flush
    /// completes, those bytes are invisible to the peer — and for a
    /// request/response protocol the peer that owes us the next read is
    /// waiting on exactly them.
    ///
    /// Mirrors `need_flush` in tokio's own `CopyBuffer`, which exists for the
    /// same deadlock.
    needs_flush: bool,
    /// What the top-up read that ended the last batch met, carried to the next
    /// read phase so the batch is written first ([`CarriedRead`]). One slot,
    /// so EOF and an error can never both be pending.
    carried: Option<CarriedRead>,
}

/// A terminal read outcome met while topping up a batch that already held
/// bytes (see [`RELAY_TOP_UP_MIN`]). A first read that meets either needs no
/// carrying: it is handled on the spot.
enum CarriedRead {
    /// The top-up read returned EOF. The next read phase half-closes straight
    /// away instead of polling the reader again: a reader past EOF need not
    /// repeat it, and several relay wrappers do not — `AdmittedStream`
    /// (admission closed), `TrustFencedStream` (fence), `H2ConnectTunnel`
    /// (retired / keepalive failed) and `AuthorizationDeadlineStream`
    /// (expired) can answer a second poll with an error, turning a clean EOF
    /// into a read-side failure.
    Eof,
    /// The top-up read failed. The next read phase reports it, after the batch
    /// is written, as a first-read error would be reported — unless writing
    /// the batch fails first. Then the write error ends the direction and this
    /// read error is dropped, the same order as before batching, when the
    /// failing read was simply never reached.
    Err(std::io::Error),
}

/// A relay read at least this large suggests more is ready behind it (issue
/// #5588). Userspace TLS readers (tokio-rustls) return about one decrypted
/// record per read, so without topping the buffer up the relay wrote each
/// record separately: more writes, and the per-write kernel cost, than a
/// relay that batches, plus one receiver wakeup per record on the far side.
///
/// Half a maximum record (8 KiB), not a full one: senders that write in 8 KiB
/// slices emit 8 KiB records — `tokio::io::copy`'s default buffer, for one —
/// and a 16 KiB threshold forwarded those 1:1. Measured on the TCP-TLS echo
/// benchmark, whose backend echoes with `tokio::io::copy`, 8 KiB was 16–31%
/// faster than 16 KiB at every payload size, and as fast as topping up after
/// every read. Small interactive reads still go out at once, with no
/// speculative extra read.
const RELAY_TOP_UP_MIN: usize = 8 * 1024;
/// Bound on extra reads per batch. The relay buffer is usually the real
/// limit: the default adaptive 64 KiB buffer holds four full 16 KiB records
/// (three extra reads) or eight 8 KiB ones (seven); a buffer of 8 KiB or less
/// never batches (a qualifying first read leaves no room); and a peer whose
/// records are all smaller than [`RELAY_TOP_UP_MIN`] never triggers a top-up.
/// With full records this cap only binds on buffers larger than 144 KiB.
const RELAY_TOP_UP_MAX_ROUNDS: usize = 8;

impl CopyDirectionState {
    fn new(buf_size: usize) -> Self {
        Self {
            phase: CopyPhase::Reading,
            buf: PooledCopyBuffer::new(buf_size),
            pos: 0,
            cap: 0,
            terminal_read_error: None,
            needs_flush: false,
            carried: None,
        }
    }
}

/// Outcome of one `poll_read` inside [`poll_copy_direction`], lifted out of
/// the `ReadBuf` borrow of `state.buf` so the pending arm can still reach the
/// writer to flush it.
enum CopyReadOutcome {
    Filled(usize),
    Failed(std::io::Error),
    Pending,
}

/// Enter the half-close phase for one direction.
///
/// `AsyncWrite::poll_shutdown` implies a flush *attempt* — not a completed one
/// and not a successful one. A writer that is still holding bytes it accepted
/// therefore stays under the write-stall deadline across the half-close: the
/// watermark keeps the timestamp of the last accepted write, and only
/// [`finish_half_close`] makes it inert. Disarming here instead would leave
/// `tcp_idle_timeout_seconds: 0` + `tcp_half_close_max_wait_seconds: 0` +
/// a non-zero `backend_write_timeout_ms` with nothing at all bounding a
/// `poll_shutdown` that never resolves — the relay's own buffer is empty by
/// then, so the watermark is the only timer still describing this direction.
///
/// When the direction owes no flush the watermark is already inert; storing
/// the sentinel keeps that explicit instead of resting on the caller's
/// history.
fn begin_half_close(state: &mut CopyDirectionState, write_watermark: Option<&AtomicU64>) {
    if !state.needs_flush
        && let Some(wm) = write_watermark
    {
        wm.store(u64::MAX, Ordering::Relaxed);
    }
    state.phase = CopyPhase::ShuttingDown;
}

/// Failures a half-close may legitimately raise because the peer is already
/// gone.
///
/// The write-path set ([`is_post_eof_benign_write_error`]) is the base.
/// `poll_shutdown` adds one spelling of its own: on a real socket it is
/// `shutdown(SHUT_WR)`, and a peer that has already reset the connection makes
/// that syscall fail with `ENOTCONN` rather than with any of the write errnos.
/// It is the same teardown race seen through a different syscall, and the half
/// that actually lost data still reports it — a peer that vanished mid-relay
/// surfaces `ECONNRESET` on the opposite direction's *read*, which is never
/// reclassified. Admitting it here only avoids double-reporting ordinary
/// teardown.
///
/// **Not every relay writer is a socket, so the set is not errnos alone.** The
/// HBONE inbound byte tunnel hands this loop hyper's `H2Upgraded`
/// (`hbone_proxy.rs`, `TokioIo::new(upgraded)`), whose `poll_shutdown` funnels
/// *every* h2 close reason through `io::Error::new(ErrorKind::Other, …)` —
/// including the `RST_STREAM(NO_ERROR)` a client sends when it is simply done
/// with a tunnel whose other half already finished. None of the errnos above
/// can reach this function from that writer, so the reason itself is the
/// signal: an `h2::Error` in the source chain reporting `NO_ERROR` or `CANCEL`
/// is the same graceful teardown hyper's own read half already treats as clean
/// EOF ([`half_close_h2_reason_is_graceful`]). Every other reason stays a real
/// write-side failure.
///
/// `ConnectionAborted` stays excluded for the reason
/// [`is_post_eof_benign_write_error`] documents: on Linux it can be a kernel
/// abort, not a close-race signal.
fn is_benign_half_close_error(e: &std::io::Error) -> bool {
    is_post_eof_benign_write_error(StreamIoSide::Write, e.kind())
        || matches!(e.kind(), std::io::ErrorKind::NotConnected)
        || half_close_h2_reason_is_graceful(e)
}

/// The h2 half of [`is_benign_half_close_error`]: `NO_ERROR` and `CANCEL` are
/// the two reasons that mean "this stream is simply over".
///
/// The FIRST `h2::Error` in the chain decides, so a real reason is never
/// overridden by something further down. Typed only, matching
/// `retry::error_chain_is_protocol_nack` — a reason inferred from a message
/// would reclassify a genuine truncation as graceful.
///
/// The walk starts at `get_ref()` because `io::Error::source()` returns the
/// *inner* error's source and skips the inner error itself; on the production
/// chain that inner error is hyper's own `Error`, whose cause is the
/// `h2::Error`, so both the direct and the nested wrapping are covered.
///
/// Error path only.
fn half_close_h2_reason_is_graceful(e: &std::io::Error) -> bool {
    let graceful = |h2_err: &h2::Error| {
        let reason = h2_err.reason();
        reason == Some(h2::Reason::NO_ERROR) || reason == Some(h2::Reason::CANCEL)
    };
    if let Some(h2_err) = e
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<h2::Error>())
    {
        return graceful(h2_err);
    }
    let mut source = std::error::Error::source(e);
    while let Some(err) = source {
        if let Some(h2_err) = err.downcast_ref::<h2::Error>() {
            return graceful(h2_err);
        }
        source = std::error::Error::source(err);
    }
    false
}

/// Resolve a completed half-close into this direction's result, and release the
/// write-stall deadline.
///
/// **Deadline.** The half-close has resolved, so nothing this direction
/// accepted is still owed to the writer and the watermark goes inert HERE
/// rather than at [`begin_half_close`]. That is what keeps
/// `backend_write_timeout` on a writer whose implied flush never completes,
/// which is otherwise unbounded when the idle timeout and the half-close cap
/// are both disabled.
///
/// **Result.** `poll_shutdown` implies a flush attempt, not a completed one. A
/// failure means the bytes this direction already credited never left the
/// writer, so reporting a clean completion would hide a truncated tail. Two
/// conditions narrow that to exactly the tail the report is about, because this
/// arm discarded every shutdown error before and widening it too far would turn
/// routine teardown into `total_errors`:
///
/// * the direction must actually have owed a flush — a writer that already
///   flushed everything it accepted truncates nothing when its half-close
///   fails; and
/// * the failure must not be a benign peer-already-gone one
///   ([`is_benign_half_close_error`]). Surfacing those would additionally make
///   an ordinary close race depend on the opposite direction's grace window and
///   on `both_directions_transferred`.
///
/// A qualifying shutdown failure outranks `terminal_read_error`: the only value
/// ever stored there is a userspace-rustls close-without-notify read, which
/// both `classify_phase1_copy_failure` and `drain_half_close_direction` already
/// treat as clean EOF, so nothing is lost by reporting the write failure in its
/// place.
fn finish_half_close(
    outcome: Result<(), std::io::Error>,
    state: &mut CopyDirectionState,
    write_watermark: Option<&AtomicU64>,
) -> Poll<Result<(), (StreamIoSide, std::io::Error)>> {
    let owed_flush = state.needs_flush;
    state.needs_flush = false;
    if let Some(wm) = write_watermark {
        wm.store(u64::MAX, Ordering::Relaxed);
    }
    match outcome {
        Err(e) if owed_flush && !is_benign_half_close_error(&e) => {
            Poll::Ready(Err((StreamIoSide::Write, e)))
        }
        _ => match state.terminal_read_error.take() {
            Some(e) => Poll::Ready(Err((StreamIoSide::Read, e))),
            None => Poll::Ready(Ok(())),
        },
    }
}

// The queue state and watermark are private. Keep their deterministic
// transition check here; end-to-end timeout coverage lives in tests/.
#[cfg(test)]
mod copy_direction_queue_tests {
    use super::*;
    use std::task::Context;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn write_watermark_disarms_only_after_drain_and_rearms_for_new_data() {
        let (mut client, mut client_peer) = tokio::io::duplex(8);
        let (mut backend, mut backend_peer) = tokio::io::duplex(1);
        let mut state = CopyDirectionState::new(8);
        let bytes = AtomicU64::new(0);
        let write_watermark = AtomicU64::new(u64::MAX);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        client_peer.write_all(b"abc").await.unwrap();
        for expected in b"abc" {
            assert!(
                poll_copy_direction(
                    &mut cx,
                    Pin::new(&mut client),
                    Pin::new(&mut backend),
                    &mut state,
                    &bytes,
                    None,
                    None,
                    Some(&write_watermark),
                )
                .is_pending()
            );
            if *expected == b'c' {
                assert!(state.phase == CopyPhase::Reading);
                assert_eq!(write_watermark.load(Ordering::Relaxed), u64::MAX);
            } else {
                assert!(state.phase == CopyPhase::Writing);
                assert_ne!(write_watermark.load(Ordering::Relaxed), u64::MAX);
                assert_eq!(backend_peer.read_u8().await.unwrap(), *expected);
            }
        }
        assert_eq!(bytes.load(Ordering::Relaxed), 3);
        // The final byte still occupies the backend socket buffer. A new
        // client byte is now queued but cannot make write progress.
        client_peer.write_all(b"d").await.unwrap();
        assert!(
            poll_copy_direction(
                &mut cx,
                Pin::new(&mut client),
                Pin::new(&mut backend),
                &mut state,
                &bytes,
                None,
                None,
                Some(&write_watermark),
            )
            .is_pending()
        );
        assert!(state.phase == CopyPhase::Writing);
        assert_ne!(write_watermark.load(Ordering::Relaxed), u64::MAX);
        assert_eq!(bytes.load(Ordering::Relaxed), 3);
    }
}

enum Phase1Outcome {
    ClientToBackend(Result<(), (StreamIoSide, std::io::Error)>),
    BackendToClient(Result<(), (StreamIoSide, std::io::Error)>),
    Watchdog(StreamFirstFailure),
}

fn relay_watchdog_interval(timeouts: &[Option<Duration>]) -> Duration {
    let min_active = timeouts
        .iter()
        .flatten()
        .copied()
        .filter(|d| !d.is_zero())
        .min();
    if min_active.is_some_and(|d| d >= Duration::from_secs(30)) {
        Duration::from_secs(5)
    } else {
        Duration::from_secs(1)
    }
}

fn relay_watchdog(interval: Duration) -> tokio::time::Interval {
    let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + interval, interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker
}

/// Poll one half-duplex copy without splitting the underlying streams.
///
/// **Idle-timer refresh pattern (two-phase):**
/// `last_activity` is stored **before** the write (post-read, pre-write)
/// AND **after** the write (post-write). The pre-write refresh prevents
/// a backpressured write from masquerading as inactivity.
///
/// **Flush progress (issue #5588):** `poll_write` accepting `n` bytes does not
/// mean the peer can see them. Whenever the reader returns `Pending` while the
/// writer is still holding accepted bytes ([`CopyDirectionState::needs_flush`]),
/// this function flushes before parking. Without that, a buffering writer —
/// every `tokio-rustls` stream under transport backpressure — could hold a
/// WebSocket reply or a tunnelled response while both peers waited on each
/// other. The write-stall deadline stays armed across an in-flight flush AND
/// across the half-close that follows it ([`begin_half_close`] /
/// [`finish_half_close`]), so `backend_write_timeout` covers a writer that
/// cannot let go of accepted bytes in either phase. A `poll_shutdown` that
/// fails while the writer still owes a flush, with an errno that is not a
/// benign peer-already-gone one, ends the direction as a write-side failure
/// rather than as a clean completion ([`finish_half_close`]).
///
/// **Read batching (issue #5588):** a read that returns at least
/// [`RELAY_TOP_UP_MIN`] bytes (half a full TLS record's plaintext) is topped up
/// with further reads into the same buffer, while it has room and for at most
/// [`RELAY_TOP_UP_MAX_ROUNDS`] extra reads, so a userspace TLS reader's
/// back-to-back records reach the writer as one write. A short read, `Pending`
/// or EOF ends the batch; EOF is remembered ([`CarriedRead::Eof`]) so the next
/// read phase half-closes without polling the reader again. A read error met
/// while topping up is deferred ([`CarriedRead::Err`]): the batch is written
/// first and the error is then reported as a first-read error would be, unless
/// that write fails first, in which case the write error ends the direction.
///
/// `read_watermark` / `write_watermark` are per-direction inactivity
/// timestamps polled by the `bidirectional_copy` watchdog. Shared via
/// bare references to parent-scoped `AtomicU64`s — no `Arc` indirection
/// on the hot path.
#[allow(clippy::too_many_arguments)]
fn poll_copy_direction<R, W>(
    cx: &mut std::task::Context<'_>,
    mut reader: Pin<&mut R>,
    mut writer: Pin<&mut W>,
    state: &mut CopyDirectionState,
    bytes: &AtomicU64,
    last_activity: Option<&AtomicU64>,
    read_watermark: Option<&AtomicU64>,
    write_watermark: Option<&AtomicU64>,
) -> Poll<Result<(), (StreamIoSide, std::io::Error)>>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    // Local to this single `poll_copy_direction` call: set when the top-up read
    // loop already observed `Poll::Pending` (and thus registered `cx.waker()`
    // on `reader`). If `CopyPhase::Writing` finishes synchronously in this same
    // poll, we flush and park immediately instead of looping back for a
    // redundant `poll_read` traversal. Automatically resets if `poll_write`
    // returns `Poll::Pending`.
    let mut reader_parked = false;
    loop {
        match state.phase {
            CopyPhase::Done => return Poll::Ready(Ok(())),
            CopyPhase::ShuttingDown => {
                return match writer.as_mut().poll_shutdown(cx) {
                    Poll::Ready(outcome) => {
                        state.phase = CopyPhase::Done;
                        finish_half_close(outcome, state, write_watermark)
                    }
                    Poll::Pending => Poll::Pending,
                };
            }
            CopyPhase::Reading => {
                let read_outcome = if let Some(carried) = state.carried.take() {
                    match carried {
                        CarriedRead::Err(e) => CopyReadOutcome::Failed(e),
                        // The top-up that ended the last batch already saw
                        // EOF, so take the half-close path without polling
                        // the reader again (see `CarriedRead::Eof`).
                        CarriedRead::Eof => CopyReadOutcome::Filled(0),
                    }
                } else {
                    let mut read_buf = ReadBuf::new(state.buf.as_mut_slice());
                    match reader.as_mut().poll_read(cx, &mut read_buf) {
                        Poll::Ready(Ok(())) => {
                            // Top the batch up while a full record's worth keeps
                            // arriving and the buffer has room (see
                            // `RELAY_TOP_UP_MIN`). A short read, EOF or
                            // `Pending` (waker already registered) ends the
                            // batch; EOF and an error are both carried to the
                            // next read phase so the bytes already read are
                            // written first.
                            let mut last = read_buf.filled().len();
                            let mut rounds = 0;
                            while last >= RELAY_TOP_UP_MIN
                                && read_buf.remaining() > 0
                                && rounds < RELAY_TOP_UP_MAX_ROUNDS
                            {
                                let before = read_buf.filled().len();
                                match reader.as_mut().poll_read(cx, &mut read_buf) {
                                    Poll::Ready(Ok(())) => {
                                        last = read_buf.filled().len() - before;
                                        if last == 0 {
                                            state.carried = Some(CarriedRead::Eof);
                                            break;
                                        }
                                    }
                                    Poll::Ready(Err(e)) => {
                                        state.carried = Some(CarriedRead::Err(e));
                                        break;
                                    }
                                    Poll::Pending => {
                                        reader_parked = true;
                                        break;
                                    }
                                }
                                rounds += 1;
                            }
                            CopyReadOutcome::Filled(read_buf.filled().len())
                        }
                        Poll::Ready(Err(e)) => CopyReadOutcome::Failed(e),
                        Poll::Pending => CopyReadOutcome::Pending,
                    }
                };
                let n = match read_outcome {
                    CopyReadOutcome::Filled(n) => n,
                    CopyReadOutcome::Failed(e) => {
                        // rustls represents a TCP FIN without close_notify as an
                        // error, but the relay later classifies it as clean EOF.
                        // Preserve true-EOF semantics by half-closing the opposite
                        // writer before returning the error for classification.
                        if is_userspace_tls_close_without_notify(StreamIoSide::Read, e.kind(), &e) {
                            state.terminal_read_error = Some(e);
                            begin_half_close(state, write_watermark);
                            continue;
                        }
                        return Poll::Ready(Err((StreamIoSide::Read, e)));
                    }
                    CopyReadOutcome::Pending => {
                        // The reader has nothing more for now, so this direction
                        // is about to park on it. Anything the writer accepted
                        // but is still holding has to go out HERE: parking while
                        // a buffering writer retains bytes is a deadlock whenever
                        // the next read depends on the peer seeing them —
                        // request/response over a TLS tunnel, a WebSocket reply,
                        // an HBONE byte tunnel. Tokio's `CopyBuffer::poll_copy`
                        // flushes at exactly this point for the same reason.
                        //
                        // Cost: at most one `poll_flush` per accepted batch, not
                        // per byte, and an unbuffered writer's `poll_flush` is a
                        // no-op (`TcpStream`, `DuplexStream`, and the HBONE
                        // `H2ConnectTunnel`, whose h2 driver flushes on its own),
                        // so the plain-TCP hot path gains no syscall.
                        if state.needs_flush {
                            match writer.as_mut().poll_flush(cx) {
                                Poll::Ready(Ok(())) => {
                                    state.needs_flush = false;
                                    // Nothing is queued for the peer any more,
                                    // in this relay's buffer or inside the
                                    // writer, so the write-stall deadline goes
                                    // inert. While the flush is still in flight
                                    // it stays armed at the last accepted write,
                                    // which is what keeps a writer that is
                                    // holding bytes under `backend_write_timeout`
                                    // instead of only under the idle timeout.
                                    if let Some(wm) = write_watermark {
                                        wm.store(u64::MAX, Ordering::Relaxed);
                                    }
                                }
                                Poll::Ready(Err(e)) => {
                                    return Poll::Ready(Err((StreamIoSide::Write, e)));
                                }
                                Poll::Pending => return Poll::Pending,
                            }
                        }
                        // `poll_read` already registered this task's waker.
                        return Poll::Pending;
                    }
                };
                if n == 0 {
                    begin_half_close(state, write_watermark);
                    continue;
                }

                // Single clock read shared across all watermarks updated by this read event.
                if read_watermark.is_some() || last_activity.is_some() || write_watermark.is_some()
                {
                    let now = coarse_now_ms();
                    if let Some(wm) = read_watermark {
                        wm.store(now, Ordering::Relaxed);
                    }
                    if let Some(la) = last_activity {
                        la.store(now, Ordering::Relaxed);
                    }
                    if let Some(wm) = write_watermark {
                        // Prime the watermark before entering the write loop —
                        // captures "we have `n` bytes ready to write as of `now`".
                        wm.store(now, Ordering::Relaxed);
                    }
                }
                state.pos = 0;
                state.cap = n;
                state.phase = CopyPhase::Writing;
            }
            CopyPhase::Writing => {
                while state.pos < state.cap {
                    let poll_result = {
                        let chunk = &state.buf.as_slice()[state.pos..state.cap];
                        writer.as_mut().poll_write(cx, chunk)
                    };
                    match poll_result {
                        Poll::Ready(Ok(0)) => {
                            return Poll::Ready(Err((
                                StreamIoSide::Write,
                                std::io::Error::new(
                                    std::io::ErrorKind::WriteZero,
                                    "write returned 0 bytes",
                                ),
                            )));
                        }
                        Poll::Ready(Ok(nw)) => {
                            state.pos += nw;
                            // Accepted is not delivered: a buffering writer may
                            // still be holding these bytes. Owe a flush before
                            // this direction parks on its reader.
                            state.needs_flush = true;
                            // Count as soon as the destination accepts bytes,
                            // matching splice. Waiting until the whole chunk
                            // lands would report zero when a stalled write is
                            // cut by the authorization deadline — the same
                            // shape as the unbounded fast path, which this
                            // direction-tracking path exists to avoid.
                            // Stack-local single-task counter (never shared across
                            // threads): relaxed load+add+store avoids an x86-64
                            // `LOCK XADD` per write.
                            let updated = bytes.load(Ordering::Relaxed).wrapping_add(nw as u64);
                            bytes.store(updated, Ordering::Relaxed);
                            if let Some(wm) = write_watermark {
                                wm.store(coarse_now_ms(), Ordering::Relaxed);
                            }
                        }
                        Poll::Ready(Err(e)) => {
                            return Poll::Ready(Err((StreamIoSide::Write, e)));
                        }
                        Poll::Pending => return Poll::Pending,
                    }
                }

                // Nothing remains queued in this relay's own buffer, but the
                // writer may still be holding what it just accepted. Client
                // silence must not retain the previous write-stall deadline —
                // and it does not: the reader-pending branch above (or the
                // `reader_parked` fast path below) flushes and disarms the
                // watermark immediately, so the deadline is released exactly
                // when the bytes are actually gone rather than when they were
                // merely handed over.
                state.pos = 0;
                state.cap = 0;
                state.phase = CopyPhase::Reading;
                if let Some(la) = last_activity {
                    la.store(coarse_now_ms(), Ordering::Relaxed);
                }
                if reader_parked {
                    if state.needs_flush {
                        match writer.as_mut().poll_flush(cx) {
                            Poll::Ready(Ok(())) => {
                                state.needs_flush = false;
                                if let Some(wm) = write_watermark {
                                    wm.store(u64::MAX, Ordering::Relaxed);
                                }
                            }
                            Poll::Ready(Err(e)) => {
                                return Poll::Ready(Err((StreamIoSide::Write, e)));
                            }
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    return Poll::Pending;
                }
            }
        }
    }
}

async fn copy_direction_to_completion<R, W>(
    reader: &mut R,
    writer: &mut W,
    state: &mut CopyDirectionState,
    bytes: &AtomicU64,
    last_activity: Option<&AtomicU64>,
    read_watermark: Option<&AtomicU64>,
    write_watermark: Option<&AtomicU64>,
) -> Result<(), (StreamIoSide, std::io::Error)>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    poll_fn(|cx| {
        poll_copy_direction(
            cx,
            Pin::new(&mut *reader),
            Pin::new(&mut *writer),
            state,
            bytes,
            last_activity,
            read_watermark,
            write_watermark,
        )
    })
    .await
}

fn direction_label(direction: Direction) -> &'static str {
    match direction {
        Direction::ClientToBackend => "client→backend",
        Direction::BackendToClient => "backend→client",
        Direction::Unknown => "unknown",
    }
}

fn classify_phase1_copy_failure(
    direction: Direction,
    side: StreamIoSide,
    e: std::io::Error,
) -> (Option<StreamFirstFailure>, bool) {
    // Capture raw kind before `e` is consumed by anyhow::Error::new.
    let kind = e.kind();
    if is_userspace_tls_close_without_notify(side, kind, &e) {
        // Peer TCP FIN without TLS `close_notify` is ordinary teardown on
        // the userspace rustls path — treat the read as clean EOF so the
        // summary omits `error_class`. kTLS is unchanged: a bare FIN there
        // remains truncation.
        return (None, false);
    }
    let benign_write = is_post_eof_benign_write_error(side, kind);
    let label = direction_label(direction);
    let msg = format!("Bidirectional copy error ({}, {:?}): {}", label, side, e);
    // Wrap via `anyhow::Error::new(e)` so the source chain keeps the
    // underlying `io::Error` — `classify_stream_error` walks
    // `Error::source()` to downcast and read `io::ErrorKind`.
    let err: anyhow::Error =
        anyhow::Error::new(e).context(format!("Bidirectional copy error ({}, {:?})", label, side));
    (
        Some((direction, classify_stream_error(&err), Some(side), msg)),
        benign_write,
    )
}

/// Userspace rustls surfaces a peer that TCP-FINs without `close_notify` as
/// `UnexpectedEof` whose Display contains [`crate::retry::TLS_CLOSE_WITHOUT_NOTIFY`].
/// Restricted to the read side: a write error with that wording is not a
/// clean EOF.
fn is_userspace_tls_close_without_notify(
    side: StreamIoSide,
    kind: std::io::ErrorKind,
    e: &std::io::Error,
) -> bool {
    side == StreamIoSide::Read
        && kind == std::io::ErrorKind::UnexpectedEof
        && crate::retry::error_is_tls_close_without_notify(e)
}

fn phase1_watchdog_failure(
    last_activity: Option<&AtomicU64>,
    timeout_ms: u64,
    b2c_read_watermark: Option<&AtomicU64>,
    backend_read_timeout_ms: u64,
    c2b_write_watermark: Option<&AtomicU64>,
    backend_write_timeout_ms: u64,
) -> Option<StreamFirstFailure> {
    let now = coarse_now_ms();
    // Per-direction inactivity checks (backend_read_timeout /
    // backend_write_timeout). Checked before the bidirectional idle timeout so
    // a stale single direction is caught even when the other direction is
    // still active.
    if let Some(wm) = b2c_read_watermark
        && now.saturating_sub(wm.load(Ordering::Relaxed)) >= backend_read_timeout_ms
    {
        return Some((
            Direction::BackendToClient,
            ErrorClass::ReadWriteTimeout,
            Some(StreamIoSide::Read),
            "backend read inactivity timeout".to_string(),
        ));
    }
    if let Some(wm) = c2b_write_watermark
        && now.saturating_sub(wm.load(Ordering::Relaxed)) >= backend_write_timeout_ms
    {
        return Some((
            Direction::ClientToBackend,
            ErrorClass::ReadWriteTimeout,
            Some(StreamIoSide::Write),
            "backend write inactivity timeout".to_string(),
        ));
    }
    if let Some(la) = last_activity
        && now.saturating_sub(la.load(Ordering::Relaxed)) >= timeout_ms
    {
        return Some((
            Direction::Unknown,
            ErrorClass::ReadWriteTimeout,
            None,
            STREAM_RELAY_IDLE_TIMEOUT_MESSAGE.to_string(),
        ));
    }
    None
}

fn poll_ready_watchdog_ticks(
    watchdog: &mut tokio::time::Interval,
    cx: &mut std::task::Context<'_>,
    mut on_tick: impl FnMut() -> Option<StreamFirstFailure>,
) -> Poll<Option<StreamFirstFailure>> {
    loop {
        match Pin::new(&mut *watchdog).poll_tick(cx) {
            Poll::Ready(_) => {
                if let Some(failure) = on_tick() {
                    return Poll::Ready(Some(failure));
                }
            }
            Poll::Pending => return Poll::Pending,
        }
    }
}

/// Bidirectional stream copy between client and backend.
///
/// Polls both half-duplex copies from one task against pinned mutable stream
/// references so whichever direction fails first is recorded in
/// `first_failure`. Per-direction byte counts are preserved even when one half
/// errors.
///
/// After Phase 1 (race the two directions) completes, Phase 2 waits for the
/// remaining direction:
///
/// * If Phase 1 ended with a **clean EOF** (one side finished its send without
///   error), the remaining direction is awaited **unbounded** — this preserves
///   half-close semantics for request/response protocols (SMTP, IMAP,
///   HTTP-over-TCP passthrough) where the client finishes sending first and
///   the backend then takes arbitrary time to respond. The idle timeout still
///   applies, so a stuck peer cannot wedge the connection indefinitely.
/// * If Phase 1 ended with an **error** or the **idle timeout** fired, the
///   remaining direction is awaited with a short 100ms grace window so we
///   can capture any error it would produce without hanging on a bad peer.
///
/// When `idle_timeout` is `Some(d)` and non-zero, the connection is closed
/// if no data is received on either side for the given duration.
///
/// **Fast path**: When `idle_timeout`, `half_close_cap`,
/// `backend_read_timeout`, and `backend_write_timeout` are all `None` or zero
/// *and* no authorization bound is armed, the function delegates to
/// `tokio::io::copy_bidirectional_with_sizes`, skipping the Phase 1/Phase 2
/// machinery. This restores the historical zero-overhead behaviour for
/// deployments that explicitly disable all relay bounds. The trade-off: on
/// error the fast path loses `first_failure` direction attribution (reports
/// `Direction::Unknown`) and reports zero per-direction byte counts — tokio's
/// bidirectional copy does not expose partial totals on `Err`. That
/// zero-on-error shape is intentional and reachable only when the operator
/// sets idle timeout, half-close cap, and both backend inactivity timeouts
/// to `0`; any non-zero bound opts into the direction-tracking path which
/// preserves counters. An authorization-bound stream never takes this fast
/// path: tokio's copy can park both halves on the opposite endpoint and
/// starve the client-leg wrapper. Clean completion preserves per-direction
/// byte counts. An admission-revocation bound ([`RelayRevocation`]) is raced
/// at the same top-level points and likewise refuses the fast path.
#[allow(clippy::too_many_arguments)]
async fn bidirectional_copy<C, B>(
    client: C,
    backend: B,
    idle_timeout: Option<Duration>,
    half_close_cap: Option<Duration>,
    backend_read_timeout: Option<Duration>,
    backend_write_timeout: Option<Duration>,
    buf_size: usize,
    auth_deadline: Option<AuthorizationCopyBound>,
) -> StreamCopyResult
where
    C: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    bidirectional_copy_with_bounds(
        client,
        backend,
        idle_timeout,
        half_close_cap,
        backend_read_timeout,
        backend_write_timeout,
        buf_size,
        auth_deadline,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn bidirectional_copy_with_bounds<C, B>(
    mut client: C,
    mut backend: B,
    idle_timeout: Option<Duration>,
    half_close_cap: Option<Duration>,
    backend_read_timeout: Option<Duration>,
    backend_write_timeout: Option<Duration>,
    buf_size: usize,
    auth_deadline: Option<AuthorizationCopyBound>,
    revocation: Option<RelayRevocation>,
) -> StreamCopyResult
where
    C: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    // Fast path: all per-direction bounds disabled → use tokio's optimised
    // bidirectional copy directly. No split (no BiLock overhead), no select
    // loop. On error we classify with `Direction::Unknown` because
    // `copy_bidirectional_with_sizes` doesn't report which half failed first,
    // and we report zero byte counts because that API does not return partial
    // totals on `Err` (intentional trade-off for the all-bounds-disabled
    // path; see the function-level doc).
    // `backend_read_timeout` / `backend_write_timeout` inherently require the
    // direction-tracking path — they wrap individual `read`/`write` polls,
    // which tokio's bidirectional copy does not expose. Any non-zero timeout
    // here opts out of the fast path. An authorization or revocation bound
    // also opts out: the fast path can park both halves on the opposite
    // endpoint and never poll the wrapped client leg.
    let idle_disabled = idle_timeout.is_none_or(|d| d.is_zero());
    let cap_disabled = half_close_cap.is_none_or(|d| d.is_zero());
    let read_to_disabled = backend_read_timeout.is_none_or(|d| d.is_zero());
    let write_to_disabled = backend_write_timeout.is_none_or(|d| d.is_zero());
    if idle_disabled
        && cap_disabled
        && read_to_disabled
        && write_to_disabled
        && auth_deadline.is_none()
        && revocation.is_none()
    {
        return match tokio::io::copy_bidirectional_with_sizes(
            &mut client,
            &mut backend,
            buf_size,
            buf_size,
        )
        .await
        {
            Ok((c2b, b2c)) => StreamCopyResult {
                bytes_client_to_backend: c2b,
                bytes_backend_to_client: b2c,
                first_failure: None,
            },
            Err(e) => {
                let msg = e.to_string();
                let err: anyhow::Error = anyhow::anyhow!("Bidirectional copy error: {}", e);
                StreamCopyResult {
                    bytes_client_to_backend: 0,
                    bytes_backend_to_client: 0,
                    first_failure: Some((
                        Direction::Unknown,
                        classify_stream_error(&err),
                        None,
                        msg,
                    )),
                }
            }
        };
    }

    // Stack-allocated counters and watermarks — no Arc indirection on the
    // hot path. The pinned futures borrow these directly via references.
    let c2b_bytes = AtomicU64::new(0);
    let b2c_bytes = AtomicU64::new(0);

    let now = coarse_now_ms();
    let last_activity_storage = AtomicU64::new(now);
    let idle_timeout_active = idle_timeout.is_some_and(|t| !t.is_zero());
    let last_activity: Option<&AtomicU64> = if idle_timeout_active {
        Some(&last_activity_storage)
    } else {
        None
    };

    // Per-direction inactivity watermarks. Stored on the stack alongside the
    // futures they protect — zero heap allocation, zero pointer chase.
    // Read watermark starts at `now` — a silent backend is immediately stale.
    // Write watermark starts at u64::MAX (sentinel) so the check stays inert
    // while c2b has no data queued to send. `poll_copy_direction` primes it
    // with `now` the moment a read succeeds (before the write loop), so a
    // stuck backend send buffer still fires the timeout. Without the sentinel,
    // push-only traffic (backend→client, client silent) would falsely fire the
    // write timeout because no c2b read/write ever refreshes the watermark.
    let b2c_read_wm_storage = AtomicU64::new(now);
    let c2b_write_wm_storage = AtomicU64::new(u64::MAX);
    let read_wm_active = backend_read_timeout.is_some_and(|d| !d.is_zero());
    let write_wm_active = backend_write_timeout.is_some_and(|d| !d.is_zero());
    let b2c_read_watermark: Option<&AtomicU64> = if read_wm_active {
        Some(&b2c_read_wm_storage)
    } else {
        None
    };
    let c2b_write_watermark: Option<&AtomicU64> = if write_wm_active {
        Some(&c2b_write_wm_storage)
    } else {
        None
    };

    // Per-direction layout:
    // * c2b reads from CLIENT and writes to BACKEND — the write watermark
    //   tracks `backend_write_timeout` (c2b_write_watermark).
    // * b2c reads from BACKEND and writes to CLIENT — the read watermark
    //   tracks `backend_read_timeout` (b2c_read_watermark).
    //
    // Both states are polled from this single task against pinned `&mut`
    // streams. That preserves the old race/timeout semantics without
    // `tokio::io::split()`'s BiLock on every read/write.
    let mut c2b_state = CopyDirectionState::new(buf_size);
    let mut b2c_state = CopyDirectionState::new(buf_size);

    let timeout_ms = idle_timeout.map(|t| t.as_millis() as u64).unwrap_or(0);
    let backend_read_timeout_ms = backend_read_timeout
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let backend_write_timeout_ms = backend_write_timeout
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let any_watchdog_active = idle_timeout_active || read_wm_active || write_wm_active;
    let mut watchdog = any_watchdog_active.then(|| {
        relay_watchdog(relay_watchdog_interval(&[
            idle_timeout,
            backend_read_timeout,
            backend_write_timeout,
        ]))
    });
    // Top-level authorization timer: polled even when both copy halves are
    // parked on the opposite endpoint, so a stalled backend cannot starve
    // the admitted credential's deadline. Direct Instant race, not a
    // periodic watchdog tick.
    let mut auth_deadline_sleep = auth_deadline
        .as_ref()
        .map(|bound| Box::pin(tokio::time::sleep_until(bound.at)));
    // Top-level admission revocation: same placement and rationale as the
    // authorization timer, driven by the HBONE admission fence.
    let mut revocation_wait: Option<ArmedRelayRevocation> = revocation
        .map(|RelayRevocation { token, message }| (message, Box::pin(token.cancelled_owned())));

    // Phase 1: race the two directions (plus optional idle check).
    let mut first_failure: Option<(Direction, ErrorClass, Option<StreamIoSide>, String)> = None;
    // Captured *before* `e` is moved into `anyhow::Error::new(e)` so that the
    // Phase 2 grace-window reclassification can use the precise raw
    // `io::ErrorKind` rather than the lossy classified `ErrorClass`. Two
    // failure kinds collide on `ErrorClass::ConnectionClosed`: `BrokenPipe`
    // (benign close race, admit) and `ConnectionAborted` (kernel abort, do
    // NOT admit). `WriteZero` collapses to `ErrorClass::RequestError` and
    // would otherwise be missed entirely. Storing the precise admission
    // decision here keeps Phase 2 in lockstep with `is_post_eof_benign_write_error`.
    let mut phase1_benign_write_candidate: bool = false;
    let mut c2b_done = false;
    let mut b2c_done = false;
    let mut poll_c2b_first = true;

    let phase1_outcome = poll_fn(|cx| {
        // Fairness invariant: each live direction is polled exactly once per
        // poll_fn invocation; the first-polled direction alternates each call.
        // The authorization deadline is polled FIRST so a simultaneously ready
        // write cannot escape after the credential has expired.
        if let Some(sleep) = auth_deadline_sleep.as_mut()
            && std::future::Future::poll(sleep.as_mut(), cx).is_ready()
        {
            if let Some(bound) = auth_deadline.as_ref() {
                bound.expired.store(true, Ordering::Release);
            }
            return Poll::Ready(Phase1Outcome::Watchdog(
                authorization_expired_first_failure(),
            ));
        }
        if let Some((message, wait)) = revocation_wait.as_mut()
            && std::future::Future::poll(wait.as_mut(), cx).is_ready()
        {
            return Poll::Ready(Phase1Outcome::Watchdog(relay_revoked_first_failure(
                message,
            )));
        }

        let poll_c2b_this_turn = poll_c2b_first;
        poll_c2b_first = !poll_c2b_first;

        if poll_c2b_this_turn && !c2b_done {
            match poll_copy_direction(
                cx,
                Pin::new(&mut client),
                Pin::new(&mut backend),
                &mut c2b_state,
                &c2b_bytes,
                last_activity,
                None,
                c2b_write_watermark,
            ) {
                Poll::Ready(result) => return Poll::Ready(Phase1Outcome::ClientToBackend(result)),
                Poll::Pending => {}
            }
        }
        if !b2c_done {
            match poll_copy_direction(
                cx,
                Pin::new(&mut backend),
                Pin::new(&mut client),
                &mut b2c_state,
                &b2c_bytes,
                last_activity,
                b2c_read_watermark,
                None,
            ) {
                Poll::Ready(result) => return Poll::Ready(Phase1Outcome::BackendToClient(result)),
                Poll::Pending => {}
            }
        }
        if !poll_c2b_this_turn && !c2b_done {
            match poll_copy_direction(
                cx,
                Pin::new(&mut client),
                Pin::new(&mut backend),
                &mut c2b_state,
                &c2b_bytes,
                last_activity,
                None,
                c2b_write_watermark,
            ) {
                Poll::Ready(result) => return Poll::Ready(Phase1Outcome::ClientToBackend(result)),
                Poll::Pending => {}
            }
        }
        if let Some(watchdog) = watchdog.as_mut() {
            match poll_ready_watchdog_ticks(watchdog, cx, || {
                phase1_watchdog_failure(
                    last_activity,
                    timeout_ms,
                    b2c_read_watermark,
                    backend_read_timeout_ms,
                    c2b_write_watermark,
                    backend_write_timeout_ms,
                )
            }) {
                Poll::Ready(Some(failure)) => return Poll::Ready(Phase1Outcome::Watchdog(failure)),
                Poll::Ready(None) | Poll::Pending => {}
            }
        }
        Poll::Pending
    })
    .await;

    match phase1_outcome {
        Phase1Outcome::ClientToBackend(result) => {
            c2b_done = true;
            if let Err((side, e)) = result {
                let (failure, benign_write) =
                    classify_phase1_copy_failure(Direction::ClientToBackend, side, e);
                first_failure = failure;
                phase1_benign_write_candidate = benign_write;
            }
        }
        Phase1Outcome::BackendToClient(result) => {
            b2c_done = true;
            if let Err((side, e)) = result {
                let (failure, benign_write) =
                    classify_phase1_copy_failure(Direction::BackendToClient, side, e);
                first_failure = failure;
                phase1_benign_write_candidate = benign_write;
            }
        }
        Phase1Outcome::Watchdog(failure) => {
            first_failure = Some(failure);
        }
    }

    // Phase 2: drain the remaining direction.
    //
    // Two cases:
    //
    // * **Clean EOF** (`first_failure.is_none()`): one side finished its send
    //   without error — most commonly a half-close where the client finished
    //   sending and the backend is still generating a large/slow response (or
    //   vice versa). Wait for the remaining direction to complete naturally,
    //   bounded by (a) the idle timeout and (b) the half-close hard cap. The
    //   idle timeout handles "peer went silent"; the hard cap (`half_close_cap`)
    //   handles the pathological case where idle timeout is disabled
    //   (`FERRUM_TCP_IDLE_TIMEOUT_SECONDS=0`) and the peer stalls forever.
    //   Capping at 100ms here would truncate slow-response protocols (SMTP,
    //   IMAP, HTTP-over-TCP passthrough) — the default 5 min hard cap is
    //   generous enough for any realistic response, while still preventing
    //   permanent task leaks.
    //
    // * **Error or idle timeout** (`first_failure.is_some()`): both halves are
    //   likely in a bad state. Give the remaining direction a brief grace
    //   window to capture any error it would produce, then move on. Do not
    //   block the connection teardown on a stuck peer.
    let clean_eof = first_failure.is_none();
    if !c2b_done {
        if clean_eof {
            first_failure = drain_remaining_or_terminate(
                auth_deadline.as_ref(),
                auth_deadline_sleep.as_mut(),
                revocation_wait.as_mut(),
                drain_half_close_direction(
                    &mut client,
                    &mut backend,
                    &mut c2b_state,
                    &c2b_bytes,
                    last_activity,
                    idle_timeout,
                    timeout_ms,
                    half_close_cap,
                    Direction::ClientToBackend,
                    c2b_write_watermark,
                    backend_write_timeout_ms,
                    &c2b_bytes,
                    &b2c_bytes,
                ),
            )
            .await;
        } else {
            match tokio::time::timeout(
                BIDIRECTIONAL_DRAIN_GRACE,
                copy_direction_to_completion(
                    &mut client,
                    &mut backend,
                    &mut c2b_state,
                    &c2b_bytes,
                    last_activity,
                    None,
                    c2b_write_watermark,
                ),
            )
            .await
            {
                Ok(Ok(())) => {
                    // Phase 1 errored on b2c but c2b completed cleanly in
                    // the grace window. Reclassify as graceful only if:
                    //   (a) the Phase 1 error was a benign write-after-close
                    //       (precise raw-`io::ErrorKind` check captured at
                    //       Phase 1 time — see `phase1_benign_write_candidate`),
                    //   AND
                    //   (b) both directions actually transferred bytes — this
                    //       filters the "backend died before responding"
                    //       and "connection never carried traffic" cases
                    //       that would otherwise be silently re-labelled
                    //       as graceful (see `both_directions_transferred`).
                    if phase1_benign_write_candidate
                        && both_directions_transferred(&c2b_bytes, &b2c_bytes)
                    {
                        first_failure = None;
                    }
                }
                Ok(Err((side, e))) => {
                    if first_failure.is_none() {
                        let (failure, _) =
                            classify_phase1_copy_failure(Direction::ClientToBackend, side, e);
                        first_failure = failure;
                    }
                }
                Err(_) => { /* grace expired — leave counters as-is */ }
            }
        }
    }
    if !b2c_done {
        if clean_eof {
            first_failure = drain_remaining_or_terminate(
                auth_deadline.as_ref(),
                auth_deadline_sleep.as_mut(),
                revocation_wait.as_mut(),
                drain_half_close_direction(
                    &mut backend,
                    &mut client,
                    &mut b2c_state,
                    &b2c_bytes,
                    last_activity,
                    idle_timeout,
                    timeout_ms,
                    half_close_cap,
                    Direction::BackendToClient,
                    b2c_read_watermark,
                    backend_read_timeout_ms,
                    &c2b_bytes,
                    &b2c_bytes,
                ),
            )
            .await;
        } else {
            match tokio::time::timeout(
                BIDIRECTIONAL_DRAIN_GRACE,
                copy_direction_to_completion(
                    &mut backend,
                    &mut client,
                    &mut b2c_state,
                    &b2c_bytes,
                    last_activity,
                    b2c_read_watermark,
                    None,
                ),
            )
            .await
            {
                Ok(Ok(())) => {
                    // Symmetric to the c2b grace path — see comment above.
                    if phase1_benign_write_candidate
                        && both_directions_transferred(&c2b_bytes, &b2c_bytes)
                    {
                        first_failure = None;
                    }
                }
                Ok(Err((side, e))) => {
                    if first_failure.is_none() {
                        let (failure, _) =
                            classify_phase1_copy_failure(Direction::BackendToClient, side, e);
                        first_failure = failure;
                    }
                }
                Err(_) => { /* grace expired — leave counters as-is */ }
            }
        }
    }

    StreamCopyResult {
        bytes_client_to_backend: c2b_bytes.load(Ordering::Relaxed),
        bytes_backend_to_client: b2c_bytes.load(Ordering::Relaxed),
        first_failure,
    }
}

/// Race a Phase-2 half-close drain against the remaining authorization
/// deadline and the admission-revocation bound. When neither bound is armed
/// this is exactly `drain.await`. Both bounds are polled ahead of the drain
/// so a simultaneously ready write cannot escape after either has fired.
async fn drain_remaining_or_terminate<F>(
    bound: Option<&AuthorizationCopyBound>,
    mut sleep: Option<&mut Pin<Box<tokio::time::Sleep>>>,
    mut revocation: Option<&mut ArmedRelayRevocation>,
    drain: F,
) -> Option<StreamFirstFailure>
where
    F: std::future::Future<Output = Option<StreamFirstFailure>>,
{
    if sleep.is_none() && revocation.is_none() {
        return drain.await;
    }
    let mut drain = std::pin::pin!(drain);
    poll_fn(|cx| {
        if let Some(sleep) = sleep.as_deref_mut()
            && std::future::Future::poll(sleep.as_mut(), cx).is_ready()
        {
            if let Some(bound) = bound {
                bound.expired.store(true, Ordering::Release);
            }
            return Poll::Ready(Some(authorization_expired_first_failure()));
        }
        if let Some((message, wait)) = revocation.as_deref_mut()
            && std::future::Future::poll(wait.as_mut(), cx).is_ready()
        {
            return Poll::Ready(Some(relay_revoked_first_failure(message)));
        }
        drain.as_mut().poll(cx)
    })
    .await
}

/// Drain one direction of the bidirectional copy during the clean-EOF half-close
/// phase. Returns `Some(first_failure_tuple)` when the drain ends in an error,
/// an idle timeout, a per-direction inactivity timeout, or the half-close hard
/// cap. Returns `None` when the drain completes cleanly.
///
/// Precondition: the *opposite* half of the bidirectional relay has already
/// completed with a clean EOF (the caller only invokes this function on the
/// `clean_eof` branch). This is load-bearing for the write-after-close
/// reclassification below — a benign `EPIPE` / `ECONNRESET` / `WriteZero`
/// on the remaining direction's write side is the tail of the opposite
/// peer's TLS close_notify → FIN dance, and should be reported as
/// graceful shutdown (return `None`) rather than a transport error.
#[allow(clippy::too_many_arguments)]
async fn drain_half_close_direction<R, W>(
    reader: &mut R,
    writer: &mut W,
    state: &mut CopyDirectionState,
    bytes: &AtomicU64,
    last_activity: Option<&AtomicU64>,
    idle_timeout: Option<Duration>,
    timeout_ms: u64,
    half_close_cap: Option<Duration>,
    direction: Direction,
    direction_watermark: Option<&AtomicU64>,
    direction_timeout_ms: u64,
    c2b_bytes: &AtomicU64,
    b2c_bytes: &AtomicU64,
) -> Option<(Direction, ErrorClass, Option<StreamIoSide>, String)>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let half_close_cap_active = half_close_cap.is_some_and(|d| !d.is_zero());
    let any_timer_active =
        last_activity.is_some() || direction_watermark.is_some() || half_close_cap_active;
    let mut watchdog = any_timer_active.then(|| {
        relay_watchdog(relay_watchdog_interval(&[
            idle_timeout,
            direction_watermark.map(|_| Duration::from_millis(direction_timeout_ms)),
            half_close_cap,
        ]))
    });
    let phase2_start = Instant::now();
    poll_fn(|cx| {
        match poll_copy_direction(
            cx,
            Pin::new(&mut *reader),
            Pin::new(&mut *writer),
            state,
            bytes,
            last_activity,
            if direction == Direction::BackendToClient {
                direction_watermark
            } else {
                None
            },
            if direction == Direction::ClientToBackend {
                direction_watermark
            } else {
                None
            },
        ) {
            Poll::Ready(result) => {
                if let Err((side, e)) = result {
                    // Opposite half already EOF'd cleanly (drain_half_close_direction
                    // precondition). A benign write-after-close here is the tail
                    // of graceful shutdown — but only if both directions
                    // actually transferred bytes. Without that second piece of
                    // evidence we'd silently re-label "client connected and
                    // immediately half-closed" or "backend died before
                    // responding" (asymmetric truncation) as graceful and
                    // hide real failures from operator dashboards.
                    //
                    // A userspace rustls missing-`close_notify` read is the
                    // same clean EOF as a TCP FIN: it does not require the
                    // both-directions gate.
                    if is_userspace_tls_close_without_notify(side, e.kind(), &e)
                        || (is_post_eof_benign_write_error(side, e.kind())
                            && both_directions_transferred(c2b_bytes, b2c_bytes))
                    {
                        return Poll::Ready(None);
                    }
                    let msg = e.to_string();
                    let dir_label = direction_label(direction);
                    let err: anyhow::Error = anyhow::Error::new(e).context(format!(
                        "Bidirectional copy error ({}, {:?})",
                        dir_label, side
                    ));
                    return Poll::Ready(Some((
                        direction,
                        classify_stream_error(&err),
                        Some(side),
                        msg,
                    )));
                }
                return Poll::Ready(None);
            }
            Poll::Pending => {}
        }

        if let Some(watchdog) = watchdog.as_mut() {
            match poll_ready_watchdog_ticks(watchdog, cx, || {
                let now = coarse_now_ms();
                if let Some(wm) = direction_watermark
                    && now.saturating_sub(wm.load(Ordering::Relaxed)) >= direction_timeout_ms
                {
                    let side = match direction {
                        Direction::BackendToClient => Some(StreamIoSide::Read),
                        Direction::ClientToBackend => Some(StreamIoSide::Write),
                        Direction::Unknown => None,
                    };
                    let label = match direction {
                        Direction::BackendToClient => "backend read inactivity timeout",
                        Direction::ClientToBackend => "backend write inactivity timeout",
                        Direction::Unknown => "backend inactivity timeout",
                    };
                    return Some((
                        direction,
                        ErrorClass::ReadWriteTimeout,
                        side,
                        label.to_string(),
                    ));
                }
                if let Some(la) = last_activity
                    && now.saturating_sub(la.load(Ordering::Relaxed)) >= timeout_ms
                {
                    return Some((
                        Direction::Unknown,
                        ErrorClass::ReadWriteTimeout,
                        None,
                        STREAM_RELAY_IDLE_TIMEOUT_MESSAGE.to_string(),
                    ));
                }
                if let Some(cap) = half_close_cap
                    && !cap.is_zero()
                    && phase2_start.elapsed() >= cap
                {
                    return Some((
                        Direction::Unknown,
                        ErrorClass::ReadWriteTimeout,
                        None,
                        STREAM_RELAY_HALF_CLOSE_CAP_MESSAGE.to_string(),
                    ));
                }
                None
            }) {
                Poll::Ready(Some(failure)) => return Poll::Ready(Some(failure)),
                Poll::Ready(None) | Poll::Pending => {}
            }
        }
        Poll::Pending
    })
    .await
}

/// Wait the full `half_close_cap` duration or return immediately when `None`.
/// Used as a safety-net branch in the splice-path Phase 2 `select!` so the
/// hard cap fires even when the idle timeout is disabled.
#[cfg(target_os = "linux")]
async fn sleep_for_cap(half_close_cap: Option<Duration>) {
    match half_close_cap {
        Some(d) => tokio::time::sleep(d).await,
        None => std::future::pending::<()>().await,
    }
}

// ── Linux splice(2) zero-copy TCP relay ──────────────────────────────────────
//
// On Linux, splice(2) moves data between two file descriptors via a kernel-side
// pipe buffer without copying to userspace. This eliminates two memory copies
// per chunk (kernel→user read + user→kernel write) compared to the standard
// `copy_bidirectional` approach. Inspired by nginx's sendfile and HAProxy's
// splice-based TCP proxying.
//
// Only used when both endpoints are raw `TcpStream` (no TLS wrapping) — splice
// operates on OS-level file descriptors and cannot see through rustls encryption.
// Falls back to `bidirectional_copy` on non-Linux and for all TLS paths.

/// Bidirectional zero-copy relay between two raw TCP streams using Linux splice(2).
///
/// Creates a kernel pipe for each direction (client→backend, backend→client) and
/// uses `splice()` to move data through the pipe without userspace copies.
///
/// Both directions run within a single task using `tokio::select!` instead of
/// spawning two separate tasks. This halves task overhead (creation, scheduling,
/// memory) per TCP connection.
///
/// After Phase 1 (race the two directions) completes, Phase 2 waits for the
/// remaining direction with the same semantics as `bidirectional_copy`:
///
/// * If Phase 1 ended with a **clean EOF** (one side finished its splice without
///   error), the remaining direction is awaited **unbounded** — this preserves
///   half-close semantics for request/response protocols (SMTP, IMAP,
///   HTTP-over-TCP passthrough) where the client finishes sending first and
///   the backend then takes arbitrary time to respond. The idle timeout still
///   applies, so a stuck peer cannot wedge the connection indefinitely.
/// * If Phase 1 ended with an **error** or the **idle timeout** fired, the
///   remaining direction is awaited with a short 100ms grace window so we
///   can capture any error it would produce without hanging on a bad peer.
///
/// When `idle_timeout` is `Some(d)` and non-zero, the connection is closed
/// if no data is received on either side for the given duration.
///
/// `client_is_ktls` marks the client leg as kernel-TLS terminated (issue
/// #3619) and turns on both halves of the TLS close handshake:
///
/// * **Receive.** A kTLS receive side returns `EINVAL` from `splice(2)` for
///   *any* non-application record and leaves it queued. The client→backend
///   direction reads that record back with the `SOL_TLS`/`TLS_GET_RECORD_TYPE`
///   `recvmsg` contract and only treats an authenticated warning-level
///   `close_notify` as a clean EOF; fatal alerts, other alerts, unexpected
///   control records, and unrelated `EINVAL`s stay attributed failures. A bare
///   TCP FIN with no alert behind it is likewise a failure — an unauthenticated
///   end of stream is a TLS truncation, so `splice` returning `0` on a kTLS
///   source can never end the direction cleanly.
/// * **Transmit.** The backend→client direction emits exactly one TLS 1.2
///   warning `close_notify` through kTLS TX after the last application byte
///   and before half-closing the write side, so a graceful backend close does
///   not look like a truncated TLS session — and so the client's own
///   `close_notify` is reciprocated only after the remaining response bytes
///   have drained.
/// * **Confidentiality budget.** `client_ktls` also carries the negotiated
///   suite's `confidentiality_limit`. rustls stops counting protected messages
///   once the keys reach the kernel, so each direction gets its own
///   `KtlsConfidentialityGuard`, seeded from the kernel's post-install record
///   sequence numbers, and pre-charges every relay syscall's worst-case record
///   count against it. Any exhaustion, regression, or unreadable counter ends
///   the relay as an attributed failure. A suite rustls reports as unlimited
///   (ChaCha20-Poly1305) produces no guard and pays nothing.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
async fn bidirectional_splice(
    client: TcpStream,
    backend: TcpStream,
    idle_timeout: Option<Duration>,
    half_close_cap: Option<Duration>,
    backend_read_timeout: Option<Duration>,
    backend_write_timeout: Option<Duration>,
    pipe_size: usize,
    client_ktls: Option<crate::proxy::ktls_confidentiality::KtlsConfidentialityPolicy>,
) -> StreamCopyResult {
    use crate::proxy::ktls_confidentiality::KtlsDirection;

    let client_is_ktls = client_ktls.is_some();
    // One guard per direction, each owned outright by its relay future: the
    // receive budget covers records the kernel decrypts for client→backend,
    // the transmit budget covers records it encrypts for backend→client.
    let (receive_guard, transmit_guard) = match client_ktls.as_ref() {
        Some(policy) => {
            let rx = policy.guard(KtlsDirection::Receive);
            let tx = policy.guard(KtlsDirection::Transmit);
            match (rx, tx) {
                (Ok(rx), Ok(tx)) => (rx, tx),
                (Err(e), _) | (_, Err(e)) => {
                    let error = anyhow::anyhow!("{e}");
                    return StreamCopyResult {
                        bytes_client_to_backend: 0,
                        bytes_backend_to_client: 0,
                        first_failure: Some((
                            Direction::Unknown,
                            classify_stream_error(&error),
                            None,
                            error.to_string(),
                        )),
                    };
                }
            }
        }
        None => (None, None),
    };
    let ktls_limits = client_ktls.map(|policy| policy.limits);
    // Create two pipes: one for each direction. Guards close fds on drop.
    let (c2b_pipe_r, c2b_pipe_w) = match create_splice_pipe(pipe_size) {
        Ok(p) => p,
        Err(e) => {
            return StreamCopyResult {
                bytes_client_to_backend: 0,
                bytes_backend_to_client: 0,
                first_failure: Some((
                    Direction::Unknown,
                    classify_stream_error(&e),
                    None,
                    e.to_string(),
                )),
            };
        }
    };
    let _c2b_guard = SplicePipeGuard(c2b_pipe_r, c2b_pipe_w);
    let (b2c_pipe_r, b2c_pipe_w) = match create_splice_pipe(pipe_size) {
        Ok(p) => p,
        Err(e) => {
            return StreamCopyResult {
                bytes_client_to_backend: 0,
                bytes_backend_to_client: 0,
                first_failure: Some((
                    Direction::Unknown,
                    classify_stream_error(&e),
                    None,
                    e.to_string(),
                )),
            };
        }
    };
    let _b2c_guard = SplicePipeGuard(b2c_pipe_r, b2c_pipe_w);

    // Both direction futures run in this task, so the shared counters live on
    // its stack and are lent by reference (no per-connection `Arc`s).
    let now = coarse_now_ms();
    let last_activity = idle_timeout
        .is_some_and(|t| !t.is_zero())
        .then(|| AtomicU64::new(now));

    // Per-direction inactivity watermarks. b2c reads from backend, so
    // `backend_read_timeout_ms` watches b2c_read_watermark. c2b writes to
    // backend, so `backend_write_timeout_ms` watches c2b_write_watermark.
    // Read watermark starts at `now` (silent backend is immediately stale).
    // Write watermark starts at u64::MAX (sentinel) so the check stays inert
    // until c2b actually has queued bytes — `splice_one_direction_no_guard`
    // primes it with `now` the moment its src→pipe splice succeeds.
    let read_wm_active = backend_read_timeout.is_some_and(|d| !d.is_zero());
    let write_wm_active = backend_write_timeout.is_some_and(|d| !d.is_zero());
    let b2c_read_watermark = read_wm_active.then(|| AtomicU64::new(now));
    let c2b_write_watermark = write_wm_active.then(|| AtomicU64::new(u64::MAX));

    let c2b_bytes = AtomicU64::new(0);
    let b2c_bytes = AtomicU64::new(0);

    // Pin both direction futures for use with select! — no spawned tasks.
    let c2b_fut = splice_one_direction_no_guard(
        &client,
        c2b_pipe_w,
        c2b_pipe_r,
        &backend,
        last_activity.as_ref(),
        &c2b_bytes,
        None,
        c2b_write_watermark.as_ref(),
        client_is_ktls,
        // Backend leg is always a plain socket on the kTLS path.
        false,
        ktls_limits,
        receive_guard,
    );
    let b2c_fut = splice_one_direction_no_guard(
        &backend,
        b2c_pipe_w,
        b2c_pipe_r,
        &client,
        last_activity.as_ref(),
        &b2c_bytes,
        b2c_read_watermark.as_ref(),
        None,
        false,
        // Backend EOF must reach a kTLS client as a real TLS `close_notify`,
        // not a bare half-close that reads as a truncation attack.
        client_is_ktls,
        ktls_limits,
        transmit_guard,
    );
    tokio::pin!(c2b_fut);
    tokio::pin!(b2c_fut);

    let idle_timeout_active = idle_timeout.is_some_and(|t| !t.is_zero());
    let timeout_ms = idle_timeout.map(|t| t.as_millis() as u64).unwrap_or(0);
    let backend_read_timeout_ms = backend_read_timeout
        .map(|t| t.as_millis() as u64)
        .unwrap_or(0);
    let backend_write_timeout_ms = backend_write_timeout
        .map(|t| t.as_millis() as u64)
        .unwrap_or(0);
    let any_watchdog_active = idle_timeout_active || read_wm_active || write_wm_active;
    let watchdog_interval =
        relay_watchdog_interval(&[idle_timeout, backend_read_timeout, backend_write_timeout]);

    let mut first_failure: Option<(Direction, ErrorClass, Option<StreamIoSide>, String)> = None;
    let mut c2b_done = false;
    let mut b2c_done = false;

    // Phase 1: race the two directions (plus optional watchdog).
    loop {
        tokio::select! {
            biased;
            c2b_result = &mut c2b_fut, if !c2b_done => {
                c2b_done = true;
                if let Err((side, e)) = c2b_result
                    && first_failure.is_none()
                {
                    let msg = e.to_string();
                    first_failure = Some((
                        Direction::ClientToBackend,
                        classify_stream_error(&e),
                        Some(side),
                        msg,
                    ));
                }
                break;
            }
            b2c_result = &mut b2c_fut, if !b2c_done => {
                b2c_done = true;
                if let Err((side, e)) = b2c_result
                    && first_failure.is_none()
                {
                    let msg = e.to_string();
                    first_failure = Some((
                        Direction::BackendToClient,
                        classify_stream_error(&e),
                        Some(side),
                        msg,
                    ));
                }
                break;
            }
            // Watchdog tick — idle + per-direction backend timeouts.
            _ = tokio::time::sleep(watchdog_interval), if any_watchdog_active => {
                let now = coarse_now_ms();
                if let Some(ref wm) = b2c_read_watermark
                    && now.saturating_sub(wm.load(Ordering::Relaxed)) >= backend_read_timeout_ms
                {
                    first_failure = Some((
                        Direction::BackendToClient,
                        ErrorClass::ReadWriteTimeout,
                        Some(StreamIoSide::Read),
                        STREAM_SPLICE_BACKEND_READ_TIMEOUT_PREFIX.to_string(),
                    ));
                    break;
                }
                if let Some(ref wm) = c2b_write_watermark
                    && now.saturating_sub(wm.load(Ordering::Relaxed)) >= backend_write_timeout_ms
                {
                    first_failure = Some((
                        Direction::ClientToBackend,
                        ErrorClass::ReadWriteTimeout,
                        Some(StreamIoSide::Write),
                        STREAM_SPLICE_BACKEND_WRITE_TIMEOUT_PREFIX.to_string(),
                    ));
                    break;
                }
                if let Some(ref la) = last_activity {
                    let last = la.load(Ordering::Relaxed);
                    if now.saturating_sub(last) >= timeout_ms {
                        first_failure = Some((
                            Direction::Unknown,
                            ErrorClass::ReadWriteTimeout,
                            None,
                            STREAM_RELAY_IDLE_TIMEOUT_MESSAGE.to_string(),
                        ));
                        break;
                    }
                }
            }
        }
    }

    // Phase 2: drain the remaining direction.
    //
    // Two cases:
    //
    // * **Clean EOF** (`first_failure.is_none()`): one side finished its splice
    //   without error — most commonly a half-close where the client finished
    //   sending and the backend is still generating a large/slow response (or
    //   vice versa). Wait for the remaining direction to complete naturally,
    //   bounded by the idle timeout AND the half-close hard cap. See
    //   `bidirectional_copy` for the full rationale — the hard cap matters
    //   here because `FERRUM_TCP_IDLE_TIMEOUT_SECONDS=0` disables idle
    //   bookkeeping but the splice task still needs a safety net.
    //
    // * **Error or idle timeout** (`first_failure.is_some()`): both halves are
    //   likely in a bad state. Give the remaining direction a brief grace
    //   window to capture any error it would produce, then move on. Do not
    //   block the connection teardown on a stuck peer.
    let clean_eof = first_failure.is_none();
    if !c2b_done {
        if clean_eof {
            first_failure = drain_half_close_splice(
                &mut c2b_fut,
                last_activity.as_ref(),
                idle_timeout_active,
                timeout_ms,
                half_close_cap,
                Direction::ClientToBackend,
                c2b_write_watermark.as_ref(),
                backend_write_timeout_ms,
                StreamIoSide::Write,
                STREAM_SPLICE_BACKEND_WRITE_TIMEOUT_PREFIX,
                watchdog_interval,
            )
            .await;
        } else {
            match tokio::time::timeout(BIDIRECTIONAL_DRAIN_GRACE, &mut c2b_fut).await {
                Ok(Ok(())) => {}
                Ok(Err((side, e))) => {
                    if first_failure.is_none() {
                        let msg = e.to_string();
                        first_failure = Some((
                            Direction::ClientToBackend,
                            classify_stream_error(&e),
                            Some(side),
                            msg,
                        ));
                    }
                }
                Err(_) => { /* grace expired — leave counters as-is */ }
            }
        }
    }
    if !b2c_done {
        if clean_eof {
            first_failure = drain_half_close_splice(
                &mut b2c_fut,
                last_activity.as_ref(),
                idle_timeout_active,
                timeout_ms,
                half_close_cap,
                Direction::BackendToClient,
                b2c_read_watermark.as_ref(),
                backend_read_timeout_ms,
                StreamIoSide::Read,
                STREAM_SPLICE_BACKEND_READ_TIMEOUT_PREFIX,
                watchdog_interval,
            )
            .await;
        } else {
            match tokio::time::timeout(BIDIRECTIONAL_DRAIN_GRACE, &mut b2c_fut).await {
                Ok(Ok(())) => {}
                Ok(Err((side, e))) => {
                    if first_failure.is_none() {
                        let msg = e.to_string();
                        first_failure = Some((
                            Direction::BackendToClient,
                            classify_stream_error(&e),
                            Some(side),
                            msg,
                        ));
                    }
                }
                Err(_) => { /* grace expired — leave counters as-is */ }
            }
        }
    }

    StreamCopyResult {
        bytes_client_to_backend: c2b_bytes.load(Ordering::Relaxed),
        bytes_backend_to_client: b2c_bytes.load(Ordering::Relaxed),
        first_failure,
    }
}

/// Propagate a clean EOF across a splice relay.
///
/// `tokio::io::copy_bidirectional` half-closes the opposite write side when
/// one read side reaches EOF. The splice path works with raw fds, so we must
/// do that explicitly; otherwise request/response backends can wait forever
/// for EOF and the connection task never reaches stream-disconnect hooks.
#[cfg(target_os = "linux")]
fn shutdown_write_fd(fd: i32) {
    // Ignore errors: the peer may already have closed/reset the socket. This is
    // best-effort half-close propagation, not an additional failure source.
    unsafe {
        libc::shutdown(fd, libc::SHUT_WR);
    }
}

/// Splice-path equivalent of `drain_half_close_direction`. Separate function
/// because the splice direction future's `Err` branch carries `anyhow::Error`
/// rather than `std::io::Error`, and the classifier takes the outer anyhow
/// value directly.
///
/// `direction_watermark` / `direction_timeout_ms` enforce the per-direction
/// backend timeout for whichever side is being drained:
/// * `Direction::ClientToBackend` → c2b_write_watermark + backend_write_timeout
/// * `Direction::BackendToClient` → b2c_read_watermark + backend_read_timeout
///
/// `direction_side` is the `StreamIoSide` attribution for the timeout case
/// (Write for c2b, Read for b2c) and `direction_prefix` is the matching
/// sentinel constant for the failure message.
///
/// `watchdog_interval` should be the same `relay_watchdog_interval` value
/// Phase 1 used — passing it through keeps Phase 1 and Phase 2 ticks on the
/// same cadence, matching the "1 s under 30 s timeouts, 5 s otherwise"
/// guarantee documented in `docs/tcp_udp_proxy.md`.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
async fn drain_half_close_splice<F>(
    drain_fut: &mut F,
    last_activity: Option<&AtomicU64>,
    idle_timeout_active: bool,
    timeout_ms: u64,
    half_close_cap: Option<Duration>,
    direction: Direction,
    direction_watermark: Option<&AtomicU64>,
    direction_timeout_ms: u64,
    direction_side: StreamIoSide,
    direction_prefix: &'static str,
    watchdog_interval: Duration,
) -> Option<(Direction, ErrorClass, Option<StreamIoSide>, String)>
where
    F: std::future::Future<Output = Result<(), (StreamIoSide, anyhow::Error)>> + Unpin,
{
    let direction_wm_active = direction_watermark.is_some() && direction_timeout_ms > 0;
    let any_tick_active = idle_timeout_active || direction_wm_active;
    let phase2_start = Instant::now();
    loop {
        tokio::select! {
            biased;
            result = &mut *drain_fut => {
                if let Err((side, e)) = result {
                    let msg = e.to_string();
                    return Some((direction, classify_stream_error(&e), Some(side), msg));
                }
                return None;
            }
            _ = tokio::time::sleep(watchdog_interval), if any_tick_active => {
                let now = coarse_now_ms();
                if let Some(wm) = direction_watermark
                    && direction_timeout_ms > 0
                    && now.saturating_sub(wm.load(Ordering::Relaxed)) >= direction_timeout_ms
                {
                    return Some((
                        direction,
                        ErrorClass::ReadWriteTimeout,
                        Some(direction_side),
                        direction_prefix.to_string(),
                    ));
                }
                if let Some(la) = last_activity {
                    let last = la.load(Ordering::Relaxed);
                    if now.saturating_sub(last) >= timeout_ms {
                        return Some((
                            Direction::Unknown,
                            ErrorClass::ReadWriteTimeout,
                            None,
                            STREAM_RELAY_IDLE_TIMEOUT_MESSAGE.to_string(),
                        ));
                    }
                }
                if let Some(cap) = half_close_cap
                    && phase2_start.elapsed() >= cap
                {
                    return Some((
                        Direction::Unknown,
                        ErrorClass::ReadWriteTimeout,
                        None,
                        STREAM_RELAY_HALF_CLOSE_CAP_MESSAGE.to_string(),
                    ));
                }
            }
            _ = sleep_for_cap(half_close_cap), if half_close_cap.is_some() && !any_tick_active => {
                return Some((
                    Direction::Unknown,
                    ErrorClass::ReadWriteTimeout,
                    None,
                    STREAM_RELAY_HALF_CLOSE_CAP_MESSAGE.to_string(),
                ));
            }
        }
    }
}

/// Classify an io_uring/libc splice worker's failure into a
/// `StreamFirstFailure` tuple. The worker emits one of three sentinel
/// prefixes for timeout cases, each mapping to distinct attribution:
/// * `STREAM_SPLICE_IDLE_TIMEOUT_PREFIX` → `(Unknown, ReadWriteTimeout, None)`
/// * `STREAM_SPLICE_BACKEND_READ_TIMEOUT_PREFIX` → `(worker_dir, ReadWriteTimeout, Read)`
/// * `STREAM_SPLICE_BACKEND_WRITE_TIMEOUT_PREFIX` → `(worker_dir, ReadWriteTimeout, Write)`
///
/// Everything else falls through to `classify_stream_error` with the
/// worker's direction and the side returned by the splice loop.
#[cfg(target_os = "linux")]
fn classify_splice_worker_failure(
    worker_direction: Direction,
    side: StreamIoSide,
    msg: &str,
    err: &anyhow::Error,
) -> StreamFirstFailure {
    if msg.starts_with(STREAM_SPLICE_IDLE_TIMEOUT_PREFIX) {
        (
            Direction::Unknown,
            ErrorClass::ReadWriteTimeout,
            None,
            msg.to_string(),
        )
    } else if msg.starts_with(STREAM_SPLICE_BACKEND_READ_TIMEOUT_PREFIX) {
        (
            worker_direction,
            ErrorClass::ReadWriteTimeout,
            Some(StreamIoSide::Read),
            msg.to_string(),
        )
    } else if msg.starts_with(STREAM_SPLICE_BACKEND_WRITE_TIMEOUT_PREFIX) {
        (
            worker_direction,
            ErrorClass::ReadWriteTimeout,
            Some(StreamIoSide::Write),
            msg.to_string(),
        )
    } else {
        (
            worker_direction,
            classify_stream_error(err),
            Some(side),
            msg.to_string(),
        )
    }
}

/// Tokio's default `max_blocking_threads`, used when `FERRUM_BLOCKING_THREADS`
/// is unset. Mirrors the value the runtime builder itself defaults to.
pub const DEFAULT_BLOCKING_THREADS: usize = 512;

/// Divisor applied to the blocking pool to size the io_uring splice relay cap.
///
/// Each admitted relay holds TWO blocking threads (one per direction) for the
/// whole connection lifetime, so a cap of `pool / 4` relays consumes at most
/// half the pool at saturation and always leaves half for everything else —
/// including the overload monitor's open-FD count and config reload, which run
/// on the same pool (issue #4786). Relays beyond the cap transparently fall
/// back to the async splice path rather than queueing.
///
/// At the default 512-thread pool this reproduces the previous hardcoded 128,
/// so nothing changes for a deployment that never touched
/// `FERRUM_BLOCKING_THREADS`; a smaller pool now shrinks the cap with it
/// instead of letting relays claim the whole thing.
const IO_URING_SPLICE_POOL_DIVISOR: usize = 4;

/// Derive the concurrent io_uring splice relay cap from the configured
/// blocking pool size.
///
/// Never returns 0: a one-thread pool still admits a single relay, because the
/// alternative is silently disabling io_uring splice on a configuration that
/// asked for it.
pub fn derive_io_uring_splice_max_concurrent(blocking_threads: Option<usize>) -> usize {
    let pool = blocking_threads.unwrap_or(DEFAULT_BLOCKING_THREADS).max(1);
    (pool / IO_URING_SPLICE_POOL_DIVISOR).max(1)
}

#[cfg(target_os = "linux")]
static IO_URING_SPLICE_MAX_CONCURRENT: OnceLock<usize> = OnceLock::new();

#[cfg(target_os = "linux")]
static IO_URING_SPLICE_LIMIT: OnceLock<Arc<Semaphore>> = OnceLock::new();

/// Seed the relay cap from the process configuration.
///
/// Called once from startup, before any listener is bound, so the first relay
/// observes the derived value. Idempotent: a later call (or a relay that
/// arrived first) leaves the already-published cap in place, because the
/// semaphore it sized cannot be resized without losing outstanding permits.
#[cfg(target_os = "linux")]
pub fn initialize_io_uring_splice_limit(blocking_threads: Option<usize>) {
    let _ =
        IO_URING_SPLICE_MAX_CONCURRENT.set(derive_io_uring_splice_max_concurrent(blocking_threads));
}

/// No-op on non-Linux targets, where io_uring splice does not exist.
#[cfg(not(target_os = "linux"))]
pub fn initialize_io_uring_splice_limit(_blocking_threads: Option<usize>) {}

#[cfg(target_os = "linux")]
fn io_uring_splice_max_concurrent() -> usize {
    *IO_URING_SPLICE_MAX_CONCURRENT.get_or_init(|| derive_io_uring_splice_max_concurrent(None))
}

#[cfg(target_os = "linux")]
fn io_uring_splice_limit() -> Arc<Semaphore> {
    IO_URING_SPLICE_LIMIT
        .get_or_init(|| Arc::new(Semaphore::new(io_uring_splice_max_concurrent())))
        .clone()
}

#[cfg(target_os = "linux")]
fn try_acquire_io_uring_splice_permit(limit: &Arc<Semaphore>) -> Option<OwnedSemaphorePermit> {
    limit.clone().try_acquire_owned().ok()
}

#[cfg(all(test, target_os = "linux"))]
mod io_uring_splice_limit_tests {
    use super::*;

    #[test]
    fn permit_gate_returns_none_when_limit_is_exhausted() {
        let limit = Arc::new(Semaphore::new(1));
        let permit =
            try_acquire_io_uring_splice_permit(&limit).expect("first permit should be available");

        assert!(
            try_acquire_io_uring_splice_permit(&limit).is_none(),
            "saturated io_uring splice limit should decline another relay"
        );

        drop(permit);
        assert!(
            try_acquire_io_uring_splice_permit(&limit).is_some(),
            "released permit should make the relay slot available again"
        );
    }
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
async fn bidirectional_splice_io_uring_bounded_or_async(
    client: TcpStream,
    backend: TcpStream,
    idle_timeout: Option<Duration>,
    half_close_cap: Option<Duration>,
    backend_read_timeout: Option<Duration>,
    backend_write_timeout: Option<Duration>,
    pipe_size: usize,
) -> StreamCopyResult {
    let limit = io_uring_splice_limit();
    if let Some(_permit) = try_acquire_io_uring_splice_permit(&limit) {
        bidirectional_splice_io_uring(
            client,
            backend,
            idle_timeout,
            half_close_cap,
            backend_read_timeout,
            backend_write_timeout,
            pipe_size,
        )
        .await
    } else {
        debug!(
            max_concurrent = io_uring_splice_max_concurrent(),
            "io_uring splice concurrency limit reached; falling back to async splice"
        );
        bidirectional_splice(
            client,
            backend,
            idle_timeout,
            half_close_cap,
            backend_read_timeout,
            backend_write_timeout,
            pipe_size,
            None,
        )
        .await
    }
}

/// Bidirectional zero-copy relay using io_uring `IORING_OP_SPLICE`.
///
/// Each direction gets its own io_uring ring (8 entries) and runs on a
/// dedicated blocking thread via `tokio::task::spawn_blocking`. This avoids
/// the async yield_now polling loop used by the libc splice path and reduces
/// per-operation syscall overhead.
///
/// Resource management is fully RAII: pipe fds are managed by `SplicePipeGuard`,
/// and `client`/`backend` streams stay alive on the stack until after the join.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
async fn bidirectional_splice_io_uring(
    client: TcpStream,
    backend: TcpStream,
    idle_timeout: Option<Duration>,
    half_close_cap: Option<Duration>,
    backend_read_timeout: Option<Duration>,
    backend_write_timeout: Option<Duration>,
    pipe_size: usize,
) -> StreamCopyResult {
    // `half_close_cap` bounds the time we wait for the second direction once
    // the first has completed. The io_uring workers run on blocking threads
    // and cannot observe a Phase 1 / Phase 2 split directly, so we enforce
    // the cap by racing the join with a timer and — on timeout — calling
    // `shutdown(SHUT_RDWR)` on both sockets. That forces the splice syscall
    // in the still-running worker to return, letting the blocking thread
    // unwind instead of pinning under a stalled peer when
    // `FERRUM_TCP_IDLE_TIMEOUT_SECONDS=0`.
    use std::os::unix::io::AsRawFd;
    let client_fd = client.as_raw_fd();
    let backend_fd = backend.as_raw_fd();

    // Create pipes with RAII guards — guards close fds on drop, ensuring cleanup
    // even if spawn_blocking panics or the function returns early.
    let (c2b_pipe_r, c2b_pipe_w) = match create_splice_pipe(pipe_size) {
        Ok(p) => p,
        Err(e) => {
            return StreamCopyResult {
                bytes_client_to_backend: 0,
                bytes_backend_to_client: 0,
                first_failure: Some((
                    Direction::Unknown,
                    classify_stream_error(&e),
                    None,
                    e.to_string(),
                )),
            };
        }
    };
    let _c2b_guard = SplicePipeGuard(c2b_pipe_r, c2b_pipe_w);
    let (b2c_pipe_r, b2c_pipe_w) = match create_splice_pipe(pipe_size) {
        Ok(p) => p,
        Err(e) => {
            return StreamCopyResult {
                bytes_client_to_backend: 0,
                bytes_backend_to_client: 0,
                first_failure: Some((
                    Direction::Unknown,
                    classify_stream_error(&e),
                    None,
                    e.to_string(),
                )),
            };
        }
    };
    let _b2c_guard = SplicePipeGuard(b2c_pipe_r, b2c_pipe_w);

    let timeout_ms = idle_timeout
        .filter(|t| !t.is_zero())
        .map(|t| t.as_millis() as u64)
        .unwrap_or(0);
    let backend_read_timeout_ms = backend_read_timeout
        .filter(|t| !t.is_zero())
        .map(|t| t.as_millis() as u64)
        .unwrap_or(0);
    let backend_write_timeout_ms = backend_write_timeout
        .filter(|t| !t.is_zero())
        .map(|t| t.as_millis() as u64)
        .unwrap_or(0);

    let now = coarse_now_ms();

    // Shared last-activity timestamp across both directions. Activity in either
    // direction refreshes the timestamp, preventing one-way streams (e.g., downloads)
    // from timing out on the idle send direction.
    let shared_activity = Arc::new(AtomicU64::new(now));
    let sa_c2b = shared_activity.clone();
    let sa_b2c = shared_activity;

    // Per-direction watermarks for backend_{read,write}_timeout enforcement.
    // b2c reads from backend → backend_read_timeout watches b2c_read_wm.
    // c2b writes to backend → backend_write_timeout watches c2b_write_wm.
    // Read watermark starts at `now` (a silent backend is immediately stale).
    // Write watermark starts at u64::MAX so the check stays inert until c2b
    // primes it when its first read produces queued bytes.
    let b2c_read_wm = (backend_read_timeout_ms > 0).then(|| Arc::new(AtomicU64::new(now)));
    let c2b_write_wm = (backend_write_timeout_ms > 0).then(|| Arc::new(AtomicU64::new(u64::MAX)));
    let b2c_read_wm_worker = b2c_read_wm.clone();
    let c2b_write_wm_worker = c2b_write_wm.clone();

    // First-failure attribution across the two blocking threads. Each worker
    // writes into the `OnceLock` at the moment its splice call errors, so the
    // slot records whichever direction actually failed first in the kernel
    // rather than a deterministic post-join order. `OnceLock::set()` is
    // first-writer-wins; later writes from the opposite worker (or the
    // post-join fallback) are silently ignored.
    let first_failure: Arc<OnceLock<StreamFirstFailure>> = Arc::new(OnceLock::new());
    let ff_c2b = first_failure.clone();
    let ff_b2c = first_failure.clone();

    // Each direction runs on its own blocking thread with its own io_uring ring.
    // Timeout expirations from the splice loop are reported as anyhow errors
    // whose text starts with one of three sentinel constants:
    //   * STREAM_SPLICE_IDLE_TIMEOUT_PREFIX            → (Unknown, None) — bi-directional idle
    //   * STREAM_SPLICE_BACKEND_READ_TIMEOUT_PREFIX    → (worker dir, Read) — backend stopped sending
    //   * STREAM_SPLICE_BACKEND_WRITE_TIMEOUT_PREFIX   → (worker dir, Write) — backend stopped accepting
    // Mapping these directly to `ErrorClass::ReadWriteTimeout` keeps
    // `disconnect_cause_for_failure` consistent with the userspace
    // `bidirectional_copy` path. Running them through `classify_stream_error`
    // would return `ConnectionTimeout`, which the cause mapper treats as a
    // recv/backend error. The emission sites in `io_uring_splice_loop` /
    // `libc_splice_loop` reference the same constants so a rename is a
    // compile-time coupling, not a silent drift.
    // Submit splice blocking workers to the main runtime's configured blocking
    // pool (`FERRUM_BLOCKING_THREADS`) when running on a relay shard so splice
    // concurrency never spills onto per-shard blocking pools.
    let blocking_handle = crate::proxy::relay_shards::main_runtime_handle()
        .unwrap_or_else(tokio::runtime::Handle::current);
    let c2b_handle = blocking_handle.spawn_blocking(move || {
        let res = io_uring_splice_direction(
            client_fd,
            c2b_pipe_w,
            c2b_pipe_r,
            backend_fd,
            timeout_ms,
            &sa_c2b,
            None,
            0,
            c2b_write_wm_worker.as_deref(),
            backend_write_timeout_ms,
        );
        if let Err((_bytes, side, ref e)) = res {
            let msg = e.to_string();
            let entry = classify_splice_worker_failure(Direction::ClientToBackend, side, &msg, e);
            let _ = ff_c2b.set(entry);
        }
        res
    });
    let b2c_handle = blocking_handle.spawn_blocking(move || {
        let res = io_uring_splice_direction(
            backend_fd,
            b2c_pipe_w,
            b2c_pipe_r,
            client_fd,
            timeout_ms,
            &sa_b2c,
            b2c_read_wm_worker.as_deref(),
            backend_read_timeout_ms,
            None,
            0,
        );
        if let Err((_bytes, side, ref e)) = res {
            let msg = e.to_string();
            let entry = classify_splice_worker_failure(Direction::BackendToClient, side, &msg, e);
            let _ = ff_b2c.set(entry);
        }
        res
    });

    // Wait for the first direction to complete, then bound the second with
    // `half_close_cap`. On cap timeout, force-shutdown both sockets so the
    // splice syscall in the remaining blocking worker returns and the
    // thread unwinds. Pipe guards (`_c2b_guard`, `_b2c_guard`) close pipe
    // fds on drop regardless.
    //
    // When the first worker exits with an *error* (not a clean EOF), the
    // surviving worker is force-shutdown immediately so it cannot hang
    // waiting on a peer that the other half has already torn down. This
    // mirrors `bidirectional_copy`'s `BIDIRECTIONAL_DRAIN_GRACE` for the
    // error case: the connection is already broken; we should not wait
    // `half_close_cap` (typically 5 min) for the other side to notice.
    let mut c2b_handle = c2b_handle;
    let mut b2c_handle = b2c_handle;
    let ff_cap = first_failure.clone();
    let force_shutdown = move || unsafe {
        libc::shutdown(client_fd, libc::SHUT_RDWR);
        libc::shutdown(backend_fd, libc::SHUT_RDWR);
    };
    let (c2b_result, b2c_result) = tokio::select! {
        c2b_res = &mut c2b_handle => {
            let first_errored = matches!(&c2b_res, Ok(Err(_)));
            if first_errored {
                force_shutdown();
            }
            let b2c_res = match half_close_cap.filter(|t| !t.is_zero()) {
                Some(cap) => match tokio::time::timeout(cap, &mut b2c_handle).await {
                    Ok(r) => r,
                    Err(_) => {
                        let _ = ff_cap.set((
                            Direction::BackendToClient,
                            ErrorClass::ReadWriteTimeout,
                            None,
                            STREAM_SPLICE_HALF_CLOSE_CAP_MESSAGE.to_string(),
                        ));
                        force_shutdown();
                        (&mut b2c_handle).await
                    }
                },
                None => (&mut b2c_handle).await,
            };
            (c2b_res, b2c_res)
        }
        b2c_res = &mut b2c_handle => {
            let first_errored = matches!(&b2c_res, Ok(Err(_)));
            if first_errored {
                force_shutdown();
            }
            let c2b_res = match half_close_cap.filter(|t| !t.is_zero()) {
                Some(cap) => match tokio::time::timeout(cap, &mut c2b_handle).await {
                    Ok(r) => r,
                    Err(_) => {
                        let _ = ff_cap.set((
                            Direction::ClientToBackend,
                            ErrorClass::ReadWriteTimeout,
                            None,
                            STREAM_SPLICE_HALF_CLOSE_CAP_MESSAGE.to_string(),
                        ));
                        force_shutdown();
                        (&mut c2b_handle).await
                    }
                },
                None => (&mut c2b_handle).await,
            };
            (c2b_res, b2c_res)
        }
    };

    // Extract per-direction byte totals from Ok and Err alike. Workers return
    // `Err((bytes_so_far, side, err))` so idle/read/write timeouts and I/O
    // failures still surface successfully delivered bytes — matching the
    // `StreamCopyResult` contract and the async libc-splice / userspace
    // direction-tracking paths. JoinError (panic/cancel) has no total.
    let c2b_bytes = match c2b_result {
        Ok(Ok(n)) => n,
        Ok(Err((n, _, _))) => n,
        Err(e) => {
            // JoinError (task panicked or was cancelled) — side is not
            // meaningful. Only records if the worker didn't already set it.
            let anyhow_err = anyhow::anyhow!("io_uring splice spawn error: {}", e);
            let msg = anyhow_err.to_string();
            let _ = first_failure.set((
                Direction::ClientToBackend,
                classify_stream_error(&anyhow_err),
                None,
                msg,
            ));
            0
        }
    };
    let b2c_bytes = match b2c_result {
        Ok(Ok(n)) => n,
        Ok(Err((n, _, _))) => n,
        Err(e) => {
            let anyhow_err = anyhow::anyhow!("io_uring splice spawn error: {}", e);
            let msg = anyhow_err.to_string();
            let _ = first_failure.set((
                Direction::BackendToClient,
                classify_stream_error(&anyhow_err),
                None,
                msg,
            ));
            0
        }
    };

    StreamCopyResult {
        bytes_client_to_backend: c2b_bytes,
        bytes_backend_to_client: b2c_bytes,
        first_failure: first_failure.get().cloned(),
    }
    // Drop order (guaranteed by Rust): result returned → _b2c_guard closes pipes →
    // _c2b_guard closes pipes → backend dropped (fd closed) → client dropped (fd closed).
    // Blocking threads have already joined, so raw fds are no longer in use.
}

/// Run the io_uring splice loop for one direction on a blocking thread.
///
/// Falls back to libc::splice if io_uring ring creation fails (memlock
/// pressure, resource limits). The idle timeout is checked inline inside
/// the io_uring loop to prevent indefinite blocking on idle connections.
///
/// Returns `Ok(bytes)` on clean EOF, or `Err((bytes_so_far, side, err))` on
/// timeout/I/O failure so the parent can preserve delivered bytes without
/// shared atomics on the splice hot path.
///
/// `read_watermark` / `read_timeout_ms` and `write_watermark` /
/// `write_timeout_ms` enforce `backend_read_timeout_ms` and
/// `backend_write_timeout_ms` respectively. Pass `None` / `0` on the side
/// that does not face the backend — see `bidirectional_splice_io_uring`
/// for which worker carries which watermark.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn io_uring_splice_direction(
    src_fd: i32,
    pipe_w: i32,
    pipe_r: i32,
    dst_fd: i32,
    timeout_ms: u64,
    shared_activity: &AtomicU64,
    read_watermark: Option<&AtomicU64>,
    read_timeout_ms: u64,
    write_watermark: Option<&AtomicU64>,
    write_timeout_ms: u64,
) -> Result<u64, (u64, StreamIoSide, anyhow::Error)> {
    let result = match crate::socket_opts::io_uring_splice::io_uring_splice_loop(
        src_fd,
        pipe_w,
        pipe_r,
        dst_fd,
        shared_activity,
        timeout_ms,
        read_watermark,
        read_timeout_ms,
        write_watermark,
        write_timeout_ms,
    ) {
        Ok(bytes) => Ok(bytes),
        Err(e) if e.source.kind() == std::io::ErrorKind::Unsupported => {
            // io_uring ring creation failed — fall back to libc::splice.
            // This can happen under memlock pressure even though startup
            // probing succeeded. Unsupported is only returned before any
            // bytes are transferred (`bytes_so_far == 0`).
            tracing::debug!("io_uring ring creation failed, falling back to libc splice");
            libc_splice_loop(
                src_fd,
                pipe_w,
                pipe_r,
                dst_fd,
                timeout_ms,
                shared_activity,
                read_watermark,
                read_timeout_ms,
                write_watermark,
                write_timeout_ms,
            )
        }
        Err(e) => {
            let bytes = e.bytes_so_far;
            let side = if e.is_write_side {
                StreamIoSide::Write
            } else {
                StreamIoSide::Read
            };
            if e.source.kind() == std::io::ErrorKind::TimedOut {
                // Use `.starts_with(...)` to match the contract of
                // `classify_splice_worker_failure` (the downstream classifier):
                // if `io_uring_splice_loop` ever wraps the sentinel with extra
                // context (e.g. byte counts in a debug aid) an exact-match
                // here would silently fall through to the idle arm and
                // mis-attribute the timeout.
                let body = e.source.to_string();
                if body.starts_with(STREAM_SPLICE_BACKEND_READ_TIMEOUT_PREFIX) {
                    Err((
                        bytes,
                        side,
                        anyhow::anyhow!(
                            "{} (io_uring splice)",
                            STREAM_SPLICE_BACKEND_READ_TIMEOUT_PREFIX
                        ),
                    ))
                } else if body.starts_with(STREAM_SPLICE_BACKEND_WRITE_TIMEOUT_PREFIX) {
                    Err((
                        bytes,
                        side,
                        anyhow::anyhow!(
                            "{} (io_uring splice)",
                            STREAM_SPLICE_BACKEND_WRITE_TIMEOUT_PREFIX
                        ),
                    ))
                } else {
                    Err((
                        bytes,
                        side,
                        anyhow::anyhow!("{} (io_uring splice)", STREAM_SPLICE_IDLE_TIMEOUT_PREFIX),
                    ))
                }
            } else {
                Err((
                    bytes,
                    side,
                    anyhow::anyhow!("io_uring splice error: {}", e.source),
                ))
            }
        }
    };

    if result.is_ok() {
        shutdown_write_fd(dst_fd);
    }

    result
}

#[cfg(target_os = "linux")]
fn splice_once(in_fd: i32, out_fd: i32, len: usize, flags: u32) -> std::io::Result<isize> {
    let n = unsafe {
        libc::splice(
            in_fd,
            std::ptr::null_mut(),
            out_fd,
            std::ptr::null_mut(),
            len,
            flags,
        )
    };
    if n < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(n)
    }
}

#[cfg(target_os = "linux")]
async fn splice_when_ready<F>(
    stream: &TcpStream,
    interest: tokio::io::Interest,
    mut op: F,
) -> std::io::Result<isize>
where
    F: FnMut() -> std::io::Result<isize>,
{
    loop {
        stream.ready(interest).await?;
        match stream.try_io(interest, &mut op) {
            Ok(n) => return Ok(n),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(err) => return Err(err),
        }
    }
}

#[cfg(any(test, target_os = "linux"))]
fn min_splice_deadline_remaining(
    current_min: &mut Option<u64>,
    now: u64,
    last: u64,
    timeout_ms: u64,
) {
    if timeout_ms == 0 || last == u64::MAX {
        return;
    }
    let remaining = timeout_ms.saturating_sub(now.saturating_sub(last));
    *current_min = Some(current_min.map_or(remaining, |min| min.min(remaining)));
}

#[cfg(any(test, target_os = "linux"))]
fn splice_poll_timeout_ms_at(
    now: u64,
    timeout_ms: u64,
    shared_activity: &AtomicU64,
    read_watermark: Option<&AtomicU64>,
    read_timeout_ms: u64,
    write_watermark: Option<&AtomicU64>,
    write_timeout_ms: u64,
) -> i32 {
    let mut remaining = None;
    min_splice_deadline_remaining(
        &mut remaining,
        now,
        shared_activity.load(Ordering::Relaxed),
        timeout_ms,
    );
    if let Some(wm) = read_watermark {
        min_splice_deadline_remaining(
            &mut remaining,
            now,
            wm.load(Ordering::Relaxed),
            read_timeout_ms,
        );
    }
    if let Some(wm) = write_watermark {
        min_splice_deadline_remaining(
            &mut remaining,
            now,
            wm.load(Ordering::Relaxed),
            write_timeout_ms,
        );
    }
    remaining.map_or(-1, |ms| ms.min(i32::MAX as u64) as i32)
}

#[cfg(target_os = "linux")]
fn splice_poll_timeout_ms(
    timeout_ms: u64,
    shared_activity: &AtomicU64,
    read_watermark: Option<&AtomicU64>,
    read_timeout_ms: u64,
    write_watermark: Option<&AtomicU64>,
    write_timeout_ms: u64,
) -> i32 {
    splice_poll_timeout_ms_at(
        coarse_now_ms(),
        timeout_ms,
        shared_activity,
        read_watermark,
        read_timeout_ms,
        write_watermark,
        write_timeout_ms,
    )
}

#[cfg(target_os = "linux")]
fn poll_splice_fd(fd: i32, events: libc::c_short, timeout_ms: i32) -> std::io::Result<()> {
    loop {
        let mut pfd = libc::pollfd {
            fd,
            events,
            revents: 0,
        };
        let ret = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if ret >= 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

/// Fallback libc::splice loop for when io_uring ring creation fails.
/// Same logic as `splice_one_direction_no_guard` but synchronous (runs
/// on a blocking thread). Errors are tagged with the side (Read for the
/// src_fd → pipe splice, Write for the pipe → dst_fd splice) so the
/// caller can attribute the failure to the correct socket.
///
/// On timeout/I/O failure returns `Err((bytes_so_far, side, err))` so the
/// parent preserves successfully delivered bytes (issue #2957).
///
/// `read_watermark` / `read_timeout_ms` and `write_watermark` /
/// `write_timeout_ms` mirror the io_uring path — see
/// `io_uring_splice_direction` for which worker carries which watermark.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn libc_splice_loop(
    src_fd: i32,
    pipe_w: i32,
    pipe_r: i32,
    dst_fd: i32,
    timeout_ms: u64,
    shared_activity: &AtomicU64,
    read_watermark: Option<&AtomicU64>,
    read_timeout_ms: u64,
    write_watermark: Option<&AtomicU64>,
    write_timeout_ms: u64,
) -> Result<u64, (u64, StreamIoSide, anyhow::Error)> {
    let splice_flags = libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK;
    let mut total: u64 = 0;
    let read_wm_active = read_watermark.is_some() && read_timeout_ms > 0;
    let write_wm_active = write_watermark.is_some() && write_timeout_ms > 0;

    loop {
        if timeout_ms > 0 {
            let last = shared_activity.load(Ordering::Relaxed);
            if coarse_now_ms().saturating_sub(last) >= timeout_ms {
                return Err((
                    total,
                    StreamIoSide::Read,
                    anyhow::anyhow!(
                        "{} (libc splice fallback)",
                        STREAM_SPLICE_IDLE_TIMEOUT_PREFIX
                    ),
                ));
            }
        }
        if read_wm_active && let Some(wm) = read_watermark {
            let last = wm.load(Ordering::Relaxed);
            if coarse_now_ms().saturating_sub(last) >= read_timeout_ms {
                return Err((
                    total,
                    StreamIoSide::Read,
                    anyhow::anyhow!(
                        "{} (libc splice fallback)",
                        STREAM_SPLICE_BACKEND_READ_TIMEOUT_PREFIX
                    ),
                ));
            }
        }
        // The write watermark is disarmed whenever the pipe drains, so
        // waiting for new client bytes cannot count as a backend write stall.
        if write_wm_active && let Some(wm) = write_watermark {
            let last = wm.load(Ordering::Relaxed);
            if coarse_now_ms().saturating_sub(last) >= write_timeout_ms {
                return Err((
                    total,
                    StreamIoSide::Write,
                    anyhow::anyhow!(
                        "{} (libc splice fallback)",
                        STREAM_SPLICE_BACKEND_WRITE_TIMEOUT_PREFIX
                    ),
                ));
            }
        }

        let n = unsafe {
            libc::splice(
                src_fd,
                std::ptr::null_mut(),
                pipe_w,
                std::ptr::null_mut(),
                128 * 1024,
                splice_flags,
            )
        };

        if n > 0 {
            let post_read_now = coarse_now_ms();
            if read_wm_active && let Some(wm) = read_watermark {
                wm.store(post_read_now, Ordering::Relaxed);
            }
            if write_wm_active && let Some(wm) = write_watermark {
                wm.store(post_read_now, Ordering::Relaxed);
            }
            let mut remaining = n as usize;
            while remaining > 0 {
                let written = unsafe {
                    libc::splice(
                        pipe_r,
                        std::ptr::null_mut(),
                        dst_fd,
                        std::ptr::null_mut(),
                        remaining,
                        splice_flags,
                    )
                };
                if written > 0 {
                    remaining -= written as usize;
                    total = total.saturating_add(written as u64);
                    // Refresh shared idle timeout — visible to both directions.
                    let post_write_now = coarse_now_ms();
                    if timeout_ms > 0 {
                        shared_activity.store(post_write_now, Ordering::Relaxed);
                    }
                    if write_wm_active && let Some(wm) = write_watermark {
                        wm.store(post_write_now, Ordering::Relaxed);
                    }
                } else if written == 0 {
                    // A zero-byte pipe -> destination splice is a clean
                    // terminal write-side condition. We are returning Ok
                    // and ending this relay direction, so mirror the read-EOF
                    // path and propagate a best-effort half-close.
                    shutdown_write_fd(dst_fd);
                    return Ok(total);
                } else {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::WouldBlock {
                        // CRITICAL: This inner-loop WouldBlock branch must recheck
                        // the idle timeout before sleeping. The `while remaining > 0`
                        // loop has no timeout check, so if the destination socket
                        // stops reading while data is buffered in the pipe, this
                        // branch would spin at 1000 iters/sec forever without
                        // releasing the blocking thread to the tokio pool.
                        if timeout_ms > 0 {
                            let last = shared_activity.load(Ordering::Relaxed);
                            if coarse_now_ms().saturating_sub(last) >= timeout_ms {
                                return Err((
                                    total,
                                    StreamIoSide::Write,
                                    anyhow::anyhow!(
                                        "{} (libc splice fallback, write phase)",
                                        STREAM_SPLICE_IDLE_TIMEOUT_PREFIX
                                    ),
                                ));
                            }
                        }
                        if write_wm_active && let Some(wm) = write_watermark {
                            let last = wm.load(Ordering::Relaxed);
                            if coarse_now_ms().saturating_sub(last) >= write_timeout_ms {
                                return Err((
                                    total,
                                    StreamIoSide::Write,
                                    anyhow::anyhow!(
                                        "{} (libc splice fallback)",
                                        STREAM_SPLICE_BACKEND_WRITE_TIMEOUT_PREFIX
                                    ),
                                ));
                            }
                        }
                        // The b2c worker can be stalled in Phase 2 (client
                        // not reading) while the backend has gone silent —
                        // check read_watermark here too so firing matches
                        // the parent-watchdog semantics of the libc-async
                        // splice path and the io_uring loop.
                        if read_wm_active && let Some(wm) = read_watermark {
                            let last = wm.load(Ordering::Relaxed);
                            if coarse_now_ms().saturating_sub(last) >= read_timeout_ms {
                                return Err((
                                    total,
                                    StreamIoSide::Read,
                                    anyhow::anyhow!(
                                        "{} (libc splice fallback)",
                                        STREAM_SPLICE_BACKEND_READ_TIMEOUT_PREFIX
                                    ),
                                ));
                            }
                        }
                        let wait_ms = splice_poll_timeout_ms(
                            timeout_ms,
                            shared_activity,
                            read_watermark,
                            read_timeout_ms,
                            write_watermark,
                            write_timeout_ms,
                        );
                        if let Err(err) = poll_splice_fd(dst_fd, libc::POLLOUT, wait_ms) {
                            return Err((
                                total,
                                StreamIoSide::Write,
                                anyhow::anyhow!("splice write readiness error: {}", err),
                            ));
                        }
                        continue;
                    }
                    return Err((
                        total,
                        StreamIoSide::Write,
                        anyhow::anyhow!("splice write error: {}", err),
                    ));
                }
            }
            if let Some(wm) = write_watermark {
                wm.store(u64::MAX, Ordering::Relaxed);
            }
        } else if n == 0 {
            shutdown_write_fd(dst_fd);
            return Ok(total);
        } else {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock {
                // The outer `loop` at the top rechecks the timeout, but add an
                // inline check here for uniformity with the Phase 2 branch above.
                if timeout_ms > 0 {
                    let last = shared_activity.load(Ordering::Relaxed);
                    if coarse_now_ms().saturating_sub(last) >= timeout_ms {
                        return Err((
                            total,
                            StreamIoSide::Read,
                            anyhow::anyhow!(
                                "{} (libc splice fallback, read phase)",
                                STREAM_SPLICE_IDLE_TIMEOUT_PREFIX
                            ),
                        ));
                    }
                }
                if read_wm_active && let Some(wm) = read_watermark {
                    let last = wm.load(Ordering::Relaxed);
                    if coarse_now_ms().saturating_sub(last) >= read_timeout_ms {
                        return Err((
                            total,
                            StreamIoSide::Read,
                            anyhow::anyhow!(
                                "{} (libc splice fallback)",
                                STREAM_SPLICE_BACKEND_READ_TIMEOUT_PREFIX
                            ),
                        ));
                    }
                }
                // Keep the same queue-aware watermark as the outer check.
                if write_wm_active && let Some(wm) = write_watermark {
                    let last = wm.load(Ordering::Relaxed);
                    if coarse_now_ms().saturating_sub(last) >= write_timeout_ms {
                        return Err((
                            total,
                            StreamIoSide::Write,
                            anyhow::anyhow!(
                                "{} (libc splice fallback)",
                                STREAM_SPLICE_BACKEND_WRITE_TIMEOUT_PREFIX
                            ),
                        ));
                    }
                }
                let wait_ms = splice_poll_timeout_ms(
                    timeout_ms,
                    shared_activity,
                    read_watermark,
                    read_timeout_ms,
                    write_watermark,
                    write_timeout_ms,
                );
                if let Err(err) = poll_splice_fd(src_fd, libc::POLLIN, wait_ms) {
                    return Err((
                        total,
                        StreamIoSide::Read,
                        anyhow::anyhow!("splice read readiness error: {}", err),
                    ));
                }
                continue;
            }
            return Err((
                total,
                StreamIoSide::Read,
                anyhow::anyhow!("splice read error: {}", err),
            ));
        }
    }
}

/// Create a pipe suitable for splice, sized to match the proxy buffer tier.
#[cfg(target_os = "linux")]
fn create_splice_pipe(desired_size: usize) -> Result<(i32, i32), anyhow::Error> {
    let mut fds = [0i32; 2];
    let ret = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
    if ret < 0 {
        return Err(anyhow::anyhow!(
            "Failed to create splice pipe: {}",
            std::io::Error::last_os_error()
        ));
    }
    // Try to resize the pipe to match the adaptive buffer tier.
    // Failures are non-fatal — the kernel default (64 KB on most systems) is fine.
    unsafe {
        libc::fcntl(fds[1], libc::F_SETPIPE_SZ, desired_size as libc::c_int);
    }
    Ok((fds[0], fds[1]))
}

#[cfg(target_os = "linux")]
fn refresh_splice_write_progress(
    last_activity: Option<&AtomicU64>,
    write_watermark: Option<&AtomicU64>,
) {
    let now = coarse_now_ms();
    if let Some(la) = last_activity {
        la.store(now, Ordering::Relaxed);
    }
    if let Some(wm) = write_watermark {
        wm.store(now, Ordering::Relaxed);
    }
}

/// Splice data in one direction: src_fd → pipe → dst_fd.
///
/// Bytes transferred are accumulated into `bytes` so the caller can observe
/// the final count regardless of whether this direction completes cleanly or
/// errors. Pipe fds are managed by the caller's `SplicePipeGuard` — this
/// function does not close them. Errors are tagged with `StreamIoSide::Read`
/// when the src_fd → pipe splice fails and `StreamIoSide::Write` when the
/// pipe → dst_fd splice fails, so the caller can attribute the failure to
/// the correct socket (client-facing vs backend-facing).
///
/// `read_watermark` is refreshed on every successful src→pipe splice. The
/// caller (Phase 1 watchdog in `bidirectional_splice`) reads it to fire
/// `backend_read_timeout_ms` when the b2c direction's backend stops sending.
/// `write_watermark` is primed when src→pipe produces queued bytes and
/// refreshed on every successful pipe→dst splice, then disarmed when the
/// pipe drains. The caller fires
/// `backend_write_timeout_ms` from it for the c2b direction. Both are
/// `Option<&AtomicU64>` because c2b only carries write_watermark and b2c
/// only carries read_watermark. All counters are borrowed from the caller's
/// stack: both directions run in one task.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
async fn splice_one_direction_no_guard(
    src: &TcpStream,
    pipe_w: i32,
    pipe_r: i32,
    dst: &TcpStream,
    last_activity: Option<&AtomicU64>,
    bytes: &AtomicU64,
    read_watermark: Option<&AtomicU64>,
    write_watermark: Option<&AtomicU64>,
    src_is_ktls: bool,
    dst_is_ktls: bool,
    ktls_limits: Option<crate::proxy::ktls_confidentiality::KtlsSessionLimits>,
    mut confidentiality: Option<crate::proxy::ktls_confidentiality::KtlsConfidentialityGuard>,
) -> Result<(), (StreamIoSide, anyhow::Error)> {
    use std::os::unix::io::AsRawFd;

    let splice_flags = libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK;
    let src_fd = src.as_raw_fd();
    let dst_fd = dst.as_raw_fd();

    loop {
        // Every record this read could consume is reserved out of the receive
        // budget BEFORE the syscall, so the kernel's sequence number cannot
        // cross the threshold between two observations. The reservation is
        // pure arithmetic; it only pays for a `getsockopt` when the window it
        // opened has been used up.
        if src_is_ktls
            && let Some(guard) = confidentiality.as_mut()
            && let Some(limits) = ktls_limits.as_ref()
            && let Err(e) = charge_ktls_receive(guard, limits, src_fd)
        {
            return Err((StreamIoSide::Read, anyhow::anyhow!("{e}")));
        }

        // Phase 1: splice from source fd into write end of pipe
        let n = match splice_when_ready(src, tokio::io::Interest::READABLE, || {
            // Use 128 KB per splice call — large enough to amortize syscall
            // overhead, small enough to avoid holding the pipe buffer too long.
            splice_once(src_fd, pipe_w, 128 * 1024, splice_flags)
        })
        .await
        {
            Ok(n) => n,
            Err(err) => {
                // A kTLS receive side refuses to splice ANY non-application
                // record with `EINVAL`, leaving that record queued. `EINVAL` is
                // therefore not a synonym for `close_notify`: it also covers
                // fatal alerts, renegotiation attempts, and plain syscall
                // misuse. Read the pending record and decide from its actual
                // content type — only an authenticated warning-level
                // `close_notify` is a clean end of stream.
                if src_is_ktls && err.raw_os_error() == Some(libc::EINVAL) {
                    match resolve_ktls_splice_einval(
                        src,
                        dst,
                        last_activity,
                        bytes,
                        read_watermark,
                        write_watermark,
                        ktls_limits.as_ref(),
                        confidentiality.as_mut(),
                    )
                    .await
                    {
                        KtlsSpliceEinval::CleanEof => {
                            half_close_relay_write_side(dst, dst_is_ktls).await?;
                            return Ok(());
                        }
                        KtlsSpliceEinval::Resume => continue,
                        KtlsSpliceEinval::Failed(side, e) => return Err((side, e)),
                    }
                }
                return Err((
                    StreamIoSide::Read,
                    anyhow::anyhow!("splice read readiness error: {}", err),
                ));
            }
        };

        if n > 0 {
            let now = coarse_now_ms();
            if let Some(la) = last_activity {
                la.store(now, Ordering::Relaxed);
            }
            if let Some(wm) = read_watermark {
                wm.store(now, Ordering::Relaxed);
            }
            if let Some(wm) = write_watermark {
                // Prime the watermark before entering the write loop —
                // captures "we have `n` bytes ready to write as of `now`".
                wm.store(now, Ordering::Relaxed);
            }

            // Phase 2: splice from read end of pipe into destination fd
            let mut remaining = n as usize;
            while remaining > 0 {
                // Same pre-charge discipline on the transmit budget: the
                // kernel turns at most `ceil(bytes / 2^14) + 1` records out of
                // this write, and that bound is reserved before the syscall
                // runs.
                if dst_is_ktls
                    && let Some(guard) = confidentiality.as_mut()
                    && let Some(limits) = ktls_limits.as_ref()
                    && let Err(e) = charge_ktls_transmit(guard, limits, dst_fd, remaining as u64)
                {
                    return Err((StreamIoSide::Write, anyhow::anyhow!("{e}")));
                }
                let written = match splice_when_ready(dst, tokio::io::Interest::WRITABLE, || {
                    splice_once(pipe_r, dst_fd, remaining, splice_flags)
                })
                .await
                {
                    Ok(n) => n,
                    Err(err) => {
                        return Err((
                            StreamIoSide::Write,
                            anyhow::anyhow!("splice write readiness error: {}", err),
                        ));
                    }
                };
                if written > 0 {
                    remaining -= written as usize;
                    bytes.fetch_add(written as u64, Ordering::Relaxed);
                    refresh_splice_write_progress(last_activity, write_watermark);
                } else if written == 0 {
                    // See the synchronous libc fallback above: a clean
                    // terminal write-side condition should still propagate
                    // the relay half-close before this direction exits Ok.
                    half_close_relay_write_side(dst, dst_is_ktls).await?;
                    return Ok(());
                }
            }
            if let Some(wm) = write_watermark {
                wm.store(u64::MAX, Ordering::Relaxed);
            }
        } else if n == 0 {
            // EOF — source closed.
            //
            // On a kTLS receive side a bare FIN is NOT a shutdown: the kernel
            // record layer delivers `close_notify` as a queued alert record
            // (which surfaces above as `EINVAL`), so reaching a plain zero-byte
            // read means the peer stopped writing without any authenticated
            // end-of-stream. That is a TLS truncation and must be attributed as
            // a read failure rather than laundered into a clean relay close.
            if src_is_ktls {
                return Err(ktls_truncation_failure());
            }
            half_close_relay_write_side(dst, dst_is_ktls).await?;
            return Ok(());
        }
    }
}

/// Reserve one receive syscall's worth of records against the kTLS receive
/// budget, observing the kernel's `TLS_RX` sequence number only when the
/// current window cannot cover it.
///
/// The charge is the guard's fixed bound — derived once at handoff from the
/// socket's *pinned* receive ceiling, which is what caps how many records a
/// single non-blocking receive can consume — so the common case is one
/// subtraction and no syscall. The observation refreshes the sequence number
/// only; it never re-measures the window, because the ceiling it was sized
/// against is kernel-locked for the life of the connection.
#[cfg(target_os = "linux")]
fn charge_ktls_receive(
    guard: &mut crate::proxy::ktls_confidentiality::KtlsConfidentialityGuard,
    limits: &crate::proxy::ktls_confidentiality::KtlsSessionLimits,
    fd: std::os::unix::io::RawFd,
) -> Result<(), crate::proxy::ktls_confidentiality::KtlsConfidentialityError> {
    use crate::proxy::ktls_confidentiality::{
        KtlsDirection, charge_or_observe, observe_record_seq,
    };

    let records = guard.step_records();
    charge_or_observe(guard, records, || {
        observe_record_seq(fd, limits, KtlsDirection::Receive)
    })
}

/// Reserve exactly one record against the kTLS receive budget.
///
/// Used by the out-of-band `recvmsg` teardown path, which consumes one record
/// per call.
#[cfg(target_os = "linux")]
fn charge_or_observe_one_receive_record(
    guard: &mut crate::proxy::ktls_confidentiality::KtlsConfidentialityGuard,
    limits: &crate::proxy::ktls_confidentiality::KtlsSessionLimits,
    fd: std::os::unix::io::RawFd,
) -> Result<(), crate::proxy::ktls_confidentiality::KtlsConfidentialityError> {
    use crate::proxy::ktls_confidentiality::{
        KtlsDirection, charge_or_observe, observe_record_seq,
    };

    charge_or_observe(guard, 1, || {
        observe_record_seq(fd, limits, KtlsDirection::Receive)
    })
}

/// Reserve the records one write of `bytes` plaintext can produce against the
/// kTLS transmit budget.
#[cfg(target_os = "linux")]
fn charge_ktls_transmit(
    guard: &mut crate::proxy::ktls_confidentiality::KtlsConfidentialityGuard,
    limits: &crate::proxy::ktls_confidentiality::KtlsSessionLimits,
    fd: std::os::unix::io::RawFd,
    bytes: u64,
) -> Result<(), crate::proxy::ktls_confidentiality::KtlsConfidentialityError> {
    use crate::proxy::ktls_confidentiality::{
        KtlsDirection, charge_or_observe, observe_record_seq, transmit_record_bound,
    };

    charge_or_observe(guard, transmit_record_bound(bytes), || {
        observe_record_seq(fd, limits, KtlsDirection::Transmit)
    })
}

/// The one message used for both bare-EOF truncation paths on a kTLS receive
/// side, so the two cannot drift apart in logs or tests.
#[cfg(target_os = "linux")]
const KTLS_TRUNCATION_MESSAGE: &str =
    "kTLS receive side: peer closed without an authenticated close_notify (TLS truncation)";

/// Attributed read failure for an unauthenticated end of a kTLS stream.
#[cfg(target_os = "linux")]
fn ktls_truncation_failure() -> (StreamIoSide, anyhow::Error) {
    let error = anyhow::anyhow!(KTLS_TRUNCATION_MESSAGE);
    (StreamIoSide::Read, error)
}

/// How a `splice(2)` `EINVAL` on a kTLS receive side resolved once the pending
/// record was actually read.
#[cfg(target_os = "linux")]
enum KtlsSpliceEinval {
    /// Authenticated warning-level `close_notify`: end this direction cleanly.
    CleanEof,
    /// Nothing terminal happened — the record was application data that has
    /// now been forwarded. Re-drive the splice.
    Resume,
    /// Attributed relay failure. Fatal alerts, other alerts, unexpected
    /// control records, an unauthenticated bare EOF, and I/O errors all land
    /// here — none of them may be laundered into a successful-looking
    /// connection.
    Failed(StreamIoSide, anyhow::Error),
}

/// Longest the relay will wait for kTLS TX to accept the two-byte
/// `close_notify` record. Teardown must not be hostage to a peer that stopped
/// reading, so the send is abandoned (and the raw half-close still issued)
/// once this elapses.
#[cfg(target_os = "linux")]
const KTLS_CLOSE_NOTIFY_SEND_GRACE: Duration = Duration::from_millis(250);

/// Half-close the relay's write side toward `dst`.
///
/// For a kTLS peer this emits exactly one TLS 1.2 warning `close_notify`
/// **after** every application byte has been written and **before** the raw
/// `shutdown(SHUT_WR)`, so a graceful backend EOF reaches the client as a
/// proper TLS shutdown instead of a truncated session. Each direction reaches
/// this at most once, on its single terminal path, which is what makes the
/// "exactly one close_notify" property hold — including the reciprocal
/// close_notify owed after the client's own close_notify, which is emitted
/// only once the remaining backend→client response bytes have drained.
#[cfg(target_os = "linux")]
async fn half_close_relay_write_side(
    dst: &TcpStream,
    dst_is_ktls: bool,
) -> Result<(), (StreamIoSide, anyhow::Error)> {
    use std::os::unix::io::AsRawFd;

    let close_notify_failed = dst_is_ktls && !send_ktls_close_notify_bounded(dst).await;
    // Always release the raw write side even when the bounded TLS alert could
    // not be emitted; the peer must not be left holding an open connection.
    shutdown_write_fd(dst.as_raw_fd());
    if close_notify_failed {
        return Err((
            StreamIoSide::Write,
            anyhow::anyhow!(
                "kTLS transmit side: no complete close_notify was emitted before half-close"
            ),
        ));
    }
    Ok(())
}

/// Emit one complete `close_notify` through kTLS TX without blocking the
/// runtime. Returns whether the full two-byte alert record was emitted.
///
/// Bounded by design: a peer that has already reset or stopped reading must not
/// wedge connection teardown. `send_close_notify` accepts only a full two-byte
/// emission, so a short or zero-length `sendmsg` surfaces to the caller as an
/// attributed write failure rather than a successful-looking relay shutdown.
#[cfg(target_os = "linux")]
async fn send_ktls_close_notify_bounded(dst: &TcpStream) -> bool {
    use std::os::unix::io::AsRawFd;

    let fd = dst.as_raw_fd();
    let send = async {
        loop {
            if dst.writable().await.is_err() {
                return false;
            }
            match dst.try_io(tokio::io::Interest::WRITABLE, || {
                crate::proxy::ktls_record::send_close_notify(fd)
            }) {
                Ok(_) => return true,
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) => {
                    debug!("kTLS: close_notify could not be sent to the client: {e}");
                    return false;
                }
            }
        }
    };
    tokio::time::timeout(KTLS_CLOSE_NOTIFY_SEND_GRACE, send)
        .await
        .unwrap_or(false)
}

/// Consume and classify the record that made `splice(2)` return `EINVAL` on a
/// kTLS receive side.
///
/// The kernel leaves the offending record queued, so it is still readable with
/// `recvmsg(2)` plus the `SOL_TLS`/`TLS_GET_RECORD_TYPE` ancillary contract.
/// Only a warning-level `close_notify` ends the direction cleanly. Application
/// data is possible only if the `EINVAL` came from something other than a
/// control record; because `recvmsg` has already consumed it, it is forwarded
/// (and accounted) rather than dropped.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
async fn resolve_ktls_splice_einval(
    src: &TcpStream,
    dst: &TcpStream,
    last_activity: Option<&AtomicU64>,
    bytes: &AtomicU64,
    read_watermark: Option<&AtomicU64>,
    write_watermark: Option<&AtomicU64>,
    ktls_limits: Option<&crate::proxy::ktls_confidentiality::KtlsSessionLimits>,
    confidentiality: Option<&mut crate::proxy::ktls_confidentiality::KtlsConfidentialityGuard>,
) -> KtlsSpliceEinval {
    use crate::proxy::ktls_record::{
        KtlsRecvOutcome, MAX_TLS_PLAINTEXT_RECORD_LEN, classify_ktls_control_record,
        recv_ktls_record,
    };
    use std::os::unix::io::AsRawFd;

    let src_fd = src.as_raw_fd();

    // `recv_ktls_record` consumes exactly one record, so one record is charged
    // to the receive budget before it runs. This path is cold, but a peer that
    // drives it repeatedly with tiny control records must not be able to walk
    // the sequence number past the threshold unobserved.
    if let (Some(guard), Some(limits)) = (confidentiality, ktls_limits)
        && let Err(e) = charge_or_observe_one_receive_record(guard, limits, src_fd)
    {
        return KtlsSpliceEinval::Failed(StreamIoSide::Read, anyhow::anyhow!("{e}"));
    }
    // One decrypted record. Allocated only on this cold teardown path, never
    // per relayed byte, so the splice hot loop keeps its zero-copy profile.
    let mut buf = vec![0u8; MAX_TLS_PLAINTEXT_RECORD_LEN];

    let outcome = loop {
        if let Err(e) = src.ready(tokio::io::Interest::READABLE).await {
            return KtlsSpliceEinval::Failed(
                StreamIoSide::Read,
                anyhow::anyhow!("kTLS control record readiness error: {}", e),
            );
        }
        match src.try_io(tokio::io::Interest::READABLE, || {
            recv_ktls_record(src_fd, &mut buf)
        }) {
            Ok(outcome) => break outcome,
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => {
                return KtlsSpliceEinval::Failed(
                    StreamIoSide::Read,
                    anyhow::anyhow!("kTLS control record read failed: {}", e),
                );
            }
        }
    };

    match outcome {
        // No record pending after all: the peer closed TCP without ever
        // sending an alert. Nothing authenticated said the stream ended, so
        // this is a truncation — the same verdict the ordinary `n == 0` path
        // now reaches. Returning it as a failure also ends the direction, so a
        // socket that keeps answering `EINVAL` still cannot spin.
        KtlsRecvOutcome::Eof => {
            let (side, err) = ktls_truncation_failure();
            KtlsSpliceEinval::Failed(side, err)
        }
        KtlsRecvOutcome::ApplicationData { len } => {
            let now = coarse_now_ms();
            if let Some(la) = last_activity {
                la.store(now, Ordering::Relaxed);
            }
            if let Some(wm) = read_watermark {
                wm.store(now, Ordering::Relaxed);
            }
            if let Some(wm) = write_watermark {
                wm.store(now, Ordering::Relaxed);
            }
            if let Err(e) = write_all_to_stream(dst, &buf[..len]).await {
                return KtlsSpliceEinval::Failed(
                    StreamIoSide::Write,
                    anyhow::anyhow!("kTLS out-of-band record forward failed: {}", e),
                );
            }
            bytes.fetch_add(len as u64, Ordering::Relaxed);
            refresh_splice_write_progress(last_activity, write_watermark);
            if let Some(wm) = write_watermark {
                wm.store(u64::MAX, Ordering::Relaxed);
            }
            KtlsSpliceEinval::Resume
        }
        KtlsRecvOutcome::Control { record_type, len } => {
            let record = classify_ktls_control_record(record_type, &buf[..len]);
            if record.is_clean_eof() {
                debug!("kTLS: client sent close_notify; ending this relay direction cleanly");
                return KtlsSpliceEinval::CleanEof;
            }
            // Fatal alerts, non-close warning alerts, renegotiation handshake
            // records, and malformed alert bodies are all real failures. The
            // alert level/description are protocol metadata, not secrets.
            KtlsSpliceEinval::Failed(
                StreamIoSide::Read,
                anyhow::anyhow!("kTLS receive side: {}", record),
            )
        }
    }
}

/// Write every byte of `buf` to `dst` using tokio readiness, never blocking a
/// runtime worker. Used only for a record `recvmsg` had to consume out of band.
#[cfg(target_os = "linux")]
async fn write_all_to_stream(dst: &TcpStream, buf: &[u8]) -> std::io::Result<()> {
    let mut remaining = buf;
    while !remaining.is_empty() {
        dst.writable().await?;
        match dst.try_write(remaining) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "peer accepted no bytes",
                ));
            }
            Ok(n) => remaining = &remaining[n..],
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// RAII guard that closes pipe file descriptors on drop.
#[cfg(target_os = "linux")]
struct SplicePipeGuard(i32, i32);

#[cfg(target_os = "linux")]
impl Drop for SplicePipeGuard {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.0);
            libc::close(self.1);
        }
    }
}

/// Returns monotonic milliseconds since the process's first call to the shared
/// clock helper. Used for coarse idle tracking — does not need sub-millisecond
/// precision, but MUST be monotonic so wall-clock slew or NTP corrections
/// cannot cause `saturating_sub` to pin the elapsed duration at 0 (which would
/// disable the idle timeout).
///
/// Delegates to `crate::socket_opts::monotonic_now_ms` so the libc splice loop
/// and the io_uring splice loop share the same clock via the
/// `shared_last_activity_ms: Arc<AtomicU64>` they both read/write.
#[inline]
fn coarse_now_ms() -> u64 {
    crate::socket_opts::monotonic_now_ms()
}

#[cfg(test)]
mod splice_readiness_wait_tests {
    #[cfg(target_os = "linux")]
    use super::refresh_splice_write_progress;
    use super::splice_poll_timeout_ms_at;
    use std::sync::atomic::{AtomicU64, Ordering};

    const NOW_MS: u64 = 10_000;

    #[test]
    fn splice_poll_timeout_waits_indefinitely_without_active_deadlines() {
        let now = NOW_MS;
        let activity = AtomicU64::new(now);

        assert_eq!(
            splice_poll_timeout_ms_at(now, 0, &activity, None, 0, None, 0),
            -1
        );
    }

    #[test]
    fn splice_poll_timeout_uses_nearest_active_watermark_deadline() {
        let now = NOW_MS;
        let activity = AtomicU64::new(now.saturating_sub(100));
        let read = AtomicU64::new(now.saturating_sub(750));
        let write = AtomicU64::new(now.saturating_sub(200));

        let wait = splice_poll_timeout_ms_at(
            now,
            5_000,
            &activity,
            Some(&read),
            1_000,
            Some(&write),
            2_000,
        );

        assert_eq!(wait, 250);
    }

    #[test]
    fn splice_poll_timeout_ignores_unprimed_write_watermark() {
        let now = NOW_MS;
        let activity = AtomicU64::new(now);
        let write = AtomicU64::new(u64::MAX);

        let wait = splice_poll_timeout_ms_at(now, 2_000, &activity, None, 0, Some(&write), 10);

        assert_eq!(wait, 2_000);
    }

    #[test]
    fn splice_poll_timeout_returns_zero_for_expired_deadline() {
        let now = NOW_MS;
        let activity = AtomicU64::new(now.saturating_sub(2_000));

        assert_eq!(
            splice_poll_timeout_ms_at(now, 1_000, &activity, None, 0, None, 0),
            0
        );
    }

    #[test]
    fn splice_poll_timeout_observes_updated_activity() {
        let now = NOW_MS;
        let activity = AtomicU64::new(now.saturating_sub(900));

        activity.store(now, Ordering::Relaxed);

        let wait = splice_poll_timeout_ms_at(now, 1_000, &activity, None, 0, None, 0);
        assert_eq!(wait, 1_000);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn splice_write_progress_refreshes_idle_clock_and_write_watermark() {
        let idle = AtomicU64::new(u64::MAX);
        let write = AtomicU64::new(u64::MAX);

        refresh_splice_write_progress(Some(&idle), Some(&write));

        let idle_value = idle.load(Ordering::Relaxed);
        let write_value = write.load(Ordering::Relaxed);
        assert_ne!(idle_value, u64::MAX);
        assert_eq!(idle_value, write_value);
    }
}

#[cfg(test)]
mod cause_direction_tests {
    //! Tests for `pre_copy_disconnect_cause` / `pre_copy_disconnect_direction`,
    //! the typed-kind-first cause/direction mappers shared between TCP and UDP
    //! disconnect logging. Inline because both functions are private to the
    //! module.
    use super::{pre_copy_disconnect_cause, pre_copy_disconnect_direction};
    use crate::plugins::{Direction, DisconnectCause};
    use crate::proxy::stream_error::{StreamSetupError, StreamSetupKind};
    use crate::retry::ErrorClass;

    fn err(kind: StreamSetupKind) -> anyhow::Error {
        StreamSetupError::new(kind, "test detail").into()
    }

    #[test]
    fn typed_frontend_tls_maps_to_recv_error_and_client_direction() {
        let e = err(StreamSetupKind::FrontendTlsHandshake);
        assert_eq!(
            pre_copy_disconnect_cause(&e, &ErrorClass::TlsError),
            DisconnectCause::RecvError
        );
        assert_eq!(
            pre_copy_disconnect_direction(&e, &ErrorClass::TlsError),
            Direction::ClientToBackend
        );
    }

    #[test]
    fn typed_backend_tls_maps_to_backend_error_and_backend_direction() {
        let e = err(StreamSetupKind::BackendTlsHandshake);
        assert_eq!(
            pre_copy_disconnect_cause(&e, &ErrorClass::TlsError),
            DisconnectCause::BackendError
        );
        assert_eq!(
            pre_copy_disconnect_direction(&e, &ErrorClass::TlsError),
            Direction::BackendToClient
        );
    }

    #[test]
    fn typed_no_healthy_targets_maps_to_backend_error_and_backend_direction() {
        let e = err(StreamSetupKind::NoHealthyTargets);
        assert_eq!(
            pre_copy_disconnect_cause(&e, &ErrorClass::RequestError),
            DisconnectCause::BackendError
        );
        assert_eq!(
            pre_copy_disconnect_direction(&e, &ErrorClass::RequestError),
            Direction::BackendToClient
        );
    }

    #[test]
    fn typed_dns_lookup_maps_to_backend_error_and_backend_direction() {
        let e = err(StreamSetupKind::DnsLookup);
        assert_eq!(
            pre_copy_disconnect_cause(&e, &ErrorClass::DnsLookupError),
            DisconnectCause::BackendError
        );
        assert_eq!(
            pre_copy_disconnect_direction(&e, &ErrorClass::DnsLookupError),
            Direction::BackendToClient
        );
    }

    #[test]
    fn typed_circuit_breaker_open_maps_to_backend_error_and_backend_direction() {
        // Circuit-breaker rejects are gateway shedding traffic away from a
        // known-bad upstream — backend-side, not client-side. Without the
        // typed kind they classify as RequestError and the class-based
        // fallback routes them to RecvError / ClientToBackend (a
        // misattribution that breaks backend-error dashboards).
        let e = err(StreamSetupKind::CircuitBreakerOpen);
        assert_eq!(
            pre_copy_disconnect_cause(&e, &ErrorClass::RequestError),
            DisconnectCause::BackendError
        );
        assert_eq!(
            pre_copy_disconnect_direction(&e, &ErrorClass::RequestError),
            Direction::BackendToClient
        );
    }

    #[test]
    fn typed_plugin_reject_maps_to_recv_error_and_client_direction() {
        let e = err(StreamSetupKind::RejectedByPlugin);
        assert_eq!(
            pre_copy_disconnect_cause(&e, &ErrorClass::RequestError),
            DisconnectCause::RecvError
        );
        assert_eq!(
            pre_copy_disconnect_direction(&e, &ErrorClass::RequestError),
            Direction::ClientToBackend
        );
    }

    #[test]
    fn typed_admission_disconnect_maps_to_recv_error_and_client_direction() {
        let e = err(StreamSetupKind::ClientDisconnectedDuringAdmission);
        assert_eq!(
            pre_copy_disconnect_cause(&e, &ErrorClass::RequestError),
            DisconnectCause::RecvError
        );
        assert_eq!(
            pre_copy_disconnect_direction(&e, &ErrorClass::RequestError),
            Direction::ClientToBackend
        );
    }

    #[test]
    fn typed_kind_takes_precedence_over_misleading_error_class() {
        // Adversarial: RejectedByPlugin (client-side) classified as
        // ConnectionTimeout (which the class-fallback would call backend).
        // The typed kind must win.
        let e = err(StreamSetupKind::RejectedByPlugin);
        assert_eq!(
            pre_copy_disconnect_cause(&e, &ErrorClass::ConnectionTimeout),
            DisconnectCause::RecvError,
            "typed kind must override class-based inference"
        );
        assert_eq!(
            pre_copy_disconnect_direction(&e, &ErrorClass::ConnectionTimeout),
            Direction::ClientToBackend
        );
    }

    #[test]
    fn untyped_dns_lookup_falls_back_to_backend_via_class() {
        // No StreamSetupError in the chain — class fallback drives the
        // mapping. DNS failures attribute to the backend half.
        let e: anyhow::Error = anyhow::anyhow!("nxdomain");
        assert_eq!(
            pre_copy_disconnect_cause(&e, &ErrorClass::DnsLookupError),
            DisconnectCause::BackendError
        );
        assert_eq!(
            pre_copy_disconnect_direction(&e, &ErrorClass::DnsLookupError),
            Direction::BackendToClient
        );
    }

    #[test]
    fn typed_backend_max_connections_maps_to_backend_error_and_backend_direction() {
        // DR `connectionPool.tcp.maxConnections` enforcement is a backend-side
        // policy decision (the gateway is applying the operator's intent to
        // shed traffic away from this target). Symmetric to
        // `CircuitBreakerOpen` — both must NOT misclassify as client-side.
        let e = err(StreamSetupKind::BackendMaxConnectionsExceeded);
        assert_eq!(
            pre_copy_disconnect_cause(&e, &ErrorClass::RequestError),
            DisconnectCause::BackendError
        );
        assert_eq!(
            pre_copy_disconnect_direction(&e, &ErrorClass::RequestError),
            Direction::BackendToClient
        );
    }

    #[test]
    fn typed_sni_admission_refused_maps_to_gateway_policy_and_unknown_direction() {
        let e = StreamSetupError::with_message(
            StreamSetupKind::SniAdmissionRefused,
            "SNI-routed stream listener on port 21582 refused connection (not_tls)",
        )
        .into();
        assert_eq!(
            pre_copy_disconnect_cause(&e, &ErrorClass::DispatchPolicyRejected),
            DisconnectCause::GatewayPolicy
        );
        assert_eq!(
            pre_copy_disconnect_direction(&e, &ErrorClass::DispatchPolicyRejected),
            Direction::Unknown
        );
    }
}

#[cfg(test)]
mod stream_match_source_evidence_tests {
    use std::sync::Arc;

    use crate::config::types::BackendScheme;
    use crate::consumer_index::ConsumerIndex;
    use crate::plugins::StreamConnectionContext;
    use crate::proxy::stream_match::{StreamMatchArm, StreamMatchCriteria, StreamMatchEvidence};

    use super::authoritative_stream_match_source_ip;

    #[test]
    fn trusted_forwarded_source_is_used_instead_of_direct_proxy_peer() {
        let stream_ctx = StreamConnectionContext::new(
            "::ffff:10.20.30.40".to_string(),
            "192.0.2.10".to_string(),
            "proxy".to_string(),
            None,
            15432,
            BackendScheme::Tcp,
            Arc::new(ConsumerIndex::new(&[])),
        );
        let matcher = StreamMatchCriteria {
            arms: vec![StreamMatchArm {
                source_subnets: vec!["10.0.0.0/8".to_string()],
                ..Default::default()
            }],
        }
        .compile()
        .unwrap();

        let authoritative = authoritative_stream_match_source_ip(&stream_ctx);
        assert_eq!(authoritative, Some("10.20.30.40".parse().unwrap()));
        assert!(matcher.matches(&StreamMatchEvidence {
            source_ip: authoritative,
            ..Default::default()
        }));
        assert!(!matcher.matches(&StreamMatchEvidence {
            source_ip: Some("192.0.2.10".parse().unwrap()),
            ..Default::default()
        }));
    }
}

#[cfg(test)]
mod node_waypoint_stream_scope_tests {
    //! Unit tests for [`resolve_node_waypoint_stream_scope`], the TCP stream
    //! accept-path helper that maps a connection to its source pod's
    //! per-pod authorization scope (parity with the HTTP/HBONE admit path).

    use super::{NodeWaypointIdentityWarnLimiter, resolve_node_waypoint_stream_scope};

    /// Non-node-waypoint topologies (and non-mesh TCP proxies) pass no resolver,
    /// so the accept path stamps no per-pod scope — behavior is unchanged.
    /// `stream` is never touched on this path, so a real socket is unnecessary.
    #[tokio::test]
    async fn none_resolver_yields_no_scope_and_no_principal() {
        // Bind+connect so we have a genuine `TcpStream` to pass; the helper
        // short-circuits on `None` before reading it.
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let connect = tokio::spawn(async move { tokio::net::TcpStream::connect(addr).await });
        let (accepted, _peer) = listener.accept().await.expect("accept");
        let _client = connect.await.expect("join").expect("connect");

        let warn_limiter = NodeWaypointIdentityWarnLimiter::new();
        let (scope, principal, orig_dst) = resolve_node_waypoint_stream_scope(
            None,
            &accepted,
            "proxy",
            "127.0.0.1",
            &warn_limiter,
        );
        assert!(scope.is_none(), "no resolver must yield no per-pod scope");
        assert!(principal.is_none(), "no resolver must yield no principal");
        assert!(orig_dst.is_none(), "no resolver must yield no destination");
    }

    /// Full resolution against a real accepted socket: the helper reads the
    /// connection's `SO_COOKIE`, resolves it to the enrolled pod, and returns
    /// that pod's installed `PolicyScopeCache` plus its SPIFFE principal —
    /// exactly what the accept loop stamps onto the stream context. Linux-only
    /// because `SO_COOKIE` is a Linux socket option.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn resolver_maps_real_socket_to_installed_scope() {
        use std::collections::HashMap;
        use std::sync::Arc;

        use ferrum_ebpf_common::OrigDst4;

        use crate::identity::{SpiffeId, TrustDomain};
        use crate::modes::mesh::config::{Workload, WorkloadSelector};
        use crate::modes::mesh::node_waypoint::{
            NodeWaypointIdentity, NodeWaypointIdentityResolver, parse_pod_uid,
        };

        let resolver = Arc::new(NodeWaypointIdentityResolver::new(0));
        let pod = parse_pod_uid("11111111-1111-1111-1111-111111111111").unwrap();
        let spiffe = SpiffeId::new("spiffe://cluster.local/ns/team-a/sa/api").unwrap();
        let identity = NodeWaypointIdentity::new(pod, spiffe.clone());
        let hash = identity.workload_spiffe_hash;
        resolver.upsert_identity(identity);

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let connect = tokio::spawn(async move { tokio::net::TcpStream::connect(addr).await });
        let (accepted, _peer) = listener.accept().await.expect("accept");
        let _client = connect.await.expect("join").expect("connect");

        // Register the orig-dst record under the *accepted* socket's real
        // cookie (the accept-side registrar contract).
        let cookie = crate::socket_opts::socket_cookie(&accepted).expect("SO_COOKIE");
        resolver.record_orig_dst4(
            cookie,
            OrigDst4 {
                addr: u32::from_ne_bytes([10, 0, 0, 1]),
                port: 8080,
                pod_uid: pod,
                workload_spiffe_hash: hash,
            },
        );
        // Install the pod's scope the way production does — from the slice's
        // workload set. The workload carries this pod's `metadata.uid` so the
        // per-UID scope index (`scopes_by_pod_uid`) is keyed to match the
        // captured pod; it also seeds the `workload_spiffe_hash` gate, which
        // `resolve_record` re-validates against so a cached identity resolves
        // only while its workload is still in the slice.
        let workload = Workload {
            spiffe_id: spiffe.clone(),
            selector: WorkloadSelector {
                labels: HashMap::new(),
                namespace: Some("team-a".to_string()),
            },
            service_name: "api".to_string(),
            service_namespace: None,
            addresses: Vec::new(),
            ports: Vec::new(),
            trust_domain: TrustDomain::new("cluster.local").expect("trust domain"),
            namespace: "team-a".to_string(),
            network: None,
            cluster: None,
            weight: None,
            locality: None,
            service_account: None,
            pod_uid: Some("11111111-1111-1111-1111-111111111111".to_string()),
            node_waypoint: None,
            remote_provenance: false,
            mesh_transport: None,
        };
        resolver.install_policy_scopes_from_workloads(&[workload]);

        let (scope, principal, orig_dst) = resolve_node_waypoint_stream_scope(
            Some(resolver.as_ref()),
            &accepted,
            "proxy",
            "127.0.0.1",
            &NodeWaypointIdentityWarnLimiter::new(),
        );
        assert!(
            scope.is_some(),
            "resolved pod with an installed scope must yield Some(scope)"
        );
        assert_eq!(
            principal.as_deref(),
            Some("spiffe://cluster.local/ns/team-a/sa/api"),
            "resolved pod SPIFFE ID must be returned as the source principal"
        );
        assert_eq!(
            orig_dst,
            Some("10.0.0.1:8080".parse().unwrap()),
            "resolver-captured original destination must reach stream matching"
        );
        let matcher = crate::proxy::stream_match::StreamMatchCriteria {
            arms: vec![crate::proxy::stream_match::StreamMatchArm {
                destination_subnets: vec!["10.0.0.0/24".to_string()],
                ..Default::default()
            }],
        }
        .compile()
        .unwrap();
        assert!(
            matcher.matches(&crate::proxy::stream_match::StreamMatchEvidence {
                destination_ip: orig_dst.map(|addr| addr.ip()),
                ..Default::default()
            })
        );
    }

    /// The accept loop refuses a captured stream whose identity the live slice
    /// no longer vouches (issue #6800): the production resolver returns the
    /// capture-evidence error as its fourth element for a stamped pod whose
    /// workload left the slice, and `None` for a socket with no capture record
    /// (which keeps the mesh-wide fallback). Linux-only (`SO_COOKIE`).
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn captured_but_unvouched_stream_is_returned_for_refusal() {
        use std::sync::Arc;

        use ferrum_ebpf_common::OrigDst4;

        use super::resolve_node_waypoint_stream_identity;
        use crate::identity::SpiffeId;
        use crate::modes::mesh::node_waypoint::{
            NodeWaypointIdentityError, NodeWaypointIdentityResolver, parse_pod_uid,
            workload_spiffe_hash,
        };

        async fn accepted_pair() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .expect("bind");
            let addr = listener.local_addr().expect("addr");
            let connect = tokio::spawn(async move { tokio::net::TcpStream::connect(addr).await });
            let (accepted, _peer) = listener.accept().await.expect("accept");
            let client = connect.await.expect("join").expect("connect");
            (accepted, client)
        }

        // An empty slice generation: the pod's workload has been withdrawn.
        let resolver = Arc::new(NodeWaypointIdentityResolver::new(0));
        resolver.install_policy_scopes_from_workloads(std::iter::empty());
        let pod = parse_pod_uid("11111111-1111-1111-1111-111111111111").unwrap();
        let spiffe = SpiffeId::new("spiffe://cluster.local/ns/payments/sa/ledger").unwrap();

        let (captured, _captured_client) = accepted_pair().await;
        let cookie = crate::socket_opts::socket_cookie(&captured).expect("SO_COOKIE");
        resolver.record_orig_dst4(
            cookie,
            OrigDst4 {
                addr: u32::from_ne_bytes([10, 0, 0, 1]),
                port: 8080,
                pod_uid: pod,
                workload_spiffe_hash: workload_spiffe_hash(&spiffe),
            },
        );
        let (scope, principal, orig_dst, refused) = resolve_node_waypoint_stream_identity(
            Some(resolver.as_ref()),
            &captured,
            "proxy",
            "127.0.0.1",
            &NodeWaypointIdentityWarnLimiter::new(),
        );
        assert!(scope.is_none() && principal.is_none() && orig_dst.is_none());
        assert_eq!(
            refused,
            Some(NodeWaypointIdentityError::UnknownPod(pod)),
            "a stamped-but-unvouched stream must be handed to the accept loop for refusal"
        );

        let (uncaptured, _uncaptured_client) = accepted_pair().await;
        let (_, _, _, refused) = resolve_node_waypoint_stream_identity(
            Some(resolver.as_ref()),
            &uncaptured,
            "proxy",
            "127.0.0.1",
            &NodeWaypointIdentityWarnLimiter::new(),
        );
        assert!(
            refused.is_none(),
            "traffic with no capture record keeps the mesh-wide fallback"
        );
    }
}

#[cfg(test)]
mod first_bytes_peek_tests {
    //! Coverage for `peek_tcp_first_bytes`, which captures the opening client
    //! bytes for stream-aware plugins (e.g. the WAF `tcp_require_tls` guard)
    //! without consuming them from the socket buffer.

    use std::time::Duration;

    use tokio::io::AsyncWriteExt;

    use super::peek_tcp_first_bytes;

    /// Bind a loopback listener and return it with its address.
    async fn listener() -> (tokio::net::TcpListener, std::net::SocketAddr) {
        let l = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind");
        let addr = l.local_addr().expect("addr");
        (l, addr)
    }

    /// A first TCP segment shorter than `min_len` must be reassembled by further
    /// non-destructive peeks until the full prefix is buffered — so a TLS
    /// ClientHello split across segments is not misread as a short non-TLS chunk.
    /// This is the regression test for the single-`peek()` classification bug.
    #[tokio::test]
    async fn accumulates_fragmented_prefix_up_to_min_len() {
        let (l, addr) = listener().await;
        let writer = tokio::spawn(async move {
            let mut c = tokio::net::TcpStream::connect(addr).await.expect("connect");
            // First segment carries fewer than `min_len` (6) bytes...
            c.write_all(&[0x16, 0x03, 0x01]).await.expect("write1");
            c.flush().await.expect("flush1");
            tokio::time::sleep(Duration::from_millis(20)).await;
            // ...the rest of the record + handshake header arrives later.
            c.write_all(&[0x00, 0x05, 0x01]).await.expect("write2");
            c.flush().await.expect("flush2");
            // Hold the connection so the peeked bytes stay buffered.
            tokio::time::sleep(Duration::from_millis(500)).await;
            drop(c);
        });
        let (accepted, _) = l.accept().await.expect("accept");

        let bytes = peek_tcp_first_bytes(&accepted, Some(Duration::from_secs(5)), 6)
            .await
            .expect("should observe the reassembled prefix, not None");
        assert!(
            bytes.len() >= 6,
            "expected the full >= 6-byte prefix, got {}",
            bytes.len()
        );
        assert_eq!(&bytes[..6], &[0x16, 0x03, 0x01, 0x00, 0x05, 0x01]);

        writer.await.expect("writer task");
    }

    /// The peek must not consume bytes: they stay in the socket buffer so the
    /// relay (and the Linux splice fast path) still forwards them intact. Two
    /// peeks in a row therefore observe the same opening bytes.
    #[tokio::test]
    async fn peek_does_not_consume_bytes() {
        let (l, addr) = listener().await;
        let writer = tokio::spawn(async move {
            let mut c = tokio::net::TcpStream::connect(addr).await.expect("connect");
            c.write_all(b"hello-world").await.expect("write");
            c.flush().await.expect("flush");
            tokio::time::sleep(Duration::from_millis(500)).await;
            drop(c);
        });
        let (accepted, _) = l.accept().await.expect("accept");

        let first = peek_tcp_first_bytes(&accepted, Some(Duration::from_secs(5)), 1)
            .await
            .expect("first peek");
        let second = peek_tcp_first_bytes(&accepted, Some(Duration::from_secs(5)), 1)
            .await
            .expect("second peek");
        assert_eq!(&first[..], b"hello-world");
        assert_eq!(&second[..], b"hello-world", "peek must not consume bytes");

        writer.await.expect("writer task");
    }

    /// When the client stalls below `min_len`, the deadline caps the reassembly
    /// wait: the function returns the short prefix it managed to observe (so the
    /// WAF can fail closed on it) instead of hanging forever.
    #[tokio::test]
    async fn returns_short_prefix_when_deadline_expires() {
        let (l, addr) = listener().await;
        let writer = tokio::spawn(async move {
            let mut c = tokio::net::TcpStream::connect(addr).await.expect("connect");
            // Two bytes that never complete the 6-byte prefix.
            c.write_all(&[0x16, 0x03]).await.expect("write");
            c.flush().await.expect("flush");
            tokio::time::sleep(Duration::from_millis(800)).await;
            drop(c);
        });
        let (accepted, _) = l.accept().await.expect("accept");

        let bytes = peek_tcp_first_bytes(&accepted, Some(Duration::from_millis(200)), 6)
            .await
            .expect("should return the short prefix, not None");
        assert_eq!(
            &bytes[..],
            &[0x16, 0x03],
            "returns exactly what arrived before the deadline"
        );

        writer.await.expect("writer task");
    }
}
