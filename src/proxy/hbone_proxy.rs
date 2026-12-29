//! HBONE CONNECT relay transport.
//!
//! Mesh mode identifies HBONE in the main proxy path, then delegates the
//! backend connection, circuit-breaker accounting, relay task, and logging here.
//! Termination is not restricted to Inbound listeners: a matching authenticated
//! CONNECT on an Outbound listener also reaches this handler. Inner reuse is
//! classified with that CONNECT's listener facts and records them for sweeps;
//! registry reuse is advertised only for CONNECTs the registry did not decide.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use bytes::Bytes;
use hyper::upgrade::OnUpgrade;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use tracing::{debug, error, info, warn};

use super::hbone_admission_fence::{
    HBONE_ADMISSION_REVOKED_MESSAGE, HboneAdmissionSnapshot, HboneConnectCredential,
    HbonePeerCredential, HboneRelayDestinationGate, HboneRevocationReason,
};
use super::{
    ClientRequestBody, LoadBalancerConnectionGuard, ProxyBody, ProxyState, backend_dispatch,
    build_response, build_response_from_normalized_reject,
    finalize_reject_response_with_after_proxy_hooks, inbound_hbone_relay_destination_decision,
    inbound_hbone_stream_relay_destination_decision, log_rejected_request,
    mesh_egress_udp_destination_allowed, record_request, tcp_proxy,
};
use crate::config::EnvConfig;
use crate::config::env_config::OperatingMode;
use crate::config::types::{Proxy, UpstreamTarget};
use crate::ebpf::NODE_WAYPOINT_INBOUND_AUTH_MARK;
use crate::load_balancer::LoadBalancerCache;
use crate::modes::mesh::MESH_INBOUND_HBONE_RELAY_PROXY_ID;
use crate::modes::mesh::MESH_INGRESS_HBONE_RELAY_PROXY_ID;
use crate::modes::mesh::config::{MeshConfig, NodeWaypointEndpoint};
use crate::modes::mesh::hbone::UdpSourceAssertion;
use crate::plugins::utils::log_sampling::warn_sampled;
use crate::plugins::{
    Direction, DisconnectCause, HboneReuseContext, Plugin, RequestContext, TransactionSummary,
};
use crate::request_epoch::RequestEpoch;
use crate::retry;

/// The relay's backend byte stream: a direct TCP dial, or (issue #7780) an
/// HBONE tunnel through the destination's NodeWaypoint for a
/// NodeWaypoint-enrolled pod a ServiceWaypoint relays to.
type HboneBackendStream = tokio_util::either::Either<TcpStream, super::hbone_pool::H2ConnectTunnel>;

struct HboneBackendConnection {
    stream: HboneBackendStream,
    target_url: String,
    resolved_ip: Option<String>,
    /// The NodeWaypoint the stream goes through, `None` for a direct dial. The
    /// admission fence keeps re-checking it for as long as the relay lives
    /// (issue #8086).
    next_hop: Option<NodeWaypointEndpoint>,
    /// Whether the next hop permits the source to reuse this tunnel for more
    /// than one inner operation. A direct dial has no further admission to
    /// skip; a NodeWaypoint hop (issue #7780) answers for itself through its
    /// own `x-ferrum-mesh-tunnel-reuse` advertisement, and this relay must not
    /// promise reuse that the hop withheld.
    next_hop_allows_inner_reuse: bool,
}

struct HboneConnectError {
    status: StatusCode,
    body: &'static [u8],
    phase: &'static str,
    class: retry::ErrorClass,
    message: String,
    target_url: Option<String>,
    resolved_ip: Option<String>,
}

/// Why `connect_backend` produced no backend connection.
enum HboneConnectFailure {
    /// The post-DNS screen refused the relay destination; carries its
    /// `mesh.relay.denial_reason`. The handler derives the terminal once,
    /// through `record_inbound_relay_refusal`.
    RelayDenied(&'static str),
    /// A DNS or dial failure, answered with its own terminal.
    Backend(HboneConnectError),
}

struct HboneUdpSocketOpenError {
    phase: &'static str,
    body: &'static [u8],
    message: String,
}

/// Where a datagram relay delivers.
enum HboneUdpBackend {
    /// A socket connected to the destination itself.
    Socket(tokio::net::UdpSocket),
    /// A datagram tunnel through the destination pod's NodeWaypoint (issue
    /// #8087).
    NodeWaypoint(super::hbone_pool::H2ConnectTunnel),
}

/// A failed NodeWaypoint hop dial of a datagram relay (issue #8087), reduced to
/// the fixed terminal the peer sees and a redaction-safe reason for the log.
struct HboneUdpHopError {
    status: StatusCode,
    body: &'static [u8],
    phase: &'static str,
    class: retry::ErrorClass,
    message: String,
}

/// Audit metadata key naming WHY the inbound CONNECT relay guard refused a
/// destination (issue #4150). One of
/// [`crate::modes::mesh::config::InboundRelayDenial::as_str`], or
/// `ingress_endpoint_mapping_mismatch` for a Sidecar `ingress[]` remap.
pub(super) const MESH_RELAY_DENIAL_REASON_METADATA_KEY: &str = "mesh.relay.denial_reason";
/// Audit metadata key carrying the EFFECTIVE `host:port` the refused CONNECT
/// would have dialled — post route-override, so it names what would actually
/// have been opened rather than what the peer originally asked for.
pub(super) const MESH_RELAY_DENIAL_DESTINATION_METADATA_KEY: &str = "mesh.relay.denied_destination";
/// Audit metadata key carrying the accepted connection's own local address —
/// the address this proxy terminates for. Present only when the accept path
/// resolved one; its ABSENCE is itself the diagnosis for an own-pod topology.
pub(super) const MESH_RELAY_TERMINATOR_IP_METADATA_KEY: &str = "mesh.relay.terminator_ip";

/// Status, `mesh_authz.deny_policy` and body an inbound CONNECT refusal
/// answers with (issues #4150, #5763).
#[derive(Debug, Clone, Copy)]
pub(super) struct HboneConnectRefusalTerminal {
    pub(super) status: StatusCode,
    pub(super) deny_policy: &'static str,
    pub(super) body: &'static [u8],
    /// A real destination authorization denial, counted as
    /// `relay_destination_denied`. False for readiness and peer refusals.
    pub(super) is_destination_denial: bool,
}

const HBONE_UNAUTHENTICATED_PEER: HboneConnectRefusalTerminal = HboneConnectRefusalTerminal {
    status: StatusCode::FORBIDDEN,
    deny_policy: "hbone_unauthenticated_peer",
    body: br#"{"error":"HBONE tunnel requires an authenticated mesh peer"}"#,
    is_destination_denial: false,
};

const HBONE_UDP_UNAUTHENTICATED_PEER: HboneConnectRefusalTerminal = HboneConnectRefusalTerminal {
    status: StatusCode::FORBIDDEN,
    deny_policy: "hbone_udp_unauthenticated_peer",
    body: br#"{"error":"HBONE UDP tunnel requires an authenticated mesh peer"}"#,
    is_destination_denial: false,
};

const HBONE_RELAY_NOT_READY: HboneConnectRefusalTerminal = HboneConnectRefusalTerminal {
    status: StatusCode::SERVICE_UNAVAILABLE,
    deny_policy: "hbone_relay_not_ready",
    body: br#"{"error":"HBONE relay not ready"}"#,
    is_destination_denial: false,
};

const HBONE_UDP_RELAY_NOT_READY: HboneConnectRefusalTerminal = HboneConnectRefusalTerminal {
    status: StatusCode::SERVICE_UNAVAILABLE,
    deny_policy: "hbone_udp_relay_not_ready",
    body: br#"{"error":"HBONE UDP relay not ready"}"#,
    is_destination_denial: false,
};

const HBONE_RELAY_DENIED: HboneConnectRefusalTerminal = HboneConnectRefusalTerminal {
    status: StatusCode::FORBIDDEN,
    deny_policy: "hbone_relay_destination_denied",
    body: br#"{"error":"HBONE relay destination not allowed"}"#,
    is_destination_denial: true,
};

const HBONE_UDP_RELAY_DENIED: HboneConnectRefusalTerminal = HboneConnectRefusalTerminal {
    status: StatusCode::FORBIDDEN,
    deny_policy: "hbone_udp_relay_destination_denied",
    body: br#"{"error":"HBONE UDP relay destination not allowed"}"#,
    is_destination_denial: true,
};

/// The unauthenticated-peer terminal `handle_hbone_request` /
/// `handle_hbone_udp_request` answer a peerless CONNECT with. Relay synthesis
/// answers a peerless refusal with it too, so an unauthenticated peer learns
/// nothing about destination ownership or readiness.
pub(super) fn unauthenticated_peer_connect_terminal(
    is_udp_connect: bool,
) -> HboneConnectRefusalTerminal {
    if is_udp_connect {
        HBONE_UDP_UNAUTHENTICATED_PEER
    } else {
        HBONE_UNAUTHENTICATED_PEER
    }
}

/// Answer a peerless HBONE CONNECT (no verified SPIFFE identity) with the
/// unauthenticated-peer terminal, logged to `plugins` (issues #4150, #7756).
///
/// The dispatcher calls this BEFORE the plugin chain, so an authorization
/// policy that would deny the CONNECT (`mesh_authz` implicit deny) never
/// answers first: a peerless peer always gets the same `403`, whatever policy
/// the destination carries, and learns nothing about it. Both HBONE handlers
/// keep their own `peer_spiffe_id` gate as defence in depth and answer through
/// this function too.
#[allow(clippy::too_many_arguments)]
pub(super) async fn reject_unauthenticated_peer_connect(
    state: &ProxyState,
    proxy_id: &str,
    ctx: &mut RequestContext,
    plugins: &[Arc<dyn Plugin>],
    is_udp_connect: bool,
    start_time: Instant,
    plugin_execution_ns: u64,
) -> Response<ProxyBody> {
    if is_udp_connect {
        warn!(
            proxy_id = %proxy_id,
            "Rejected datagram-over-HBONE CONNECT with no authenticated peer identity"
        );
    } else {
        warn!(
            proxy_id = %proxy_id,
            "Rejected HBONE CONNECT with no authenticated peer identity"
        );
    }
    let terminal = unauthenticated_peer_connect_terminal(is_udp_connect);
    ctx.metadata.insert(
        "mesh_authz.deny_policy".to_string(),
        terminal.deny_policy.to_string(),
    );
    if !is_udp_connect {
        crate::modes::mesh::node_waypoint_observability::record_hbone_handshake(
            crate::modes::mesh::node_waypoint_observability::NodeWaypointHboneHandshakePhase::InboundConnect,
            false,
        );
    }
    let reject = finalize_reject_response_with_after_proxy_hooks(
        plugins,
        ctx,
        terminal.status,
        Bytes::from_static(terminal.body),
        HashMap::new(),
        false,
    )
    .await;
    log_rejected_request(
        plugins,
        ctx,
        reject.http_status.as_u16(),
        start_time,
        terminal.deny_policy,
        plugin_execution_ns,
    )
    .await;
    ctx.terminal_record.mark_counted();
    record_request(state, reject.http_status.as_u16());
    build_response_from_normalized_reject(reject)
}

/// The terminal for a refused inbound relay destination, from its
/// `mesh.relay.denial_reason` label.
///
/// `no_mesh_slice` means this terminator has not applied a mesh slice yet. That
/// is a readiness condition, answered `503 hbone_relay_not_ready` and never
/// counted as `relay_destination_denied`, so a `403` always means a real
/// authorization decision. Every other reason is that decision, including
/// `address_not_terminated_here` while the node-local registry has not yet
/// enrolled a pod: the guard cannot tell "not enrolled here yet" from "owned by
/// another node", and a peer must not be invited to retry either one.
pub(super) fn inbound_relay_refusal_terminal(
    reason: &str,
    is_udp_connect: bool,
) -> HboneConnectRefusalTerminal {
    let not_ready = reason == crate::modes::mesh::config::InboundRelayDenial::NoSlice.as_str();
    match (not_ready, is_udp_connect) {
        (true, false) => HBONE_RELAY_NOT_READY,
        (true, true) => HBONE_UDP_RELAY_NOT_READY,
        (false, false) => HBONE_RELAY_DENIED,
        (false, true) => HBONE_UDP_RELAY_DENIED,
    }
}

/// `host:port` for `mesh.relay.denied_destination`, bracketing an IPv6 literal
/// (`[::1]:8080`) so the port stays unambiguous.
pub(super) fn relay_denied_destination(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Decide and record a refused inbound relay destination (issues #4150,
/// #5763): the ONE place relay synthesis, both handler re-checks and both
/// post-DNS screens turn a `mesh.relay.denial_reason` into a terminal.
///
/// Stamps `mesh_authz.deny_policy` and the `mesh.relay.*` audit trail —
/// transport facts only, never request bytes, headers, or credential material —
/// and counts a real destination denial as `relay_destination_denied`. The
/// caller answers with the returned terminal.
pub(super) fn record_inbound_relay_refusal(
    ctx: &mut RequestContext,
    reason: &str,
    destination: Option<String>,
    is_udp_connect: bool,
) -> HboneConnectRefusalTerminal {
    let terminal = inbound_relay_refusal_terminal(reason, is_udp_connect);
    ctx.metadata.insert(
        "mesh_authz.deny_policy".to_string(),
        terminal.deny_policy.to_string(),
    );
    ctx.metadata.insert(
        MESH_RELAY_DENIAL_REASON_METADATA_KEY.to_string(),
        reason.to_string(),
    );
    if let Some(destination) = destination {
        ctx.metadata.insert(
            MESH_RELAY_DENIAL_DESTINATION_METADATA_KEY.to_string(),
            destination,
        );
    }
    if let Some(terminator_ip) = ctx.mesh_inbound_terminator_ip {
        ctx.metadata.insert(
            MESH_RELAY_TERMINATOR_IP_METADATA_KEY.to_string(),
            terminator_ip.to_string(),
        );
    }
    if terminal.is_destination_denial {
        crate::modes::mesh::node_waypoint_observability::record_destination_policy_rejection(
            crate::modes::mesh::node_waypoint_observability::NodeWaypointDestinationPolicyRejectReason::RelayDestinationDenied,
        );
    }
    terminal
}

/// Transaction metadata key naming why a datagram-over-HBONE relay ended
/// (issue #5765). One of [`HboneUdpRelayEnd::as_str`].
pub(super) const HBONE_UDP_TERMINATION_METADATA_KEY: &str = "hbone.udp.termination_reason";

/// Why a datagram relay ([`relay_hbone_udp`], or
/// [`relay_hbone_udp_via_node_waypoint`] for a NodeWaypoint-enrolled pod) ended
/// (issue #5765).
///
/// It drives the transaction summary's `body_completed` / `body_error_class` /
/// `client_disconnected`, the `hbone.udp.termination_reason` metadata, a
/// sampled warning for socket-error endings, and the wire end of the CONNECT
/// stream: a peer close or idle expiry closes it with a clean `END_STREAM`,
/// and every other ending resets it with `RST_STREAM(CONNECT_ERROR)`
/// ([`Self::resets_stream`], issues #5781, #5858). The `[u16 length][payload]`
/// framing has no error record, so the reset is the only in-band error signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HboneUdpRelayEnd {
    /// The tunnel peer ended its request stream.
    TunnelClosed,
    /// Neither direction was active for the idle window.
    IdleTimeout,
    /// The admission fence revoked the tunnel.
    Revoked,
    /// Reading a frame off the tunnel failed.
    TunnelReadFailed(io::ErrorKind),
    /// Writing a framed batch onto the tunnel failed.
    TunnelWriteFailed(io::ErrorKind),
    /// Writing onto the tunnel stalled past the write deadline.
    TunnelWriteStalled,
    /// Sending a datagram to the local app socket failed — for example
    /// `ECONNREFUSED` after an ICMP port-unreachable because nothing listens.
    AppSendFailed(io::ErrorKind),
    /// Receiving from the local app socket failed.
    AppRecvFailed(io::ErrorKind),
    /// The destination's NodeWaypoint ended its side cleanly (its own idle
    /// expiry). NodeWaypoint-hop relays only, like the variants below (issue
    /// #8087).
    NodeWaypointClosed,
    /// Reading from the NodeWaypoint tunnel failed, for example because the
    /// NodeWaypoint reset it.
    NodeWaypointReadFailed(io::ErrorKind),
    /// Writing onto the NodeWaypoint tunnel failed.
    NodeWaypointWriteFailed(io::ErrorKind),
    /// Writing onto the NodeWaypoint tunnel stalled past the write deadline.
    NodeWaypointWriteStalled,
}

impl HboneUdpRelayEnd {
    /// Stable, low-cardinality label for logs and transaction metadata.
    const fn as_str(self) -> &'static str {
        match self {
            Self::TunnelClosed => "tunnel_closed",
            Self::IdleTimeout => "idle_timeout",
            Self::Revoked => "revoked",
            Self::TunnelReadFailed(_) => "tunnel_read_error",
            Self::TunnelWriteFailed(_) => "tunnel_write_error",
            Self::TunnelWriteStalled => "tunnel_write_stalled",
            Self::AppSendFailed(_) => "app_send_error",
            Self::AppRecvFailed(_) => "app_recv_error",
            Self::NodeWaypointClosed => "node_waypoint_closed",
            Self::NodeWaypointReadFailed(_) => "node_waypoint_read_error",
            Self::NodeWaypointWriteFailed(_) => "node_waypoint_write_error",
            Self::NodeWaypointWriteStalled => "node_waypoint_write_stalled",
        }
    }

    /// The I/O error kind behind a socket-error ending, if any.
    const fn io_error_kind(self) -> Option<io::ErrorKind> {
        match self {
            Self::TunnelReadFailed(kind)
            | Self::TunnelWriteFailed(kind)
            | Self::AppSendFailed(kind)
            | Self::AppRecvFailed(kind)
            | Self::NodeWaypointReadFailed(kind)
            | Self::NodeWaypointWriteFailed(kind) => Some(kind),
            _ => None,
        }
    }

    /// Whether the ending resets the CONNECT stream with
    /// `RST_STREAM(CONNECT_ERROR)` instead of ending it cleanly. Only a close
    /// by either tunnel peer or idle expiry is a completed relay and keeps the
    /// clean `END_STREAM`. A socket or tunnel error (issue #5781), a write stall
    /// past the write deadline, or a fence revocation (issue #5858) cut the
    /// relay short and reset it, exactly the endings [`Self::error_class`]
    /// reports.
    const fn resets_stream(self) -> bool {
        !matches!(
            self,
            Self::TunnelClosed | Self::IdleTimeout | Self::NodeWaypointClosed
        )
    }

    /// Whether the tunnel side (the HBONE client) caused the ending.
    const fn client_disconnected(self) -> bool {
        matches!(self, Self::TunnelReadFailed(_) | Self::TunnelWriteFailed(_))
    }

    /// The transaction `body_error_class`, or `None` for a clean ending (peer
    /// close or idle expiry).
    fn error_class(self) -> Option<retry::ErrorClass> {
        match self {
            Self::TunnelClosed | Self::IdleTimeout | Self::NodeWaypointClosed => None,
            Self::Revoked => Some(retry::ErrorClass::ConnectionClosed),
            Self::TunnelReadFailed(_) | Self::TunnelWriteFailed(_) => {
                Some(retry::ErrorClass::ClientDisconnect)
            }
            Self::TunnelWriteStalled | Self::NodeWaypointWriteStalled => {
                Some(retry::ErrorClass::ReadWriteTimeout)
            }
            Self::AppSendFailed(kind) | Self::AppRecvFailed(kind) => {
                Some(classify_io_error(&io::Error::from(kind)))
            }
            // An established tunnel broke: never the connect-refused fallback
            // `classify_io_error` has for a socket.
            Self::NodeWaypointReadFailed(kind) | Self::NodeWaypointWriteFailed(kind) => {
                Some(match kind {
                    io::ErrorKind::ConnectionReset => retry::ErrorClass::ConnectionReset,
                    _ => retry::ErrorClass::ConnectionClosed,
                })
            }
        }
    }
}

/// Settle the selected-target breaker after `connect_backend` returns.
///
/// A `policy_refusal` — the post-DNS relay screen's `403` denial or its `503`
/// not-ready answer (`DispatchPolicyRejected`) — is health-neutral: every
/// HALF_OPEN probe `check_circuit_breaker` admitted must be settled, but the
/// refusal is not evidence about the backend. Real DNS and connection failures
/// record a failure with their `status`. This is the ONE settlement site for a
/// failed connect; callers invoke it exactly once per connect attempt.
/// Report the inbound byte-stream relay's backend connect outcome to passive
/// health for the selected upstream target: success once the relay socket is
/// connected, and a connection failure when the dial failed (issue #7183), so
/// DestinationRule `outlierDetection` can eject a dead target through this
/// path. No-op for a relay with no upstream target.
fn report_hbone_backend_connect_to_passive_health(
    state: &ProxyState,
    epoch: &RequestEpoch,
    proxy: &Proxy,
    target: Option<&UpstreamTarget>,
    status: StatusCode,
    connection_error: bool,
) {
    if let (Some(upstream_id), Some(target)) = (&proxy.upstream_id, target)
        && let Some(upstream) = LoadBalancerCache::get_upstream_from(
            &epoch.load_balancer,
            &proxy.namespace,
            upstream_id,
        )
    {
        let passive = backend_dispatch::passive_health_for_target(proxy, &upstream, target);
        state.health_checker.report_response(
            &proxy.namespace,
            &proxy.id,
            upstream_id,
            target,
            status.as_u16(),
            connection_error,
            passive,
        );
    }
}

pub(crate) fn settle_hbone_backend_connect_circuit_breaker_outcome(
    cb: &crate::circuit_breaker::CircuitBreaker,
    status: StatusCode,
    policy_refusal: bool,
    ticket: crate::circuit_breaker::ProbeTicket,
) {
    use crate::circuit_breaker::BreakerOutcome;
    if policy_refusal {
        cb.settle(ticket, BreakerOutcome::Neutral);
    } else {
        cb.settle(
            ticket,
            BreakerOutcome::Failure {
                status_code: status.as_u16(),
                connection_error: true,
            },
        );
    }
}

/// Tag a byte-stream HBONE CONNECT. Besides the metadata, this marks the
/// request as an opaque relay so `mesh_authz` judges it on what the CONNECT
/// can actually show (peer identity, destination, port) and never on its own
/// method, path, authority or headers, which say nothing about the requests
/// written into the tunnel.
pub(super) fn tag_request_metadata(ctx: &mut RequestContext) {
    ctx.mark_hbone_connect_relay();
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    ctx.metadata.insert(
        "connection_security_policy".to_string(),
        "hbone".to_string(),
    );
}

/// Metadata sub-key marking an HBONE CONNECT as the datagram (UDP) variant.
/// Carried ALONGSIDE `request_protocol = "hbone"` (not in place of it) so every
/// policy/authz consumer that exact-matches `request_protocol == "hbone"`
/// (`mesh_authz::is_hbone_request`, `workload_metrics`, `hmac_auth`) still
/// honors the HBONE CONNECT for a `udp`-marked tunnel — UDP HBONE must never be
/// weaker than byte-stream HBONE for authz. Only observability surfaces that
/// want to distinguish the datagram tunnel read this sub-key (codex r5 P1).
pub(super) use crate::modes::mesh::hbone::HBONE_DATAGRAM_METADATA_KEY;

/// Tag metadata for a datagram-over-HBONE CONNECT (F3 §3.3 Stage 4). It rides
/// the SAME SVID-mTLS H2 CONNECT as the byte-stream relay, so it keeps
/// `request_protocol = "hbone"` (NOT a distinct `"hbone-udp"`): consumers that
/// exact-match `request_protocol == "hbone"` — notably `mesh_authz` /
/// `is_hbone_request` — MUST recognize the UDP variant as HBONE, or a
/// `udp`-marked CONNECT would bypass HBONE-specific validation. The
/// datagram-ness is carried on a SEPARATE [`HBONE_DATAGRAM_METADATA_KEY`] that
/// only observability reads; the relay-dispatch branch keys off
/// `is_udp_hbone_connect` (the wire marker), not this metadata (codex r5 P1).
pub(super) fn tag_udp_request_metadata(ctx: &mut RequestContext) {
    ctx.mark_hbone_connect_relay();
    ctx.metadata
        .insert("request_protocol".to_string(), "hbone".to_string());
    ctx.metadata.insert(
        "connection_security_policy".to_string(),
        "hbone".to_string(),
    );
    ctx.metadata
        .insert(HBONE_DATAGRAM_METADATA_KEY.to_string(), "udp".to_string());
}

pub(super) fn is_connect_request<B>(req: &Request<B>, env_config: &EnvConfig) -> bool {
    env_config.mode == OperatingMode::Mesh
        && req.extensions().get::<hyper::ext::Protocol>().is_none()
        && crate::modes::mesh::hbone::is_hbone_connect(req.method(), req.version(), req.headers())
}

/// Whether `req` is a datagram-over-HBONE CONNECT (F3 §3.3 Stage 4): a bare
/// HTTP/2 CONNECT (no `:protocol` extension) in mesh mode carrying the EXPLICIT
/// `x-ferrum-mesh-protocol: udp` marker. Mutually exclusive with
/// [`is_connect_request`] (which matches the `hbone`/marker-less byte-stream
/// shape): a `udp`-marked CONNECT is NOT an `is_connect_request` (its marker is
/// not `hbone`), so the two never both fire for one request.
pub(super) fn is_udp_connect_request<B>(req: &Request<B>, env_config: &EnvConfig) -> bool {
    env_config.mode == OperatingMode::Mesh
        && req.extensions().get::<hyper::ext::Protocol>().is_none()
        && crate::modes::mesh::hbone::is_udp_hbone_connect(
            req.method(),
            req.version(),
            req.headers(),
        )
}

pub(super) fn strip_egress_baggage_in_vec(
    headers: &mut Vec<(String, String)>,
    key_prefixes: &[String],
) {
    crate::modes::mesh::hbone::strip_egress_baggage_in_vec(headers, key_prefixes);
}

pub(super) fn strip_egress_baggage_in_proxy_headers(
    owned_proxy_headers: &mut Option<HashMap<String, String>>,
    fallback_headers: &HashMap<String, String>,
    key_prefixes: &[String],
) {
    if key_prefixes.is_empty()
        || !owned_proxy_headers
            .as_ref()
            .map(crate::modes::mesh::hbone::has_baggage_header_in_map)
            .unwrap_or_else(|| {
                crate::modes::mesh::hbone::has_baggage_header_in_map(fallback_headers)
            })
    {
        return;
    }

    let headers = owned_proxy_headers.get_or_insert_with(|| fallback_headers.clone());
    crate::modes::mesh::hbone::strip_egress_baggage_in_map(headers, key_prefixes);
}

fn relay_timeout(seconds: u64) -> Option<Duration> {
    (seconds > 0).then(|| Duration::from_secs(seconds))
}

fn relay_timeout_millis(milliseconds: u64) -> Option<Duration> {
    (milliseconds > 0).then(|| Duration::from_millis(milliseconds))
}

// `pub(crate)`: shared with the raw-TCP mesh egress relay
// (`proxy::mesh_tcp_egress`), which derives its copy-loop bounds from the
// same proxy/env fields as the HBONE relay.
pub(crate) fn proxy_idle_timeout(proxy: &Proxy, env_config: &EnvConfig) -> Option<Duration> {
    proxy_idle_timeout_for_policy_port(proxy, env_config, None)
}

/// Bidirectional TCP idle bound for a mesh L4 relay. Per-port DestinationRule
/// `connectionPool.tcp.idleTimeout` wins when set (`Some(0)` disables);
/// otherwise the proxy field, then `FERRUM_TCP_IDLE_TIMEOUT_SECONDS`.
pub(crate) fn proxy_idle_timeout_for_policy_port(
    proxy: &Proxy,
    env_config: &EnvConfig,
    policy_port: Option<u16>,
) -> Option<Duration> {
    let seconds = policy_port
        .and_then(|port| {
            proxy
                .dispatch_port_overrides
                .as_ref()
                .and_then(|m| m.get(&port))
                .and_then(|override_config| override_config.tcp_idle_timeout_seconds)
        })
        .or(proxy.tcp_idle_timeout_seconds)
        .unwrap_or(env_config.tcp_idle_timeout_seconds);
    relay_timeout(seconds)
}

pub(crate) fn proxy_half_close_cap(env_config: &EnvConfig) -> Option<Duration> {
    relay_timeout(env_config.tcp_half_close_max_wait_seconds)
}

pub(crate) fn backend_read_timeout(proxy: &Proxy) -> Option<Duration> {
    relay_timeout_millis(proxy.backend_read_timeout_ms)
}

pub(crate) fn backend_write_timeout(proxy: &Proxy) -> Option<Duration> {
    relay_timeout_millis(proxy.backend_write_timeout_ms)
}

/// `(body_completed, client_disconnected, body_error_class)` for a finished
/// HBONE byte relay, read from the same typed relay ending the raw TCP proxy
/// classifies its relays with ([`tcp_proxy::RelayEndReason`], #7030).
fn hbone_relay_body_outcome(
    first_failure: Option<&tcp_proxy::StreamFirstFailure>,
) -> (bool, bool, Option<retry::ErrorClass>) {
    let end_reason = tcp_proxy::RelayEndReason::from_first_failure(first_failure);
    if end_reason == tcp_proxy::RelayEndReason::Graceful {
        return (true, false, None);
    }
    let client_disconnected = matches!(end_reason.disconnect_cause(), DisconnectCause::RecvError);
    (false, client_disconnected, end_reason.error_class())
}

/// Whether the byte-stream relay's first failure resets the CONNECT stream
/// with `RST_STREAM(CONNECT_ERROR)` (issues #5781, #5858).
///
/// Only the idle window ends the stream cleanly
/// ([`tcp_proxy::RelayEndReason::resets_hbone_stream`]): nothing moved in either
/// direction for the whole window, so the tunnel went quiet rather than being
/// cut. Every other failure cut the byte stream short, and a clean
/// `END_STREAM` would read as a complete response: a socket error on either
/// side (RFC 9113 section 8.5 assigns `CONNECT_ERROR` to a tunnel whose TCP
/// connection failed), a backend read or write deadline (attributed to a
/// direction and a side), a fence revocation (`ConnectionAborted`), and the
/// half-close cap. The cap is measured from the half-close regardless of
/// activity, so it can cut a backend that is still streaming its response;
/// when that direction already sent `END_STREAM` the reset is a no-op.
fn hbone_relay_failure_resets_stream(
    first_failure: Option<&tcp_proxy::StreamFirstFailure>,
) -> bool {
    tcp_proxy::RelayEndReason::from_first_failure(first_failure).resets_hbone_stream()
}

/// End an HBONE tunnel's upgraded CONNECT stream once its relay is over (issue
/// #5781). `reset` sends `RST_STREAM(CONNECT_ERROR)` in place of the clean
/// `END_STREAM` that dropping the stream sends, so the peer can tell a failed
/// relay from a normal close. Dropping here, before the relay's logging chain
/// runs, keeps the wire end as prompt as it was when the relay owned the
/// stream.
fn end_hbone_connect_stream(upgraded: TokioIo<hyper::upgrade::Upgraded>, reset: bool) {
    let mut upgraded = upgraded.into_inner();
    if reset && !upgraded.reset_with_connect_error() {
        // The stream's send side already finished (a completed half-close, or
        // the peer reset it); there is nothing left to signal. After a
        // completed half-close the drop below yields RST_STREAM(CANCEL), which
        // hyper peers read as a clean EOF.
        debug!("HBONE CONNECT stream already closed; no RST_STREAM sent");
    }
}

#[allow(clippy::too_many_arguments)]
fn build_hbone_relay_summary(
    proxy: &Proxy,
    ctx: &RequestContext,
    method: &str,
    backend_target: String,
    backend_resolved_ip: Option<String>,
    start_time: Instant,
    backend_start: Instant,
    backend_connect_ms: f64,
    plugin_execution_ns: u64,
    bytes_client_to_backend: u64,
    bytes_backend_to_client: u64,
    body_completed: bool,
    client_disconnected: bool,
    body_error_class: Option<retry::ErrorClass>,
) -> TransactionSummary {
    let total_ms = start_time.elapsed().as_secs_f64() * 1000.0;
    let backend_total_ms = backend_start.elapsed().as_secs_f64() * 1000.0;
    let plugin_execution_ms = plugin_execution_ns as f64 / 1_000_000.0;
    let plugin_external_io_ms =
        ctx.plugin_http_call_ns.load(Ordering::Relaxed) as f64 / 1_000_000.0;
    let gateway_processing_ms = total_ms - backend_total_ms;
    let gateway_overhead_ms = (gateway_processing_ms - plugin_execution_ms).max(0.0);

    TransactionSummary {
        namespace: proxy.namespace.clone(),
        timestamp_received: ctx.timestamp_received.to_rfc3339(),
        client_ip: ctx.client_ip.clone(),
        consumer_username: ctx.effective_identity().map(str::to_owned),
        principal_origin: ctx.principal_origin(),
        auth_method: ctx.auth_method,
        http_method: method.to_string(),
        request_path: ctx.path.clone(),
        proxy_id: Some(proxy.id.clone()),
        proxy_name: proxy.name.clone(),
        backend_target: Some(backend_target),
        backend_resolved_ip,
        // 200 OK was already written to the client to accept the CONNECT.
        // body_completed + body_error_class capture relay outcomes; log/alert
        // consumers should use those fields, not this status, to detect failures.
        response_status_code: StatusCode::OK.as_u16(),
        // latency_total_ms and latency_backend_total_ms measure full tunnel
        // lifetime (tunnel open → close), not request-processing time.  Filter
        // latency dashboards on response_streamed=true or
        // request_protocol=hbone to avoid mixing these with per-request values.
        latency_total_ms: total_ms,
        latency_gateway_processing_ms: gateway_processing_ms,
        latency_backend_ttfb_ms: backend_connect_ms,
        latency_backend_total_ms: backend_total_ms,
        latency_plugin_execution_ms: plugin_execution_ms,
        latency_plugin_external_io_ms: plugin_external_io_ms,
        latency_gateway_overhead_ms: gateway_overhead_ms,
        request_user_agent: ctx.headers.get("user-agent").cloned(),
        response_streamed: true,
        client_disconnected,
        body_error_class,
        body_completed,
        bytes_sent: bytes_client_to_backend,
        bytes_received: bytes_backend_to_client,
        grpc_request_messages: ctx
            .grpc_request_messages_observed
            .load(std::sync::atomic::Ordering::Acquire),
        grpc_response_messages: ctx
            .grpc_response_messages_observed
            .load(std::sync::atomic::Ordering::Acquire),
        metadata: crate::proxy::clone_log_metadata(ctx),
        proxy_lifecycle_generation: ctx.proxy_lifecycle_generation,
        // Built after the relay ended: `body_completed` / `client_disconnected`
        // describe what the tunnel transport observed (issue #6769).
        response_delivery: crate::plugins::ResponseDelivery::Observed,
        ..TransactionSummary::default()
    }
}

/// The datagram relay's transaction summary, built from WHY it ended (issue
/// #5765).
///
/// Only a peer close or idle expiry is a completed body. A socket error, a
/// write stall, or a fence revocation is not, and carries its error class; each
/// of those also resets the CONNECT stream on the wire (issues #5781, #5858),
/// and this summary's `hbone.udp.termination_reason` says which one it was.
#[allow(clippy::too_many_arguments)]
fn build_hbone_udp_relay_summary(
    proxy: &Proxy,
    ctx: &RequestContext,
    method: &str,
    backend_target: String,
    backend_resolved_ip: Option<String>,
    start_time: Instant,
    backend_start: Instant,
    backend_connect_ms: f64,
    plugin_execution_ns: u64,
    bytes_to_app: u64,
    bytes_to_tunnel: u64,
    relay_end: HboneUdpRelayEnd,
) -> TransactionSummary {
    let error_class = relay_end.error_class();
    let mut summary = build_hbone_relay_summary(
        proxy,
        ctx,
        method,
        backend_target,
        backend_resolved_ip,
        start_time,
        backend_start,
        backend_connect_ms,
        plugin_execution_ns,
        bytes_to_app,
        bytes_to_tunnel,
        error_class.is_none(),
        relay_end.client_disconnected(),
        error_class,
    );
    summary.metadata.insert(
        HBONE_UDP_TERMINATION_METADATA_KEY.to_string(),
        relay_end.as_str().to_string(),
    );
    summary
}

fn classify_io_error(err: &io::Error) -> retry::ErrorClass {
    if retry::is_port_exhaustion(err) {
        return retry::ErrorClass::PortExhaustion;
    }

    match err.kind() {
        io::ErrorKind::ConnectionRefused => retry::ErrorClass::ConnectionRefused,
        io::ErrorKind::ConnectionReset => retry::ErrorClass::ConnectionReset,
        io::ErrorKind::TimedOut => retry::ErrorClass::ConnectionTimeout,
        io::ErrorKind::UnexpectedEof | io::ErrorKind::BrokenPipe => {
            retry::ErrorClass::ConnectionClosed
        }
        _ => retry::ErrorClass::ConnectionRefused,
    }
}

async fn connect_backend(
    state: &ProxyState,
    proxy: &Proxy,
    upstream_target: Option<&UpstreamTarget>,
    mesh: Option<&MeshConfig>,
    asserted_source_identity: Option<&crate::identity::SpiffeId>,
) -> Result<HboneBackendConnection, HboneConnectFailure> {
    let (host, port) = effective_hbone_backend_target(proxy, upstream_target);
    let target_url = format!("tcp://{host}:{port}");

    // Issue #7780: a ServiceWaypoint relaying to a NodeWaypoint-enrolled pod
    // must reach it through that pod's NodeWaypoint, as its L7 dispatch does;
    // the node-agent's direct-pod guard drops a direct dial. The ownership
    // guard has already admitted this destination (synthesis and the
    // post-plugin re-check); this only selects the transport.
    if proxy.id == MESH_INBOUND_HBONE_RELAY_PROXY_ID
        && let Some(mesh) = mesh
    {
        match mesh.inbound_relay_node_waypoint_next_hop(host) {
            Ok(None) => {}
            Ok(Some(node_waypoint)) => {
                return connect_backend_via_node_waypoint(
                    state,
                    proxy,
                    upstream_target,
                    host,
                    port,
                    node_waypoint,
                    asserted_source_identity,
                    target_url,
                )
                .await;
            }
            Err(denial) => return Err(HboneConnectFailure::RelayDenied(denial.as_str())),
        }
    }

    // Honor DestinationRule per-port `connect_timeout_ms` overrides on the
    // HBONE (ambient mesh) path. Single field read from the precomputed map.
    let effective_connect_timeout_ms = proxy
        .dispatch_port_overrides
        .as_ref()
        .and_then(|m| m.get(&port))
        .and_then(|override_config| override_config.connect_timeout_ms)
        .unwrap_or(proxy.backend_connect_timeout_ms);

    let candidates = state
        .dns_cache
        .resolve_candidates(
            host,
            proxy.dns_override.as_deref(),
            proxy.dns_cache_ttl_seconds,
        )
        .await
        .map_err(|err| {
            HboneConnectFailure::Backend(HboneConnectError {
                status: StatusCode::BAD_GATEWAY,
                body: br#"{"error":"DNS resolution for backend failed"}"#,
                phase: "hbone_dns",
                class: retry::ErrorClass::DnsLookupError,
                message: err.to_string(),
                target_url: Some(target_url.clone()),
                resolved_ip: None,
            })
        })?;
    let candidates =
        match screen_ordinary_inbound_hbone_relay_dns_candidates(proxy, mesh, candidates) {
            Ok(candidates) => candidates,
            Err(denial) => return Err(HboneConnectFailure::RelayDenied(denial.as_str())),
        };
    // The NodeWaypoint topology, resolved once at startup: the mesh runtime
    // installs the identity resolver for exactly that topology, so its
    // presence is the topology bit without a per-CONNECT environment read and
    // re-parse (issue #7166).
    let socket_mark = (proxy.id == MESH_INBOUND_HBONE_RELAY_PROXY_ID
        && state.node_waypoint_identity_resolver.is_some())
    .then_some(NODE_WAYPOINT_INBOUND_AUTH_MARK);
    let timeout = Duration::from_millis(effective_connect_timeout_ms);
    let (stream, addr) = match crate::dns::connect_candidates(&candidates, port, timeout, |addr| {
        crate::socket_opts::connect_with_socket_opts_and_mark(addr, socket_mark)
    })
    .await
    {
        Ok(connected) => connected,
        Err(crate::dns::CandidateConnectError::Failed {
            last_addr,
            source: err,
        }) => {
            let class = classify_io_error(&err);
            if class == retry::ErrorClass::PortExhaustion {
                state.overload.record_port_exhaustion();
            }
            // A kernel `ETIMEDOUT` (connect budget longer than the OS TCP
            // timeout) is the same cause as the gateway's own connect timer
            // below, so it gets the same 504 (#6770).
            let (status, body): (StatusCode, &'static [u8]) =
                if class == retry::ErrorClass::ConnectionTimeout {
                    (
                        StatusCode::GATEWAY_TIMEOUT,
                        &br#"{"error":"Backend HBONE connection timed out"}"#[..],
                    )
                } else {
                    (
                        StatusCode::BAD_GATEWAY,
                        &br#"{"error":"Backend HBONE connection failed"}"#[..],
                    )
                };
            return Err(HboneConnectFailure::Backend(HboneConnectError {
                status,
                body,
                phase: "hbone_connect",
                class,
                message: err.to_string(),
                target_url: Some(target_url),
                resolved_ip: Some(last_addr.ip().to_string()),
            }));
        }
        Err(crate::dns::CandidateConnectError::TimedOut { last_addr }) => {
            return Err(HboneConnectFailure::Backend(HboneConnectError {
                status: StatusCode::GATEWAY_TIMEOUT,
                body: br#"{"error":"Backend HBONE connection timed out"}"#,
                phase: "hbone_connect_timeout",
                class: retry::ErrorClass::ConnectionTimeout,
                message: format!(
                    "backend connect timeout after {}ms",
                    effective_connect_timeout_ms
                ),
                target_url: Some(target_url),
                resolved_ip: Some(last_addr.ip().to_string()),
            }));
        }
    };

    let _ = stream.set_nodelay(true);

    Ok(HboneBackendConnection {
        stream: HboneBackendStream::Left(stream),
        target_url,
        resolved_ip: Some(addr.ip().to_string()),
        next_hop: None,
        next_hop_allows_inner_reuse: true,
    })
}

/// Open the relay's backend leg as an HBONE tunnel through the destination
/// pod's NodeWaypoint (issue #7780).
///
/// The same secured transport the ServiceWaypoint L7 dispatch uses for a
/// NodeWaypoint-enrolled backend: mTLS to the NodeWaypoint's HBONE listener
/// with its SVID pinned (`NodeWaypointEndpoint::spiffe_id`), the admitted
/// `host:port` as the CONNECT authority, and the original peer asserted as the
/// HBONE source. The NodeWaypoint then applies its own relay guard and the
/// destination's AuthorizationPolicy before it relays to the pod with the
/// relay mark. Failures keep the direct dial's status and phase contract
/// (`hbone_connect_timeout` / `hbone_connect`): `504` only when the pool
/// classifies the failure as a connect timeout (the TCP dial to the
/// NodeWaypoint), `502` for everything else — including a NodeWaypoint that
/// accepts the connection and then never answers the CONNECT, which the
/// shared HBONE pool classifies as a protocol error exactly as for Ambient
/// egress. Bodies are fixed and carry no peer detail.
#[allow(clippy::too_many_arguments)]
async fn connect_backend_via_node_waypoint(
    state: &ProxyState,
    proxy: &Proxy,
    upstream_target: Option<&UpstreamTarget>,
    host: &str,
    port: u16,
    node_waypoint: &NodeWaypointEndpoint,
    asserted_source_identity: Option<&crate::identity::SpiffeId>,
    target_url: String,
) -> Result<HboneBackendConnection, HboneConnectFailure> {
    let policy_port = upstream_target
        .map(UpstreamTarget::dispatch_policy_port)
        .unwrap_or(port);
    let resolved_ip = node_waypoint_authority_ip(host).map(|ip| ip.to_string());
    // The ADMITTED generation's gateway trust gates the hop, not the live
    // SVID slot: during an accepted trust rotation or revocation the slot can
    // still hold material the accepted generation withdrew (issue #3727, the
    // same gate as raw-TCP mesh egress). A fenced generation refuses the hop
    // as the pool's own health-neutral `TrustWithdrawn`.
    let dial = if state.admits_gateway_mesh_identity() {
        state
            .hbone_pool
            .get_tunnel_via(
                proxy,
                &node_waypoint.address,
                host,
                port,
                policy_port,
                node_waypoint.hbone_port,
                Some(&node_waypoint.spiffe_id),
                None,
                None,
                asserted_source_identity,
            )
            .await
    } else {
        Err(super::hbone_pool::HbonePoolError::TrustWithdrawn)
    };
    match dial {
        Ok(tunnel) => Ok(HboneBackendConnection {
            next_hop: Some(node_waypoint.clone()),
            next_hop_allows_inner_reuse: tunnel.peer_advertises_inner_reuse(),
            stream: HboneBackendStream::Right(tunnel),
            target_url,
            resolved_ip,
        }),
        Err(err) => {
            let class = err.error_class();
            let message = record_node_waypoint_dial_failure(state, &err);
            let (status, body, phase): (StatusCode, &'static [u8], &'static str) =
                if class == retry::ErrorClass::ConnectionTimeout {
                    (
                        StatusCode::GATEWAY_TIMEOUT,
                        br#"{"error":"Backend HBONE connection timed out"}"#,
                        "hbone_connect_timeout",
                    )
                } else {
                    (
                        StatusCode::BAD_GATEWAY,
                        br#"{"error":"Backend HBONE connection failed"}"#,
                        "hbone_connect",
                    )
                };
            Err(HboneConnectFailure::Backend(HboneConnectError {
                status,
                body,
                phase,
                class,
                message,
                target_url: Some(target_url),
                resolved_ip,
            }))
        }
    }
}

/// The destination address behind a NodeWaypoint hop's CONNECT authority. An
/// IP-literal authority is that address; a declared name is resolved by the
/// NodeWaypoint, which screens the answer itself.
fn node_waypoint_authority_ip(host: &str) -> Option<IpAddr> {
    host.strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host)
        .parse::<IpAddr>()
        .ok()
        .map(|ip| ip.to_canonical())
}

/// Record a failed NodeWaypoint hop dial and describe it for the operator log.
///
/// A fixed, redaction-safe reason plus the peer's CONNECT status only (issue
/// #3927): never `Display`, which can carry the peer address, SPIFFE ID, or
/// verifier text.
fn record_node_waypoint_dial_failure(
    state: &ProxyState,
    err: &super::hbone_pool::HbonePoolError,
) -> String {
    if err.error_class() == retry::ErrorClass::PortExhaustion {
        state.overload.record_port_exhaustion();
    }
    match err.public_status() {
        Some(peer_status) => format!(
            "node waypoint {} with status {peer_status}",
            err.public_reason()
        ),
        None => format!("node waypoint {}", err.public_reason()),
    }
}

pub(super) fn effective_hbone_backend_target<'a>(
    proxy: &'a Proxy,
    upstream_target: Option<&'a UpstreamTarget>,
) -> (&'a str, u16) {
    upstream_target
        .map(|target| (target.host.as_str(), target.port))
        .unwrap_or((proxy.backend_host.as_str(), proxy.backend_port))
}

/// Process-wide count of live EXTERNAL UDP egress relay sessions (issue #3263).
///
/// One counter for the whole gateway, not one per listener or per peer: the
/// resource being bounded (open sockets + relay tasks) is process-wide, so a cap
/// applied per listener would multiply with the number of mesh listeners.
static MESH_EGRESS_UDP_ACTIVE_SESSIONS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// RAII slot released when an external UDP egress relay session ends. Held by
/// the relay task for the tunnel's lifetime, so a leaked/aborted task cannot
/// keep the slot: dropping the task drops the slot.
struct MeshEgressUdpSessionSlot;

impl Drop for MeshEgressUdpSessionSlot {
    fn drop(&mut self) {
        MESH_EGRESS_UDP_ACTIVE_SESSIONS.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Reserve one external UDP egress relay slot under `max_sessions`, or `None`
/// when the cap is already reached. The optimistic `fetch_add` + rollback keeps
/// the admission a single atomic RMW on the accept path (no lock, no scan).
fn reserve_mesh_egress_udp_session(max_sessions: usize) -> Option<MeshEgressUdpSessionSlot> {
    if !try_reserve_mesh_egress_udp_session(&MESH_EGRESS_UDP_ACTIVE_SESSIONS, max_sessions) {
        return None;
    }
    Some(MeshEgressUdpSessionSlot)
}

/// Atomic admission core kept separate so the cap and rollback behavior can be
/// tested without mutating the process-wide live-session counter.
fn try_reserve_mesh_egress_udp_session(
    active_sessions: &std::sync::atomic::AtomicU64,
    max_sessions: usize,
) -> bool {
    let previous = active_sessions.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if previous >= max_sessions as u64 {
        active_sessions.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        return false;
    }
    true
}

/// Post-plugin re-check of the ordinary transparent relay's EFFECTIVE
/// destination against the terminator-ownership guard (issue #4150).
///
/// `terminator_local_ip` is the accepted connection's own local address, the
/// only proof that an authority naming this pod really is this pod. It must be
/// the same transport fact the synthesis-time guard used — passing `None` here
/// would silently drop the own-pod arm and refuse every legitimate Sidecar /
/// Ambient relay.
pub(super) fn inbound_hbone_relay_effective_destination_decision(
    proxy: &Proxy,
    upstream_target: Option<&UpstreamTarget>,
    mesh: Option<&crate::modes::mesh::config::MeshConfig>,
    terminator_local_ip: Option<std::net::IpAddr>,
) -> Result<(), crate::modes::mesh::config::InboundRelayDenial> {
    let (app_host, app_port) = effective_hbone_backend_target(proxy, upstream_target);
    inbound_hbone_stream_relay_destination_decision(app_host, app_port, mesh, terminator_local_ip)
}

/// Drop loopback DNS answers for the ordinary transparent inbound relay when
/// the current [`RequestEpoch`] mesh snapshot does not grant the Sidecar
/// own-namespace privilege.
///
/// Authority matching admits a declared hostname without resolving it. The
/// production backend egress policy also permits loopback, so this screen is
/// the boundary that keeps Ambient / waypoint / gateway terminators from
/// dialing `127.0.0.0/8`, `::1`, or mapped IPv4 loopback after DNS. Mixed
/// answers keep only non-loopback candidates. Sidecar ordinary relay, Sidecar
/// `ingress[]` remaps (`MESH_INGRESS_HBONE_RELAY_PROXY_ID`), unrelated HBONE
/// backends, and the EgressGateway external-UDP path (caller skips this) are
/// not screened here.
fn screen_ordinary_inbound_hbone_relay_dns_candidates(
    proxy: &Proxy,
    mesh: Option<&MeshConfig>,
    candidates: crate::dns::ResolvedAddresses,
) -> Result<crate::dns::ResolvedAddresses, crate::modes::mesh::config::InboundRelayDenial> {
    if proxy.id != MESH_INBOUND_HBONE_RELAY_PROXY_ID {
        return Ok(candidates);
    }
    let Some(mesh) = mesh else {
        return Err(crate::modes::mesh::config::InboundRelayDenial::NoSlice);
    };
    match mesh.screen_inbound_relay_resolved_ips(candidates.iter()) {
        Ok(None) => Ok(candidates),
        Ok(Some(retained)) => Ok(crate::dns::ResolvedAddresses::from_dial_order(retained)),
        Err(denial) => Err(denial),
    }
}

/// Post-plugin re-check for a Sidecar `ingress[]` CONNECT remap (issue #3260).
///
/// The remapped relay is NOT covered by
/// [`inbound_hbone_relay_effective_destination_decision`]: its destination is the
/// listener's `defaultEndpoint`, which need not be a declared workload port at
/// all (that is the whole point of `defaultEndpoint`). Instead the effective
/// destination must still be EXACTLY the mapping the declared listener resolves
/// to in the live slice. A `mesh_route_dispatch` route override, an upstream
/// selection, a mutated backend, or a listener withdrawn between synthesis and
/// dial therefore all fail closed here, before the dial — this is strictly
/// narrower than the ordinary open-relay guard, never a widening of it.
///
/// `listener_authz_port` is the DECLARED listener port stamped at synthesis. Its
/// absence means the stamp was lost, which is itself a refusal: without it there
/// is no mapping to re-check and `mesh_authz` could not have authorized on the
/// listener port either.
pub(super) fn inbound_ingress_relay_effective_destination_allowed(
    proxy: &Proxy,
    upstream_target: Option<&UpstreamTarget>,
    mesh: Option<&crate::modes::mesh::config::MeshConfig>,
    listener_authz_port: Option<u16>,
) -> bool {
    let (Some(mesh), Some(listener_port)) = (mesh, listener_authz_port) else {
        return false;
    };
    let (app_host, app_port) = effective_hbone_backend_target(proxy, upstream_target);
    mesh.sidecar_ingress_connect_relay_endpoint_matches(listener_port, app_host, app_port)
}

/// What the request path resolved the admitting plugin view with, plus the
/// admission fence's sweep counter as captured BEFORE that resolution (issue
/// #5042 step 1).
///
/// The authorize chain is protocol-scoped. The request path refuses an HBONE
/// CONNECT declaring a gRPC or gRPC-Web content type, so the view is plain HTTP
/// in practice, but a sweep must re-resolve the SAME view the request path
/// recorded rather than assume plain HTTP. The counter is what turns a publication that raced this admission into a fresh
/// sweep; see [`super::hbone_admission_fence::HboneAdmissionFence::admit`].
#[derive(Debug, Clone, Copy)]
pub(super) struct HboneAdmissionView {
    pub(super) request_protocol: crate::plugins::ProxyProtocol,
    pub(super) grpc_web_request: bool,
    pub(super) sweep_epoch: u64,
}

/// Whether a plugin chain permits the source to keep the application connection
/// inside an HBONE tunnel and carry later operations over it (issue #5583).
///
/// ONE fold, with TWO callers, deliberately:
///
/// 1. the CONNECT path folds the protocol-scoped slice the dispatcher resolved
///    for THIS CONNECT (`PluginCacheRequestView::plugins()` for the request's
///    own protocol / gRPC-Web view), which is what actually decided it. That
///    happens once, before `admit()`, and the result is recorded on the
///    admission snapshot as `advertised_inner_reuse`; the response reads that
///    field back rather than re-folding, so the header the source receives and
///    the obligation the fence takes on are the same value.
///    `HboneReuseContext` records this CONNECT's listener direction and port.
/// 2. every fence sweep folds the same view key, re-resolved from whatever
///    generation is then current (route overrides never move a request's
///    `namespace|id`, so the key is stable), for every tunnel whose snapshot
///    recorded the advertisement, using the SAME recorded listener facts.
///    A chain that has stopped permitting reuse revokes those tunnels
///    ([`crate::proxy::hbone_admission_fence::HboneRevocationReason::ReuseWithdrawn`]),
///    which is what restores per-operation admission: the source's next
///    operation performs a fresh CONNECT under the new chain.
///
/// The second caller is why the first is not sufficient on its own. The sweep's
/// authorize re-evaluation consults only `authorize_plugins()` that opt into
/// `reevaluates_live_admission()`, so a plugin ADDED after admission — a
/// `rate_limiting` row, a `CUSTOM`-delegating `mesh_authz` generation — would
/// otherwise never see the operations the tunnel keeps carrying.
///
/// Fail-closed and allocation-free: one boolean fold over a short slice, with
/// an empty chain — nothing decided anything — reusable. No plugin hook runs, so
/// a sweep calling it charges nothing and asks no external service.
pub(super) fn admitting_chain_allows_inner_reuse(
    plugins: &[Arc<dyn Plugin>],
    admission: &HboneReuseContext,
) -> bool {
    plugins
        .iter()
        .all(|plugin| plugin.allows_hbone_inner_reuse_for(admission))
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_hbone_request(
    state: &ProxyState,
    proxy: &Arc<Proxy>,
    epoch: &RequestEpoch,
    ctx: &mut RequestContext,
    is_tls: bool,
    mesh_inbound_pre_handshake_app_port: Option<u16>,
    client_request_body: ClientRequestBody,
    plugins: &[Arc<dyn Plugin>],
    start_time: Instant,
    method: &str,
    plugin_execution_ns: u64,
    admission_view: HboneAdmissionView,
) -> Response<ProxyBody> {
    // Apply route overrides set by `before_proxy` plugins (e.g.,
    // `mesh_route_dispatch` from a VirtualService header/method match). The
    // dispatcher in `proxy/mod.rs` runs the standard `before_proxy` chain on
    // the outer CONNECT request before branching here, so the HBONE path
    // honors the same per-rule routing / timeout / retry overrides as
    // H1/H2/H3 dispatch. The Arc is cloned only when an override actually
    // changes the effective destination — otherwise this is a no-op.
    let proxy_arc = ctx
        .apply_route_overrides_with_upstreams(Arc::clone(proxy), epoch.load_balancer.upstreams());
    let proxy: &Arc<Proxy> = &proxy_arc;
    ctx.matched_proxy = Some(Arc::clone(proxy));
    ctx.proxy_lifecycle_generation = epoch
        .plugin_cache
        .proxy_lifecycle_generation(&proxy.namespace, &proxy.id);

    // HBONE relay trust boundary. The relay byte-copies this CONNECT stream
    // straight to the backend as a transparent TCP tunnel, so it must only
    // accept HBONE peers that the mTLS/HBONE listener authenticated. The
    // inbound mesh listener publishes the trust-domain-verified peer identity
    // into `ctx.peer_spiffe_id` (via the `spiffe_identity` plugin during
    // `on_request_received`, or the node-waypoint identity path) before this
    // branch runs, so a present `peer_spiffe_id` is exactly "a verified mesh
    // peer terminated mTLS on this listener". A bare (marker-less) CONNECT
    // with no authenticated peer — and equally a CONNECT that merely asserts
    // an `x-*-protocol: hbone` marker without a verified peer — is not a valid
    // HBONE tunnel; reject it here, before dialing or circuit-breaking any
    // backend, rather than silently relaying it. Tier 2b already verifies the
    // peer's trust domain at TLS time; this gate ensures the relay never opens
    // a tunnel for an unauthenticated peer.
    if ctx.peer_spiffe_id.is_none() {
        return reject_unauthenticated_peer_connect(
            state,
            &proxy.id,
            ctx,
            plugins,
            false,
            start_time,
            plugin_execution_ns,
        )
        .await;
    }

    // Credential admission (issues #5568 and #5574). The peer's retained chain
    // is re-verified HERE, against the anchors the inbound admission trust has
    // in force right now — not against the verdict this connection's mTLS
    // handshake reached, which may predate any number of trust or revocation
    // changes: an established inbound HBONE session is never re-handshaked and
    // many CONNECTs multiplex over it. Without this, the replacement CONNECT a
    // peer opens immediately after a `peer_trust` or `peer_revoked` revocation
    // would be admitted and then recorded as verified against the very revision
    // that had just refused it. Those anchors carry the enforced CRL records
    // (issue #5574), so one certificate path validation answers both halves;
    // they were compiled once when that revision was published, and this runs
    // before any upstream is selected, dialled, or circuit-breaker-charged —
    // the same terminal and accounting the peer-identity gate above uses.
    // Bound before the match so the immutable borrow of `ctx` is finished
    // before the refusal arm stamps its deny reason on it.
    let credential_admission =
        HbonePeerCredential::from_admitted_connect(ctx, &state.hbone_admission_fence);
    let peer_credential = match credential_admission {
        HboneConnectCredential::Admit(credential) => credential,
        HboneConnectCredential::Refuse(refusal) => {
            let deny_reason = refusal.connect_reason();
            let deny_policy = deny_reason.to_string();
            warn!(
                proxy_id = %proxy.id,
                reason = deny_reason,
                "Rejected HBONE CONNECT whose peer chain no longer survives the inbound \
                 admission trust in force"
            );
            ctx.metadata
                .insert("mesh_authz.deny_policy".to_string(), deny_policy);
            crate::modes::mesh::node_waypoint_observability::record_hbone_handshake(
                crate::modes::mesh::node_waypoint_observability::NodeWaypointHboneHandshakePhase::InboundConnect,
                false,
            );
            // Byte-identical to the unauthenticated-peer body: the refusal must
            // not tell a peer whether its identity, its trust anchor, or its
            // revocation status was the problem. The distinction is an OPERATOR
            // fact and stays on the gateway's own log and reason surfaces.
            let reject = finalize_reject_response_with_after_proxy_hooks(
                plugins,
                ctx,
                StatusCode::FORBIDDEN,
                Bytes::from_static(
                    br#"{"error":"HBONE tunnel requires an authenticated mesh peer"}"#,
                ),
                HashMap::new(),
                false,
            )
            .await;
            log_rejected_request(
                plugins,
                ctx,
                reject.http_status.as_u16(),
                start_time,
                deny_reason,
                plugin_execution_ns,
            )
            .await;
            record_request(state, reject.http_status.as_u16());
            return build_response_from_normalized_reject(reject);
        }
    };

    let selection = backend_dispatch::select_upstream_target(
        proxy,
        state,
        epoch,
        &ctx.client_ip,
        &ctx.headers,
        ctx.orig_dst,
    );
    let upstream_target = selection.target;
    let upstream_balancer = selection.balancer;

    if let Some(mismatch) = super::mesh_inbound_peer_auth_transport_mismatch(
        state,
        ctx.mesh_direction,
        mesh_inbound_pre_handshake_app_port,
        proxy,
        upstream_target.as_deref(),
        is_tls,
        ctx.tls_client_cert_der.is_some(),
    ) {
        crate::modes::mesh::node_waypoint_observability::record_hbone_handshake(
            crate::modes::mesh::node_waypoint_observability::NodeWaypointHboneHandshakePhase::InboundConnect,
            false,
        );
        return super::reject_mesh_inbound_peer_auth_transport_mismatch(
            state,
            plugins,
            ctx,
            proxy,
            mismatch,
            is_tls,
            false,
            None,
            start_time,
            plugin_execution_ns,
            "hbone_peer_auth_transport_mismatch",
            None,
        )
        .await;
    }

    // `Some(reason)` denies. The ordinary relay reports WHY through the
    // ownership guard's typed denial; the Sidecar ingress remap has its own
    // exact-mapping check with a single failure mode.
    let relay_destination_denial = if proxy.id == MESH_INBOUND_HBONE_RELAY_PROXY_ID {
        let decision = inbound_hbone_relay_effective_destination_decision(
            proxy,
            upstream_target.as_deref(),
            epoch.config.mesh.as_deref(),
            ctx.mesh_inbound_terminator_ip,
        );
        match decision {
            Ok(()) => None,
            Err(reason) => Some(reason.as_str()),
        }
    } else if proxy.id == MESH_INGRESS_HBONE_RELAY_PROXY_ID {
        let ingress_mapping_intact = inbound_ingress_relay_effective_destination_allowed(
            proxy,
            upstream_target.as_deref(),
            epoch.config.mesh.as_deref(),
            ctx.mesh_inbound_listener_authz_port,
        );
        (!ingress_mapping_intact).then_some("ingress_endpoint_mapping_mismatch")
    } else {
        None
    };
    if let Some(denial) = relay_destination_denial {
        let (app_host, app_port) =
            effective_hbone_backend_target(proxy, upstream_target.as_deref());
        warn!(
            proxy_id = %proxy.id,
            app_host,
            app_port,
            denial,
            terminator_local_ip = ?ctx.mesh_inbound_terminator_ip,
            listener_authz_port = ?ctx.mesh_inbound_listener_authz_port,
            "Rejected inbound CONNECT whose effective destination is not one this proxy \
             terminates for (own pod / NodeWaypoint-enrolled / ServiceWaypoint-bound, or — \
             for a Sidecar ingress[] remap — the exact declared listener → defaultEndpoint \
             mapping), or is a Sidecar HTTP application port that must be reached as HTTP"
        );
        // `no_mesh_slice` is a readiness condition (503), not a denial; every
        // other reason is the documented 403 (issue #5763).
        let destination = relay_denied_destination(app_host, app_port);
        let terminal = record_inbound_relay_refusal(ctx, denial, Some(destination), false);
        crate::modes::mesh::node_waypoint_observability::record_hbone_handshake(
            crate::modes::mesh::node_waypoint_observability::NodeWaypointHboneHandshakePhase::InboundConnect,
            false,
        );
        let reject = finalize_reject_response_with_after_proxy_hooks(
            plugins,
            ctx,
            terminal.status,
            Bytes::from_static(terminal.body),
            HashMap::new(),
            false,
        )
        .await;
        log_rejected_request(
            plugins,
            ctx,
            reject.http_status.as_u16(),
            start_time,
            terminal.deny_policy,
            plugin_execution_ns,
        )
        .await;
        record_request(state, reject.http_status.as_u16());
        return build_response_from_normalized_reject(reject);
    }

    // CONNECT admission succeeded past peer-identity and open-relay guards.
    // Circuit-breaker / upgrade failures after this are not handshake failures.
    crate::modes::mesh::node_waypoint_observability::record_hbone_handshake(
        crate::modes::mesh::node_waypoint_observability::NodeWaypointHboneHandshakePhase::InboundConnect,
        true,
    );

    // A proxy bound to an upstream dials only that upstream's targets, on this
    // path as on every other one: with nothing to select there is nothing to
    // dial, and nothing to charge the breaker or passive health with.
    if proxy.upstream_id.is_some() && upstream_target.is_none() {
        return reject_connect_without_upstream_target(
            state,
            plugins,
            ctx,
            start_time,
            plugin_execution_ns,
        )
        .await;
    }

    // HBONE records the circuit-breaker outcome at header time (its `StreamingH2`
    // responses are excluded from the deferred-dispatch path, #1649); the
    // admission's probe ticket binds every settlement to its cycle (#6177, CB-1).
    let (cb_target_key, cb_admitted, cb_probe_ticket, _cb_admission_generation) =
        match backend_dispatch::check_circuit_breaker(proxy, state, upstream_target.as_deref()) {
            Ok(result) => result,
            Err(()) => {
                let mut reject = finalize_reject_response_with_after_proxy_hooks(
                    plugins,
                    ctx,
                    StatusCode::SERVICE_UNAVAILABLE,
                    Bytes::from_static(
                        br#"{"error":"Service temporarily unavailable (circuit breaker open)"}"#,
                    ),
                    crate::proxy::circuit_breaker_open_reject_headers(),
                    false,
                )
                .await;
                crate::proxy::restore_authoritative_gateway_error_header(
                    &mut reject.headers,
                    crate::proxy::X_GATEWAY_ERROR_CIRCUIT_BREAKER_OPEN,
                );
                log_rejected_request(
                    plugins,
                    ctx,
                    reject.http_status.as_u16(),
                    start_time,
                    "hbone_circuit_breaker_open",
                    plugin_execution_ns,
                )
                .await;
                record_request(state, reject.http_status.as_u16());
                return build_response_from_normalized_reject(reject);
            }
        };
    // GHSA-4cq4-3f3f-mq76: own the admitted HALF_OPEN probe slot with an RAII
    // guard. Between here and the connect outcome below the relay awaits the
    // client's upgrade handle and the backend dial, and a peer that vanishes in
    // that window drops this future without running either settle site. Dropping
    // the guard releases the slot NEUTRALLY instead of wedging the breaker.
    let cb_probe = crate::proxy::HalfOpenProbeGuard::new(cb_admitted.as_ref(), cb_probe_ticket);

    let (hbone_on_upgrade, connect_authority) = match client_request_body {
        ClientRequestBody::Streaming(request) => {
            let (mut parts, _body) = (*request).into_parts();
            let connect_authority = parts.uri.authority().and_then(|authority| {
                authority
                    .port_u16()
                    .map(|port| (authority.host().to_string(), port))
            });
            match parts.extensions.remove::<OnUpgrade>() {
                Some(on_upgrade) => (on_upgrade, connect_authority),
                None => {
                    error!(
                        proxy_id = %proxy.id,
                        "HBONE CONNECT request reached relay without an upgrade handle"
                    );
                    let reject = finalize_reject_response_with_after_proxy_hooks(
                        plugins,
                        ctx,
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Bytes::from_static(br#"{"error":"HBONE upgrade handle missing"}"#),
                        HashMap::new(),
                        false,
                    )
                    .await;
                    log_rejected_request(
                        plugins,
                        ctx,
                        reject.http_status.as_u16(),
                        start_time,
                        "hbone_upgrade_missing",
                        plugin_execution_ns,
                    )
                    .await;
                    record_request(state, reject.http_status.as_u16());
                    return build_response_from_normalized_reject(reject);
                }
            }
        }
        ClientRequestBody::Buffered(_) => {
            error!(
                proxy_id = %proxy.id,
                "HBONE CONNECT request was buffered before relay"
            );
            let reject = finalize_reject_response_with_after_proxy_hooks(
                plugins,
                ctx,
                StatusCode::INTERNAL_SERVER_ERROR,
                Bytes::from_static(br#"{"error":"HBONE request buffering invariant violated"}"#),
                HashMap::new(),
                false,
            )
            .await;
            log_rejected_request(
                plugins,
                ctx,
                reject.http_status.as_u16(),
                start_time,
                "hbone_request_buffered",
                plugin_execution_ns,
            )
            .await;
            record_request(state, reject.http_status.as_u16());
            return build_response_from_normalized_reject(reject);
        }
    };

    let backend_start = Instant::now();
    let backend = match connect_backend(
        state,
        proxy,
        upstream_target.as_deref(),
        epoch.config.mesh.as_deref(),
        ctx.mesh_source_principal(),
    )
    .await
    {
        Ok(backend) => backend,
        Err(failure) => {
            let (status, body, phase, class, policy_refusal) = match failure {
                HboneConnectFailure::RelayDenied(denial) => {
                    let (app_host, app_port) =
                        effective_hbone_backend_target(proxy, upstream_target.as_deref());
                    warn!(
                        proxy_id = %proxy.id,
                        app_host,
                        app_port,
                        denial,
                        terminator_local_ip = ?ctx.mesh_inbound_terminator_ip,
                        "Refused inbound CONNECT after screening its resolved destination; \
                         denial names why"
                    );
                    // The ONE terminal for this refusal (403 denial, or 503
                    // before the first mesh slice).
                    let destination = relay_denied_destination(app_host, app_port);
                    let terminal =
                        record_inbound_relay_refusal(ctx, denial, Some(destination), false);
                    (
                        terminal.status,
                        terminal.body,
                        terminal.deny_policy,
                        retry::ErrorClass::DispatchPolicyRejected,
                        true,
                    )
                }
                HboneConnectFailure::Backend(err) => {
                    error!(
                        proxy_id = %proxy.id,
                        backend_target = ?err.target_url,
                        backend_resolved_ip = ?err.resolved_ip,
                        error_kind = retry::error_class_log_kind(err.class),
                        error_class = %err.class,
                        error = %err.message,
                        "HBONE backend connection failed"
                    );
                    (err.status, err.body, err.phase, err.class, false)
                }
            };
            if let Some(cb) = cb_probe.current_breaker(
                &state.circuit_breaker_cache,
                &proxy.namespace,
                &proxy.id,
                cb_target_key.as_deref(),
            ) {
                settle_hbone_backend_connect_circuit_breaker_outcome(
                    &cb,
                    status,
                    policy_refusal,
                    cb_probe.take_slot(),
                );
            }
            // Passive health / DestinationRule `outlierDetection` sees the
            // backend connect failure, symmetric with the success report below
            // (issue #7183). A relay-destination refusal never dialed, and a
            // gateway-side class says nothing about the target.
            if !policy_refusal && !backend_dispatch::client_side_no_backend_signal(Some(class)) {
                report_hbone_backend_connect_to_passive_health(
                    state,
                    epoch,
                    proxy,
                    upstream_target.as_deref(),
                    status,
                    true,
                );
            }
            ctx.metadata
                .insert("error_class".to_string(), class.to_string());
            let reject = finalize_reject_response_with_after_proxy_hooks(
                plugins,
                ctx,
                status,
                Bytes::from_static(body),
                HashMap::new(),
                false,
            )
            .await;
            log_rejected_request(
                plugins,
                ctx,
                reject.http_status.as_u16(),
                start_time,
                phase,
                plugin_execution_ns,
            )
            .await;
            record_request(state, reject.http_status.as_u16());
            return build_response_from_normalized_reject(reject);
        }
    };
    let backend_elapsed = backend_start.elapsed();

    if let Some(cb) = cb_probe.current_breaker(
        &state.circuit_breaker_cache,
        &proxy.namespace,
        &proxy.id,
        cb_target_key.as_deref(),
    ) {
        cb.settle(
            cb_probe.take_slot(),
            crate::circuit_breaker::BreakerOutcome::Success,
        );
    }
    report_hbone_backend_connect_to_passive_health(
        state,
        epoch,
        proxy,
        upstream_target.as_deref(),
        StatusCode::OK,
        false,
    );

    let backend_target = backend.target_url.clone();
    let backend_resolved_ip = backend.resolved_ip.clone();
    let bytes_sent_observed = Arc::clone(&ctx.bytes_sent_observed);
    let relay_plugins: Vec<Arc<dyn Plugin>> = plugins.to_vec();
    // Fold the ADMITTING chain's reuse classification BEFORE the tunnel is
    // registered (issue #5583), because the snapshot carries it and a sweep may
    // judge this tunnel the instant `admit()` returns. This is the ONLY
    // evaluation of the fold on this path: the CONNECT response reads the
    // recorded value back rather than re-folding, so the header the source
    // receives and the obligation the fence takes on cannot disagree.
    let reuse_context = HboneReuseContext::from(&*ctx);
    let chain_allows_inner_reuse = admitting_chain_allows_inner_reuse(plugins, &reuse_context);
    // A NodeWaypoint hop (issue #7780) that withheld reuse keeps the whole
    // path per-operation: its own admission must see every inner operation.
    // Recorded with the fold, so a withheld grant is never advertised and the
    // fence never takes on an obligation for it.
    let chain_allows_inner_reuse = chain_allows_inner_reuse && backend.next_hop_allows_inner_reuse;
    // Register the admitted tunnel with the receiver-side admission fence
    // (issue #5042 step 1). The snapshot is what the gates above judged; a
    // later policy generation that would refuse this CONNECT revokes the
    // tunnel through `bidirectional_copy_for_fenced_relay`.
    let tunnel = state.hbone_admission_fence.admit(HboneAdmissionSnapshot {
        ctx: ctx.clone(),
        proxy: Arc::clone(proxy),
        upstream_target: upstream_target.clone(),
        is_tls,
        has_verified_peer_certificate: ctx.tls_client_cert_der.is_some(),
        mesh_inbound_pre_handshake_app_port,
        destination_gate: if proxy.id == MESH_INBOUND_HBONE_RELAY_PROXY_ID {
            HboneRelayDestinationGate::InboundRelay
        } else if proxy.id == MESH_INGRESS_HBONE_RELAY_PROXY_ID {
            HboneRelayDestinationGate::IngressRelay
        } else {
            HboneRelayDestinationGate::Configured
        },
        connect_authority,
        // The address `connect_backend` actually dialled, so a sweep can
        // re-apply its post-DNS loopback screen.
        resolved_ip: backend_resolved_ip
            .as_deref()
            .and_then(|ip| ip.parse::<std::net::IpAddr>().ok()),
        relay_next_hop: backend.next_hop,
        proxy_lifecycle_generation: ctx.proxy_lifecycle_generation,
        request_protocol: admission_view.request_protocol,
        grpc_web_request: admission_view.grpc_web_request,
        admission_sweep_epoch: admission_view.sweep_epoch,
        // Credential dimension (issue #5568), decided by the trust gate above:
        // the retained chain was re-verified against the INBOUND ADMISSION
        // TRUST in force — the anchors this peer's next handshake would face —
        // never against the request epoch's separately-built bundles, and never
        // against a handshake verdict that may predate the current trust. The
        // snapshot's `admitted_trust_revision` is therefore a revision this
        // CONNECT actually verified under, which is what the sweep's skip key
        // is allowed to be seeded from.
        peer_credential,
        // Reuse dimension (issue #5583). Recording it is what obliges every
        // later sweep to re-fold the CURRENT chain for this tunnel and revoke
        // it `reuse_withdrawn` when the chain stops permitting reuse — the
        // source elides the CONNECTs a newly attached per-operation plugin
        // would otherwise have decided, so the eligibility itself has to be
        // re-decided for the tunnel's whole life, not only at admission.
        advertised_inner_reuse: chain_allows_inner_reuse,
        reuse_context,
    });
    // Advertise the receiver-side admission fence on the CONNECT `200` (issue
    // #5042 step 2) only when BOTH halves hold.
    //
    // The fence must really hold this tunnel: source-side reuse of the
    // application connection inside it is admissible only because a later
    // policy or credential generation can still reach the tunnel and cut it.
    // Read BEFORE the relay task takes ownership of the handle, and never
    // assumed from `admit()` having returned — see
    // `AdmittedHboneTunnel::fence_in_force`.
    //
    // And every plugin that ADMITTED this CONNECT must classify its own
    // verdict as connection-reusable (issue #5583). The fence re-issues the
    // local authorize verdict and the peer credential, and nothing else: a
    // rate limit that charged one CONNECT, an external CUSTOM authorization
    // verdict no sweep re-consults, or a bearer credential whose lifetime the
    // fence does not track would each be spent once and then honoured for an
    // unbounded number of later operations. One `false` anywhere in the chain
    // costs one CONNECT per operation, exactly as before reuse existed.
    //
    // Read back out of the SNAPSHOT, never re-folded: what the source is told
    // and what the fence undertook to keep re-deciding must be the same value.
    // `fence_in_force()` is the half that could not be recorded — it cannot be
    // evaluated before registration — and it needs no recording, because a
    // tunnel the fence does not hold is absent from the registry and therefore
    // out of every sweep's reach anyway.
    let advertise_tunnel_reuse =
        tunnel.fence_in_force() && tunnel.snapshot().advertised_inner_reuse;
    let relay_proxy = proxy.clone();
    let relay_method = method.to_string();
    let relay_backend_target = backend_target.clone();
    let relay_backend_resolved_ip = backend_resolved_ip.clone();
    let relay_start_time = start_time;
    let relay_backend_start = backend_start;
    let relay_backend_connect_ms = backend_elapsed.as_secs_f64() * 1000.0;
    let relay_plugin_execution_ns = plugin_execution_ns;
    let adaptive_buffer = Arc::clone(&state.adaptive_buffer);
    let relay_buffer_size = adaptive_buffer.get_buffer_size(&proxy.namespace, &proxy.id);
    let relay_idle_timeout = proxy_idle_timeout_for_policy_port(
        proxy,
        &state.env_config,
        upstream_target
            .as_deref()
            .map(UpstreamTarget::dispatch_policy_port),
    );
    let relay_half_close_cap = proxy_half_close_cap(&state.env_config);
    let relay_read_timeout = backend_read_timeout(proxy);
    let relay_write_timeout = backend_write_timeout(proxy);
    let lb_guard =
        LoadBalancerConnectionGuard::new(upstream_target.as_deref(), upstream_balancer.as_deref());
    let backend_stream = backend.stream;
    tokio::spawn(async move {
        let _lb_guard = lb_guard;
        // The admission snapshot doubles as the relay's summary context; the
        // tunnel stays registered (sweepable) until this task drops it.
        let relay_ctx = &tunnel.snapshot().ctx;
        match hbone_on_upgrade.await {
            Ok(upgraded) => {
                // Lent to the relay so a failed relay can still reset the
                // CONNECT stream once the copy is over (issue #5781).
                let mut client_stream = TokioIo::new(upgraded);
                let result = tcp_proxy::bidirectional_copy_for_fenced_relay(
                    &mut client_stream,
                    backend_stream,
                    relay_idle_timeout,
                    relay_half_close_cap,
                    relay_read_timeout,
                    relay_write_timeout,
                    relay_buffer_size,
                    Some(tcp_proxy::RelayRevocation::new(
                        tunnel.revocation_token(),
                        HBONE_ADMISSION_REVOKED_MESSAGE,
                    )),
                )
                .await;
                // The relay is over: deregister before the transaction summary
                // and the operator logging chain (an unbounded await over
                // logging plugins) so a sweep in that window neither re-judges
                // nor counts a tunnel that is no longer carrying bytes.
                tunnel.retire();
                bytes_sent_observed.fetch_add(result.bytes_client_to_backend, Ordering::Release);
                adaptive_buffer.record_connection(
                    &relay_proxy.namespace,
                    &relay_proxy.id,
                    result
                        .bytes_client_to_backend
                        .saturating_add(result.bytes_backend_to_client),
                );
                // Classify from the failure the relay actually recorded, not
                // from a flag a sweep could flip inside this window: a genuine
                // backend reset racing a revocation must still count as a relay
                // failure, and a revocation must never count as one.
                let revoked_by_fence =
                    result
                        .first_failure
                        .as_ref()
                        .is_some_and(|(_, _, _, message)| {
                            message.as_str() == HBONE_ADMISSION_REVOKED_MESSAGE
                        });
                end_hbone_connect_stream(
                    client_stream,
                    hbone_relay_failure_resets_stream(result.first_failure.as_ref()),
                );
                if let Some((direction, class, side, message)) = result.first_failure.as_ref() {
                    if revoked_by_fence {
                        // Policy termination, already counted by the fence
                        // sweep; not a transport relay failure.
                        info!(
                            proxy_id = %relay_proxy.id,
                            reason = tunnel
                                .revoked_reason()
                                .map(HboneRevocationReason::as_str)
                                .unwrap_or("unknown"),
                            bytes_client_to_backend = result.bytes_client_to_backend,
                            bytes_backend_to_client = result.bytes_backend_to_client,
                            "HBONE tunnel closed: admission revoked"
                        );
                    } else {
                        crate::plugins::prometheus_metrics::global_registry()
                            .record_hbone_relay_failure(&relay_proxy.id, *direction, *class);
                        warn!(
                            proxy_id = %relay_proxy.id,
                            direction = ?direction,
                            io_side = ?side,
                            error_kind = retry::error_class_log_kind(*class),
                            error_class = %class,
                            error = %message,
                            "HBONE tunnel relay failed"
                        );
                    }
                }
                let (body_completed, client_disconnected, body_error_class) = if revoked_by_fence {
                    // Neither endpoint disconnected: the fence cut the tunnel.
                    (
                        false,
                        false,
                        result.first_failure.as_ref().map(|(_, class, _, _)| *class),
                    )
                } else {
                    hbone_relay_body_outcome(result.first_failure.as_ref())
                };
                let summary = build_hbone_relay_summary(
                    &relay_proxy,
                    relay_ctx,
                    &relay_method,
                    relay_backend_target,
                    relay_backend_resolved_ip,
                    relay_start_time,
                    relay_backend_start,
                    relay_backend_connect_ms,
                    relay_plugin_execution_ns,
                    result.bytes_client_to_backend,
                    result.bytes_backend_to_client,
                    body_completed,
                    client_disconnected,
                    body_error_class,
                );
                // Release the LB connection guard before the (potentially slow)
                // log/mirror await so the upstream's active-connection counter
                // reflects the closed tunnel rather than skewing
                // least-connections target selection during log hooks.
                drop(_lb_guard);
                // log_with_mirror runs unconditionally so runtime transaction
                // metrics are always recorded regardless of whether logging
                // plugins are configured (empty-plugin loop is a no-op).
                crate::plugins::log_with_mirror(&relay_plugins, &summary, relay_ctx).await;
            }
            Err(err) => {
                // The tunnel was registered before the upgrade handshake, so a
                // peer that vanishes here would otherwise leave a sweepable
                // entry with no relay behind it.
                tunnel.retire();
                let error_class = retry::classify_boxed_error(&err);
                warn!(
                    proxy_id = %relay_proxy.id,
                    error = %err,
                    "HBONE client upgrade failed"
                );
                // Derive client_disconnected from the error class rather than
                // assuming client fault: an OnUpgrade error can be a local/
                // hyper-side failure (e.g. idle timeout fires before the upgrade
                // completes, which maps to IdleTimeout, not RecvError).
                let client_disconnected = matches!(
                    tcp_proxy::disconnect_cause_for_failure(
                        Direction::ClientToBackend,
                        &error_class,
                        Some(tcp_proxy::StreamIoSide::Read),
                    ),
                    DisconnectCause::RecvError
                );
                let summary = build_hbone_relay_summary(
                    &relay_proxy,
                    relay_ctx,
                    &relay_method,
                    relay_backend_target,
                    relay_backend_resolved_ip,
                    relay_start_time,
                    relay_backend_start,
                    relay_backend_connect_ms,
                    relay_plugin_execution_ns,
                    0,
                    0,
                    false,
                    client_disconnected,
                    Some(error_class),
                );
                // log_with_mirror runs unconditionally so runtime transaction
                // metrics are always recorded regardless of whether logging
                // plugins are configured (empty-plugin loop is a no-op).
                crate::plugins::log_with_mirror(&relay_plugins, &summary, relay_ctx).await;
            }
        }
    });

    record_request(state, StatusCode::OK.as_u16());

    let mut response = Response::builder().status(StatusCode::OK);
    if advertise_tunnel_reuse {
        response = response.header(
            crate::modes::mesh::hbone::TUNNEL_REUSE_HEADER,
            crate::modes::mesh::hbone::TUNNEL_REUSE_FENCED,
        );
    }
    response.body(ProxyBody::empty()).unwrap_or_else(|err| {
        error!(error = %err, "Failed to build HBONE CONNECT response");
        build_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            r#"{"error":"Internal server error"}"#,
        )
    })
}

/// Destination-side handler for a datagram-over-HBONE CONNECT (F3 §3.3 Stage 4).
///
/// The source gateway opened a `udp`-marked CONNECT whose `:authority` is the
/// destination workload's UDP app `host:port`. This handler:
/// 1. requires an authenticated mesh peer (same trust boundary as the byte-stream
///    relay — a marker alone never authorizes a tunnel);
/// 2. opens a LOCAL `UdpSocket` connected to the CONNECT authority (the open-relay
///    guard already bounded the authority to a loopback / slice-known workload
///    addr+port when the synthesized relay proxy was built), or, for a
///    NodeWaypoint-enrolled pod behind a ServiceWaypoint, a `udp`-marked CONNECT
///    to that pod's NodeWaypoint (issue #8087), whose own copy of this handler
///    opens the socket;
/// 3. on upgrade, relays both ways: tunnel → unframe → `socket.send` (datagram to
///    the local app) and `socket.recv` → frame → tunnel (reply back), or the
///    framed bytes unchanged between the two tunnels.
///
/// Unlike the byte-stream relay there is NO TCP backend connect, circuit breaker,
/// or load balancer — the destination is a single UDP peer. Backend dial failure
/// fails closed with a 502 (504 for a connect timeout) before the 200 CONNECT
/// response, and a failed NodeWaypoint hop never falls back to a direct dial.
#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_hbone_udp_request(
    state: &ProxyState,
    proxy: &Arc<Proxy>,
    epoch: &RequestEpoch,
    ctx: &mut RequestContext,
    is_tls: bool,
    mesh_inbound_pre_handshake_app_port: Option<u16>,
    client_request_body: ClientRequestBody,
    plugins: &[Arc<dyn Plugin>],
    start_time: Instant,
    method: &str,
    plugin_execution_ns: u64,
    admission_view: HboneAdmissionView,
) -> Response<ProxyBody> {
    let proxy_arc = ctx
        .apply_route_overrides_with_upstreams(Arc::clone(proxy), epoch.load_balancer.upstreams());
    let proxy: &Arc<Proxy> = &proxy_arc;
    ctx.matched_proxy = Some(Arc::clone(proxy));
    ctx.proxy_lifecycle_generation = epoch
        .plugin_cache
        .proxy_lifecycle_generation(&proxy.namespace, &proxy.id);

    // Same trust boundary as the byte-stream relay: only an authenticated,
    // trust-domain-verified mesh peer may open a datagram tunnel into a local
    // socket. A bare/`udp`-marked CONNECT from an unauthenticated peer is
    // rejected before any socket is opened.
    if ctx.peer_spiffe_id.is_none() {
        return reject_unauthenticated_peer_connect(
            state,
            &proxy.id,
            ctx,
            plugins,
            true,
            start_time,
            plugin_execution_ns,
        )
        .await;
    }

    // Same credential admission as the byte-stream relay (issues #5568 and
    // #5574): a datagram tunnel rides the same pooled, never-re-handshaked
    // inbound mTLS session, so its CONNECT is re-verified against the inbound
    // admission trust in force — anchors plus enforced revocation records —
    // rather than trusting the handshake's own verdict.
    // Bound before the match so the immutable borrow of `ctx` is finished
    // before the refusal arm stamps its deny reason on it.
    let credential_admission =
        HbonePeerCredential::from_admitted_connect(ctx, &state.hbone_admission_fence);
    let peer_credential = match credential_admission {
        HboneConnectCredential::Admit(credential) => credential,
        HboneConnectCredential::Refuse(refusal) => {
            let deny_reason = refusal.udp_connect_reason();
            let deny_policy = deny_reason.to_string();
            warn!(
                proxy_id = %proxy.id,
                reason = deny_reason,
                "Rejected datagram-over-HBONE CONNECT whose peer chain no longer survives the \
                 inbound admission trust in force"
            );
            ctx.metadata
                .insert("mesh_authz.deny_policy".to_string(), deny_policy);
            // Byte-identical to the unauthenticated-peer body; the refusal
            // discloses nothing about which half of admission refused it.
            let reject = finalize_reject_response_with_after_proxy_hooks(
                plugins,
                ctx,
                StatusCode::FORBIDDEN,
                Bytes::from_static(
                    br#"{"error":"HBONE UDP tunnel requires an authenticated mesh peer"}"#,
                ),
                HashMap::new(),
                false,
            )
            .await;
            log_rejected_request(
                plugins,
                ctx,
                reject.http_status.as_u16(),
                start_time,
                deny_reason,
                plugin_execution_ns,
            )
            .await;
            record_request(state, reject.http_status.as_u16());
            return build_response_from_normalized_reject(reject);
        }
    };

    // The CONNECT authority is the destination UDP app addr+port. For the
    // transparent inbound relay it is carried as the synthesized proxy's
    // backend_host:backend_port (already bounded by the open-relay guard); an
    // LB-selected target (route-override path) wins when present.
    let selection = backend_dispatch::select_upstream_target(
        proxy,
        state,
        epoch,
        &ctx.client_ip,
        &ctx.headers,
        ctx.orig_dst,
    );
    let upstream_target = selection.target;
    let (app_host, app_port) = upstream_target
        .as_deref()
        .map(|t| (t.host.as_str(), t.port))
        .unwrap_or((proxy.backend_host.as_str(), proxy.backend_port));

    if let Some(mismatch) = super::mesh_inbound_peer_auth_transport_mismatch(
        state,
        ctx.mesh_direction,
        mesh_inbound_pre_handshake_app_port,
        proxy,
        upstream_target.as_deref(),
        is_tls,
        ctx.tls_client_cert_der.is_some(),
    ) {
        return super::reject_mesh_inbound_peer_auth_transport_mismatch(
            state,
            plugins,
            ctx,
            proxy,
            mismatch,
            is_tls,
            false,
            None,
            start_time,
            plugin_execution_ns,
            "hbone_udp_peer_auth_transport_mismatch",
            None,
        )
        .await;
    }

    // Same refusal as the byte-stream relay: a route override can bind this
    // CONNECT to an upstream, and one with nothing to select has no destination.
    if proxy.upstream_id.is_some() && upstream_target.is_none() {
        return reject_connect_without_upstream_target(
            state,
            plugins,
            ctx,
            start_time,
            plugin_execution_ns,
        )
        .await;
    }

    if app_host.is_empty() || app_port == 0 {
        error!(proxy_id = %proxy.id, "HBONE UDP CONNECT has no resolvable local destination");
        let reject = finalize_reject_response_with_after_proxy_hooks(
            plugins,
            ctx,
            StatusCode::BAD_GATEWAY,
            Bytes::from_static(br#"{"error":"HBONE UDP destination unresolved"}"#),
            HashMap::new(),
            false,
        )
        .await;
        log_rejected_request(
            plugins,
            ctx,
            reject.http_status.as_u16(),
            start_time,
            "hbone_udp_no_destination",
            plugin_execution_ns,
        )
        .await;
        record_request(state, reject.http_status.as_u16());
        return build_response_from_normalized_reject(reject);
    }

    // Re-run the open-relay guard on the EFFECTIVE (post-override) destination
    // (codex r6 P2). `build_inbound_hbone_relay_proxy` ran
    // `inbound_hbone_relay_destination_decision` on the ORIGINAL CONNECT authority
    // when it synthesized the relay proxy, but a `before_proxy` route-override
    // plugin (e.g. a global `mesh_route_dispatch` — the synthesized relay proxy
    // has an unknown id, so it inherits the global plugin chain) can rewrite
    // `app_host`/`app_port` above via `apply_route_overrides_with_upstreams` +
    // `select_upstream_target`. Without re-checking, an authenticated peer could
    // ride a route override to open a local `UdpSocket` to a destination this
    // proxy does not terminate for. The un-overridden relay destination was
    // already guarded at build time, so this is a no-op for it.
    //
    // The EgressGateway external-UDP allowlist (issue #3263) is the SECOND
    // admissible source and is checked with the same post-override rigor, but
    // only against precomputed dial endpoints: a STATIC ServiceEntry hostname
    // is a valid CONNECT authority, yet must never become an effective socket
    // target (that would DNS-bypass the declared endpoints[]). DNS/NONE and
    // STATIC endpoint-IP dial targets remain usable because they are themselves
    // dial endpoints. Anything a route override rewrote off that set is refused.
    let mesh_config = epoch.config.mesh.as_deref();
    let local_relay_decision = inbound_hbone_relay_destination_decision(
        app_host,
        app_port,
        mesh_config,
        ctx.mesh_inbound_terminator_ip,
    );
    let local_relay_denial = local_relay_decision.err();
    let external_egress_allowed = local_relay_denial.is_some()
        && mesh_egress_udp_destination_allowed(app_host, app_port, mesh_config);
    if let Some(denial) = local_relay_denial.filter(|_| !external_egress_allowed) {
        warn!(
            proxy_id = %proxy.id,
            app_host,
            app_port,
            denial = denial.as_str(),
            terminator_local_ip = ?ctx.mesh_inbound_terminator_ip,
            "Rejected datagram-over-HBONE CONNECT whose effective destination is not one this \
             proxy terminates for and is not an admitted external UDP egress endpoint"
        );
        // `no_mesh_slice` is a readiness condition (503), not a denial; every
        // other reason is the documented 403 (issue #5763).
        let destination = relay_denied_destination(app_host, app_port);
        let terminal = record_inbound_relay_refusal(ctx, denial.as_str(), Some(destination), true);
        let reject = finalize_reject_response_with_after_proxy_hooks(
            plugins,
            ctx,
            terminal.status,
            Bytes::from_static(terminal.body),
            HashMap::new(),
            false,
        )
        .await;
        log_rejected_request(
            plugins,
            ctx,
            reject.http_status.as_u16(),
            start_time,
            terminal.deny_policy,
            plugin_execution_ns,
        )
        .await;
        record_request(state, reject.http_status.as_u16());
        return build_response_from_normalized_reject(reject);
    }

    // A NodeWaypoint-enrolled pod accepts traffic only from its own node's
    // NodeWaypoint, so a ServiceWaypoint hands the tunnel to that NodeWaypoint
    // instead of sending datagrams to the pod (issue #8087), as the byte-stream
    // relay does (issue #7780). This only selects the transport: the guard above
    // has admitted the destination. Records that do not agree on one path are
    // refused, never guessed. An external egress endpoint is not a pod this
    // waypoint terminates for, so it is always dialed directly.
    let next_hop_decision = match mesh_config.filter(|_| !external_egress_allowed) {
        Some(mesh) => mesh.inbound_relay_node_waypoint_next_hop(app_host),
        None => Ok(None),
    };
    let relay_next_hop = match next_hop_decision {
        Ok(next_hop) => next_hop,
        Err(denial) => {
            warn!(
                proxy_id = %proxy.id,
                app_host,
                app_port,
                denial = denial.as_str(),
                "Rejected datagram-over-HBONE CONNECT: the mesh records for its destination do \
                 not agree on one NodeWaypoint, so the relay cannot tell how to reach the pod"
            );
            let destination = relay_denied_destination(app_host, app_port);
            let terminal =
                record_inbound_relay_refusal(ctx, denial.as_str(), Some(destination), true);
            let reject = finalize_reject_response_with_after_proxy_hooks(
                plugins,
                ctx,
                terminal.status,
                Bytes::from_static(terminal.body),
                HashMap::new(),
                false,
            )
            .await;
            log_rejected_request(
                plugins,
                ctx,
                reject.http_status.as_u16(),
                start_time,
                terminal.deny_policy,
                plugin_execution_ns,
            )
            .await;
            record_request(state, reject.http_status.as_u16());
            return build_response_from_normalized_reject(reject);
        }
    };

    // Bound concurrent EXTERNAL UDP egress relays (issue #3263). Each admitted
    // CONNECT costs a local `UdpSocket` plus a relay task for as long as the
    // tunnel stays open, so without a cap an authenticated but misbehaving (or
    // compromised) mesh peer could open sockets until the gateway exhausts its
    // file descriptors. The reservation is process-wide and reuses the existing
    // `FERRUM_UDP_MAX_SESSIONS` ceiling — the same knob that bounds captured UDP
    // sessions — rather than adding a second, divergent budget. The slot is an
    // RAII guard: it is released when the relay task ends, and also on every
    // early-return path below (socket open failure, missing upgrade handle),
    // because it simply drops out of scope.
    //
    // Local (own-pod / terminator-owned) relays are deliberately NOT metered
    // here: they predate this cap and their destination set is already bounded
    // by what this proxy terminates for.
    let egress_session_slot = if external_egress_allowed {
        match reserve_mesh_egress_udp_session(state.env_config.udp_max_sessions) {
            Some(slot) => Some(slot),
            None => {
                warn!(
                    proxy_id = %proxy.id,
                    app_host,
                    app_port,
                    max_sessions = state.env_config.udp_max_sessions,
                    "Rejected external UDP egress CONNECT: relay session cap reached"
                );
                let reject = finalize_reject_response_with_after_proxy_hooks(
                    plugins,
                    ctx,
                    StatusCode::SERVICE_UNAVAILABLE,
                    Bytes::from_static(
                        br#"{"error":"UDP egress relay session capacity exhausted"}"#,
                    ),
                    HashMap::new(),
                    false,
                )
                .await;
                log_rejected_request(
                    plugins,
                    ctx,
                    reject.http_status.as_u16(),
                    start_time,
                    "hbone_udp_egress_session_cap",
                    plugin_execution_ns,
                )
                .await;
                record_request(state, reject.http_status.as_u16());
                return build_response_from_normalized_reject(reject);
            }
        }
    } else {
        None
    };

    // Extract the upgrade handle BEFORE building the 200 (the framed datagrams
    // ride the upgraded CONNECT body). Same invariant as the byte-stream relay:
    // the body must be streaming and carry an `OnUpgrade`.
    let on_upgrade = match client_request_body {
        ClientRequestBody::Streaming(request) => {
            let (mut parts, _body) = (*request).into_parts();
            match parts.extensions.remove::<OnUpgrade>() {
                Some(on_upgrade) => on_upgrade,
                None => {
                    return hbone_udp_internal_error(
                        state,
                        plugins,
                        ctx,
                        start_time,
                        plugin_execution_ns,
                        "hbone_udp_upgrade_missing",
                        br#"{"error":"HBONE UDP upgrade handle missing"}"#,
                    )
                    .await;
                }
            }
        }
        ClientRequestBody::Buffered(_) => {
            return hbone_udp_internal_error(
                state,
                plugins,
                ctx,
                start_time,
                plugin_execution_ns,
                "hbone_udp_request_buffered",
                br#"{"error":"HBONE UDP request buffering invariant violated"}"#,
            )
            .await;
        }
    };

    // Timed from here so the transaction summary's backend-connect span covers
    // the DNS resolve + bind + connect (or the whole NodeWaypoint hop dial),
    // mirroring the byte-stream relay.
    let backend_start = Instant::now();
    let (backend, backend_ip) = if let Some(node_waypoint) = relay_next_hop {
        // The caller this waypoint authorized, never the asserting transport
        // peer when `mesh_authz` honored its assertion: the same principal the
        // byte-stream relay asserts. Boxed so that only a hopped CONNECT carries
        // the dial's state, not every request's routing future.
        let dial = Box::pin(open_node_waypoint_datagram_tunnel(
            state,
            proxy,
            upstream_target.as_deref(),
            app_host,
            app_port,
            node_waypoint,
            ctx.mesh_source_principal(),
        ))
        .await;
        match dial {
            Ok(tunnel) => (
                HboneUdpBackend::NodeWaypoint(tunnel),
                node_waypoint_authority_ip(app_host),
            ),
            Err(failure) => {
                warn!(
                    proxy_id = %proxy.id,
                    app_host,
                    app_port,
                    error_kind = retry::error_class_log_kind(failure.class),
                    error_class = %failure.class,
                    error = %failure.message,
                    "HBONE UDP relay could not open a datagram tunnel through the destination \
                     pod's NodeWaypoint"
                );
                ctx.metadata
                    .insert("error_class".to_string(), failure.class.to_string());
                let reject = finalize_reject_response_with_after_proxy_hooks(
                    plugins,
                    ctx,
                    failure.status,
                    Bytes::from_static(failure.body),
                    HashMap::new(),
                    false,
                )
                .await;
                log_rejected_request(
                    plugins,
                    ctx,
                    reject.http_status.as_u16(),
                    start_time,
                    failure.phase,
                    plugin_execution_ns,
                )
                .await;
                record_request(state, reject.http_status.as_u16());
                return build_response_from_normalized_reject(reject);
            }
        }
    } else {
        // Open a local UDP socket connected to the CONNECT authority. `connect`
        // pins the peer so `recv`/`send` only talk to that destination. Bind to
        // the unspecified address of the destination's family.
        let dest_candidates = match resolve_local_udp_dest(state, proxy, app_host).await {
            Ok(addresses) => addresses,
            Err((status, body, phase, message)) => {
                warn!(proxy_id = %proxy.id, error = %message, "HBONE UDP backend resolution failed");
                let reject = finalize_reject_response_with_after_proxy_hooks(
                    plugins,
                    ctx,
                    status,
                    Bytes::from_static(body),
                    HashMap::new(),
                    false,
                )
                .await;
                log_rejected_request(
                    plugins,
                    ctx,
                    reject.http_status.as_u16(),
                    start_time,
                    phase,
                    plugin_execution_ns,
                )
                .await;
                record_request(state, reject.http_status.as_u16());
                return build_response_from_normalized_reject(reject);
            }
        };
        // Ordinary local UDP relay: re-apply the loopback-namespace boundary to
        // concrete DNS answers. Skip the separately authorized EgressGateway
        // external-UDP path — that destination is not a terminator-owned local
        // relay even if a hostname happens to resolve to loopback.
        let dest_candidates = if external_egress_allowed {
            dest_candidates
        } else {
            match screen_ordinary_inbound_hbone_relay_dns_candidates(
                proxy,
                mesh_config,
                dest_candidates,
            ) {
                Ok(candidates) => candidates,
                Err(denial) => {
                    warn!(
                        proxy_id = %proxy.id,
                        app_host,
                        app_port,
                        denial = denial.as_str(),
                        terminator_local_ip = ?ctx.mesh_inbound_terminator_ip,
                        "Rejected datagram-over-HBONE CONNECT whose resolved destination is not one \
                         this proxy terminates for"
                    );
                    let destination = relay_denied_destination(app_host, app_port);
                    let terminal =
                        record_inbound_relay_refusal(ctx, denial.as_str(), Some(destination), true);
                    let reject = finalize_reject_response_with_after_proxy_hooks(
                        plugins,
                        ctx,
                        terminal.status,
                        Bytes::from_static(terminal.body),
                        HashMap::new(),
                        false,
                    )
                    .await;
                    log_rejected_request(
                        plugins,
                        ctx,
                        reject.http_status.as_u16(),
                        start_time,
                        terminal.deny_policy,
                        plugin_execution_ns,
                    )
                    .await;
                    record_request(state, reject.http_status.as_u16());
                    return build_response_from_normalized_reject(reject);
                }
            }
        };

        let connect_timeout = Duration::from_millis(proxy.backend_connect_timeout_ms);
        let (socket, dest_addr) = match crate::dns::connect_candidates(
            &dest_candidates,
            app_port,
            connect_timeout,
            |dest_addr| open_hbone_udp_relay_socket(state, dest_addr),
        )
        .await
        {
            Ok(connected) => connected,
            Err(crate::dns::CandidateConnectError::Failed { source, .. }) => {
                let error = source;
                warn!(proxy_id = %proxy.id, error = %error.message, "HBONE UDP local socket open failed");
                let reject = finalize_reject_response_with_after_proxy_hooks(
                    plugins,
                    ctx,
                    StatusCode::BAD_GATEWAY,
                    Bytes::from_static(error.body),
                    HashMap::new(),
                    false,
                )
                .await;
                log_rejected_request(
                    plugins,
                    ctx,
                    reject.http_status.as_u16(),
                    start_time,
                    error.phase,
                    plugin_execution_ns,
                )
                .await;
                record_request(state, reject.http_status.as_u16());
                return build_response_from_normalized_reject(reject);
            }
            Err(crate::dns::CandidateConnectError::TimedOut { .. }) => {
                let error = HboneUdpSocketOpenError {
                    phase: "hbone_udp_connect_timeout",
                    body: br#"{"error":"HBONE UDP local socket connect timed out"}"#,
                    message: format!(
                        "backend connect budget exhausted after {}ms",
                        proxy.backend_connect_timeout_ms
                    ),
                };
                warn!(proxy_id = %proxy.id, error = %error.message, "HBONE UDP local socket open failed");
                let reject = finalize_reject_response_with_after_proxy_hooks(
                    plugins,
                    ctx,
                    StatusCode::GATEWAY_TIMEOUT,
                    Bytes::from_static(error.body),
                    HashMap::new(),
                    false,
                )
                .await;
                log_rejected_request(
                    plugins,
                    ctx,
                    reject.http_status.as_u16(),
                    start_time,
                    error.phase,
                    plugin_execution_ns,
                )
                .await;
                record_request(state, reject.http_status.as_u16());
                return build_response_from_normalized_reject(reject);
            }
        };
        (HboneUdpBackend::Socket(socket), Some(dest_addr.ip()))
    };

    let backend_elapsed = backend_start.elapsed();

    // Observability parity with the byte-stream relay (`handle_hbone_request`):
    // record the transaction on BOTH the completion and the upgrade-failure
    // paths so a UDP HBONE tunnel surfaces the same runtime metrics + log hooks
    // a TCP one does (codex r5 P2). Clone the fields the spawned task needs.
    let relay_proxy_id = proxy.id.clone();
    let relay_method = method.to_string();
    // Admission-fence registration (issue #5042 step 1); see the byte-stream
    // relay. The datagram gate re-applies the terminator-owned / external-UDP
    // destination check above.
    let tunnel = state.hbone_admission_fence.admit(HboneAdmissionSnapshot {
        ctx: ctx.clone(),
        proxy: Arc::clone(proxy),
        upstream_target: upstream_target.clone(),
        is_tls,
        has_verified_peer_certificate: ctx.tls_client_cert_der.is_some(),
        mesh_inbound_pre_handshake_app_port,
        destination_gate: HboneRelayDestinationGate::Datagram,
        connect_authority: None,
        // The destination peer. The datagram gate re-checks the
        // terminator-owned / external-UDP destination by authority, so nothing
        // consumes this today; it is captured for parity with the byte-stream
        // relay rather than left silently absent.
        resolved_ip: backend_ip,
        // The hop this tunnel was dialed through, so a sweep can revoke it once
        // the pod is reached another way (issue #8086).
        relay_next_hop: relay_next_hop.cloned(),
        proxy_lifecycle_generation: ctx.proxy_lifecycle_generation,
        request_protocol: admission_view.request_protocol,
        grpc_web_request: admission_view.grpc_web_request,
        admission_sweep_epoch: admission_view.sweep_epoch,
        // Credential dimension (issue #5568); see the byte-stream relay. A
        // datagram tunnel rides the same inbound mTLS session and is bounded by
        // the same peer SVID, so it carries the same snapshot fields — already
        // re-verified by the trust gate above.
        peer_credential,
        // A datagram tunnel never advertises reuse (see the response builder
        // below), so it never takes on the obligation either: a tunnel that
        // performs one CONNECT per operation has nothing a later chain could
        // miss. Unconditional here for the same reason it is unconditional
        // there — the capability does not exist on this surface, whatever its
        // admitting chain would have classified.
        advertised_inner_reuse: false,
        reuse_context: HboneReuseContext::from(&*ctx),
    });
    let relay_proxy = proxy.clone();
    let relay_plugins: Vec<Arc<dyn Plugin>> = plugins.to_vec();
    let relay_backend_target = format!("udp://{app_host}:{app_port}");
    let relay_backend_resolved_ip = backend_ip.map(|ip| ip.to_string());
    let relay_start_time = start_time;
    let relay_backend_start = backend_start;
    let relay_backend_connect_ms = backend_elapsed.as_secs_f64() * 1000.0;
    let relay_plugin_execution_ns = plugin_execution_ns;
    // `udp_idle_timeout_seconds == 0` disables the idle window (None).
    let idle = relay_timeout(proxy.udp_idle_timeout_seconds);
    tokio::spawn(async move {
        // Hold the external-egress session slot for the tunnel's whole lifetime
        // (issue #3263); dropping this task releases it.
        let _egress_session_slot = egress_session_slot;
        let relay_ctx = &tunnel.snapshot().ctx;
        match on_upgrade.await {
            Ok(upgraded) => {
                // Lent to the relay so an ending that cut the relay short can
                // reset the CONNECT stream once the relay is over (issue #5781).
                let mut io = TokioIo::new(upgraded);
                let revocation = tunnel.revocation_token();
                let (bytes_to_app, bytes_to_tunnel, relay_end) = match backend {
                    HboneUdpBackend::Socket(socket) => {
                        relay_hbone_udp(&mut io, socket, idle, revocation).await
                    }
                    HboneUdpBackend::NodeWaypoint(hop) => {
                        relay_hbone_udp_via_node_waypoint(&mut io, hop, idle, revocation).await
                    }
                };
                // Deregister before the summary and the logging chain. This
                // relay has no per-direction failure record to classify from
                // (unlike the byte-stream copy), so it reads the fence's own
                // verdict AFTER retiring — sound because retirement and
                // revocation are one atomic terminal transition: either a sweep
                // claimed this tunnel (reason still readable) or this retire
                // won and there is no reason to read. A relay that simply ran
                // to idle/EOF can therefore never be reported as revoked.
                tunnel.retire();
                let revoked_reason = tunnel.revoked_reason();
                // The fence's verdict is authoritative for revocation; the
                // relay's own reason covers every other ending (issue #5765).
                let relay_end = if revoked_reason.is_some() {
                    HboneUdpRelayEnd::Revoked
                } else {
                    relay_end
                };
                end_hbone_connect_stream(io, relay_end.resets_stream());
                let relay_error_class = relay_end.error_class();
                if let Some(reason) = revoked_reason {
                    info!(
                        proxy_id = %relay_proxy_id,
                        reason = reason.as_str(),
                        bytes_in = bytes_to_app,
                        bytes_out = bytes_to_tunnel,
                        "HBONE UDP tunnel closed: admission revoked"
                    );
                } else if let Some(error_class) = relay_error_class {
                    // Peer- and workload-driven, so sampled: the detailed event
                    // stays at debug and at most one warning per 10s is emitted.
                    warn_sampled!(
                        proxy_id = %relay_proxy_id,
                        termination = relay_end.as_str(),
                        error_kind = ?relay_end.io_error_kind(),
                        error_class = %error_class,
                        bytes_in = bytes_to_app,
                        bytes_out = bytes_to_tunnel,
                        "HBONE UDP tunnel relay ended on a transport error"
                    );
                } else {
                    debug!(
                        proxy_id = %relay_proxy_id,
                        method = %relay_method,
                        termination = relay_end.as_str(),
                        bytes_in = bytes_to_app,
                        bytes_out = bytes_to_tunnel,
                        "HBONE UDP tunnel relay completed"
                    );
                }
                // `bytes_sent` is client→backend (tunnel→app).
                let summary = build_hbone_udp_relay_summary(
                    &relay_proxy,
                    relay_ctx,
                    &relay_method,
                    relay_backend_target,
                    relay_backend_resolved_ip,
                    relay_start_time,
                    relay_backend_start,
                    relay_backend_connect_ms,
                    relay_plugin_execution_ns,
                    bytes_to_app,
                    bytes_to_tunnel,
                    relay_end,
                );
                // Runs unconditionally so runtime transaction metrics are always
                // recorded regardless of whether logging plugins are configured.
                crate::plugins::log_with_mirror(&relay_plugins, &summary, relay_ctx).await;
            }
            Err(err) => {
                // Registered before the upgrade handshake: a peer that vanishes
                // here must not leave a sweepable entry with no relay behind it.
                tunnel.retire();
                let error_class = retry::classify_boxed_error(&err);
                warn!(proxy_id = %relay_proxy_id, error = %err, "HBONE UDP client upgrade failed");
                // Derive client_disconnected from the error class rather than
                // assuming client fault (mirrors the byte-stream relay): an
                // OnUpgrade error can be a local/hyper-side failure.
                let client_disconnected = matches!(
                    tcp_proxy::disconnect_cause_for_failure(
                        Direction::ClientToBackend,
                        &error_class,
                        Some(tcp_proxy::StreamIoSide::Read),
                    ),
                    DisconnectCause::RecvError
                );
                let summary = build_hbone_relay_summary(
                    &relay_proxy,
                    relay_ctx,
                    &relay_method,
                    relay_backend_target,
                    relay_backend_resolved_ip,
                    relay_start_time,
                    relay_backend_start,
                    relay_backend_connect_ms,
                    relay_plugin_execution_ns,
                    0,
                    0,
                    false,
                    client_disconnected,
                    Some(error_class),
                );
                crate::plugins::log_with_mirror(&relay_plugins, &summary, relay_ctx).await;
            }
        }
    });

    record_request(state, StatusCode::OK.as_u16());
    // A datagram tunnel NEVER advertises inner reuse, whatever its admitting
    // chain would classify (issue #5583). There is no inner application
    // connection to keep: this tunnel carries datagrams for a `UdpSocket` (here
    // or behind the destination's NodeWaypoint) and no request/response exchange
    // the source could pool, so the capability the mesh tunnel-reuse header
    // names does not exist on this surface at all. Stamping nothing is therefore
    // the same refusal
    // `admitting_chain_allows_inner_reuse` gives the byte-stream relay, reached
    // unconditionally rather than by classification — which is also why the gate
    // must never be relaxed into "advertise when the chain allows it" here. Do
    // not grow an advertisement on this response:
    // `a_datagram_connect_never_advertises_reuse` and the source pin in
    // `the_datagram_connect_path_never_stamps_the_reuse_header` both fail if
    // one appears.
    Response::builder()
        .status(StatusCode::OK)
        .body(ProxyBody::empty())
        .unwrap_or_else(|err| {
            error!(error = %err, "Failed to build HBONE UDP CONNECT response");
            build_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                r#"{"error":"Internal server error"}"#,
            )
        })
}

/// Resolve the CONNECT authority `host` to concrete IPs for the local UDP
/// dial (DNS via the shared cache). Loopback-namespace screening for the
/// ordinary inbound relay happens at the call site after this returns, so a
/// declared hostname cannot be dialed until resolved candidates are checked.
async fn resolve_local_udp_dest(
    state: &ProxyState,
    proxy: &Proxy,
    host: &str,
) -> Result<crate::dns::ResolvedAddresses, (StatusCode, &'static [u8], &'static str, String)> {
    state
        .dns_cache
        .resolve_candidates(
            host,
            proxy.dns_override.as_deref(),
            proxy.dns_cache_ttl_seconds,
        )
        .await
        .map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                br#"{"error":"HBONE UDP destination DNS resolution failed"}"#.as_slice(),
                "hbone_udp_dns",
                e.to_string(),
            )
        })
}

/// Open the datagram relay's backend leg through the destination pod's
/// NodeWaypoint (issue #8087): the datagram counterpart of
/// [`connect_backend_via_node_waypoint`], with the same SVID pin, honored-source
/// assertion, gateway-trust gate, and `504`-only-for-a-connect-timeout contract.
///
/// The `udp` marker makes the NodeWaypoint run its own datagram relay: its
/// destination guard, the destination's AuthorizationPolicy against the asserted
/// source, and its own socket to the pod.
async fn open_node_waypoint_datagram_tunnel(
    state: &ProxyState,
    proxy: &Proxy,
    upstream_target: Option<&UpstreamTarget>,
    host: &str,
    port: u16,
    node_waypoint: &NodeWaypointEndpoint,
    asserted_source: Option<&crate::identity::SpiffeId>,
) -> Result<super::hbone_pool::H2ConnectTunnel, HboneUdpHopError> {
    let policy_port = upstream_target
        .map(UpstreamTarget::dispatch_policy_port)
        .unwrap_or(port);
    let dial = if state.admits_gateway_mesh_identity() {
        state
            .hbone_pool
            .get_datagram_tunnel(
                proxy,
                &node_waypoint.address,
                node_waypoint.hbone_port,
                host,
                port,
                policy_port,
                Some(&node_waypoint.spiffe_id),
                None,
                None,
                asserted_source.map_or(UdpSourceAssertion::Gateway, UdpSourceAssertion::Principal),
            )
            .await
    } else {
        Err(super::hbone_pool::HbonePoolError::TrustWithdrawn)
    };
    dial.map_err(|err| {
        let class = err.error_class();
        let message = record_node_waypoint_dial_failure(state, &err);
        let (status, body, phase): (StatusCode, &'static [u8], &'static str) =
            if class == retry::ErrorClass::ConnectionTimeout {
                (
                    StatusCode::GATEWAY_TIMEOUT,
                    br#"{"error":"HBONE UDP destination connect timed out"}"#,
                    "hbone_udp_connect_timeout",
                )
            } else {
                (
                    StatusCode::BAD_GATEWAY,
                    br#"{"error":"HBONE UDP destination connect failed"}"#,
                    "hbone_udp_connect",
                )
            };
        HboneUdpHopError {
            status,
            body,
            phase,
            class,
            message,
        }
    })
}

async fn open_hbone_udp_relay_socket(
    state: &ProxyState,
    dest_addr: SocketAddr,
) -> Result<tokio::net::UdpSocket, HboneUdpSocketOpenError> {
    // Finding the destination pod reads every registry entry, and binding
    // inside its netns spawns and joins a `setns` thread: both block, so they
    // run on the blocking pool rather than this request's runtime worker
    // (issue #7170).
    let registry_dir = state.env_config.mesh_node_waypoint_pod_registry_dir.clone();
    let pod_netns_socket = tokio::task::spawn_blocking(move || {
        maybe_bind_pod_netns_udp_relay_socket(&registry_dir, dest_addr)
    })
    .await
    .map_err(|e| HboneUdpSocketOpenError {
        phase: "hbone_udp_bind",
        body: br#"{"error":"HBONE UDP pod-netns local socket failed"}"#,
        message: e.to_string(),
    })??;
    if let Some(std_socket) = pod_netns_socket {
        return tokio::net::UdpSocket::from_std(std_socket).map_err(|e| HboneUdpSocketOpenError {
            phase: "hbone_udp_bind",
            body: br#"{"error":"HBONE UDP pod-netns socket adoption failed"}"#,
            message: e.to_string(),
        });
    }

    let bind_addr = match dest_addr {
        SocketAddr::V4(_) => "0.0.0.0:0",
        SocketAddr::V6(_) => "[::]:0",
    };
    let socket =
        tokio::net::UdpSocket::bind(bind_addr)
            .await
            .map_err(|e| HboneUdpSocketOpenError {
                phase: "hbone_udp_bind",
                body: br#"{"error":"HBONE UDP local socket bind failed"}"#,
                message: e.to_string(),
            })?;
    socket
        .connect(dest_addr)
        .await
        .map_err(|e| HboneUdpSocketOpenError {
            phase: "hbone_udp_connect",
            body: br#"{"error":"HBONE UDP local socket connect failed"}"#,
            message: e.to_string(),
        })?;
    Ok(socket)
}

#[cfg(target_os = "linux")]
fn maybe_bind_pod_netns_udp_relay_socket(
    registry_dir: &str,
    dest_addr: SocketAddr,
) -> Result<Option<std::net::UdpSocket>, HboneUdpSocketOpenError> {
    let Some(target) = registered_pod_target_for_udp_destination(registry_dir, dest_addr.ip())
    else {
        return Ok(None);
    };

    bind_pod_netns_udp_relay_socket(&target, dest_addr)
        .map(Some)
        .map_err(|e| HboneUdpSocketOpenError {
            phase: "hbone_udp_connect",
            body: br#"{"error":"HBONE UDP pod-netns local socket failed"}"#,
            message: e,
        })
}

#[cfg(not(target_os = "linux"))]
fn maybe_bind_pod_netns_udp_relay_socket(
    _registry_dir: &str,
    _dest_addr: SocketAddr,
) -> Result<Option<std::net::UdpSocket>, HboneUdpSocketOpenError> {
    Ok(None)
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn registered_pod_target_for_udp_destination(
    registry_dir: &str,
    dest_ip: IpAddr,
) -> Option<super::netns_capture::PodCaptureTarget> {
    use super::netns_capture::PodCaptureSource;

    if dest_ip.is_loopback() {
        return None;
    }

    let source = super::netns_capture::DirectoryCaptureSource::new(registry_dir);
    source
        .list_targets()
        .into_iter()
        .find(|target| match dest_ip {
            IpAddr::V4(ip) => target.source_ips.ipv4 == Some(ip),
            IpAddr::V6(ip) => target.source_ips.ipv6 == Some(ip),
        })
}

#[cfg(target_os = "linux")]
fn bind_pod_netns_udp_relay_socket(
    target: &super::netns_capture::PodCaptureTarget,
    dest_addr: SocketAddr,
) -> Result<std::net::UdpSocket, String> {
    let expected_netns = super::netns_capture::netns_inode_for_cgroup(&target.cgroup_path)
        .map_err(|e| format!("resolve destination pod netns: {e}"))?;
    let netns = super::netns_capture::open_pod_netns_handle(&target.cgroup_path)
        .map_err(|e| format!("open destination pod netns: {e}"))?;
    let opened_netns = netns
        .metadata()
        .map(|m| std::os::unix::fs::MetadataExt::ino(&m))
        .map_err(|e| format!("stat destination pod netns: {e}"))?;
    if opened_netns != expected_netns {
        return Err(format!(
            "destination pod netns changed between registry scan and socket open \
             (expected {expected_netns}, opened {opened_netns})"
        ));
    }
    let host_netns =
        super::netns_capture::host_netns_inode().map_err(|e| format!("stat host netns: {e}"))?;
    if opened_netns == host_netns {
        return Err(
            "destination registry target resolves to the host/proxy netns; refusing host-netns UDP relay"
                .to_string(),
        );
    }

    super::netns_capture::run_in_netns(&netns, move || {
        let domain = match dest_addr {
            SocketAddr::V4(_) => socket2::Domain::IPV4,
            SocketAddr::V6(_) => socket2::Domain::IPV6,
        };
        let socket =
            socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
        socket.set_reuse_address(true)?;
        socket.set_nonblocking(true)?;
        let bind_addr = match dest_addr {
            SocketAddr::V4(_) => "0.0.0.0:0"
                .parse::<SocketAddr>()
                .map_err(io::Error::other)?,
            SocketAddr::V6(_) => "[::]:0".parse::<SocketAddr>().map_err(io::Error::other)?,
        };
        socket.bind(&bind_addr.into())?;
        socket.connect(&dest_addr.into())?;
        Ok(socket.into())
    })
    .map_err(|e| format!("bind/connect destination pod-netns UDP socket: {e}"))
}

/// Fallback write deadline for a single framed app→tunnel `write_all` in
/// [`relay_hbone_udp`], used ONLY when the idle window is disabled
/// (`udp_idle_timeout_seconds == 0`). A stalled HBONE peer (stopped reading /
/// exhausted h2 flow-control) must not let the app→tunnel `write_all` stay
/// pending forever and pin the spawned relay task; bounding the write tears the
/// relay down instead. When an idle window IS configured, that window is reused
/// as the write deadline (a write blocked longer than the whole idle window is a
/// dead session anyway), so this only covers the idle-disabled case. Mirrors the
/// egress-side `EGRESS_TUNNEL_WRITE_DEADLINE` in `mesh_udp_capture.rs` (codex r3).
const HBONE_UDP_WRITE_DEADLINE: Duration = Duration::from_secs(30);

/// Two-way datagram relay between an upgraded `udp`-CONNECT tunnel (framed) and a
/// connected local `UdpSocket` (raw datagrams). Tunnel → unframe → `send`; `recv`
/// → frame → tunnel. Either direction ending (EOF, error) ends the relay. The
/// relay never closes the tunnel itself: the returned [`HboneUdpRelayEnd`]
/// records WHY it ended (issue #5765), and the caller ends the CONNECT stream
/// from it, closing it cleanly after a peer close or idle expiry and otherwise
/// resetting it (issues #5781, #5858).
///
/// The idle window is refreshed on activity in **EITHER** direction — a shared
/// `last_activity` timestamp bumped by both the tunnel→app reads and the
/// app→tunnel reads, watched by a single watchdog (mirrors the plain UDP / DTLS
/// proxy's bidirectional keepalive). Without this a one-way flow (e.g.
/// telemetry/StatsD streaming tunnel→app while the app never replies) would time
/// out after `udp_idle_timeout_seconds` even though the tunnel is actively
/// delivering datagrams (codex r1 P2).
///
/// Each app→tunnel framed `write_all` is bounded by a write deadline (the idle
/// window when configured, else [`HBONE_UDP_WRITE_DEADLINE`]) so a stalled HBONE
/// peer cannot pin this task forever even with the idle watchdog disabled (codex
/// r3).
/// Returns the bytes relayed `(tunnel→app, app→tunnel)` — the datagram payload
/// totals (excluding the 2-byte frame prefix), used to build the transaction
/// summary so a completed UDP HBONE tunnel records the same observability as the
/// byte-stream relay (codex r5 P2) — and the reason the relay ended. The reason
/// is the one that ended the relay first; an error in the surviving direction
/// after that is not observed.
///
/// `revocation` is the admission fence's cancellation handle (issue #5042 step
/// 1): it is a fourth arm of the same `select!` as the two pumps and the idle
/// watchdog, so when it fires the surviving pumps are DROPPED and the caller
/// resets the tunnel with `RST_STREAM(CONNECT_ERROR)` (issue #5858), so the
/// peer can tell the cut from an idle expiry.
async fn relay_hbone_udp<S>(
    tunnel: S,
    socket: tokio::net::UdpSocket,
    idle: Option<Duration>,
    revocation: tokio_util::sync::CancellationToken,
) -> (u64, u64, HboneUdpRelayEnd)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    use bytes::BytesMut;
    use std::sync::atomic::AtomicU64;
    use tokio::io::split;

    let socket = Arc::new(socket);
    let (mut tunnel_read, mut tunnel_write) = split(tunnel);
    let max = crate::proxy::mesh_udp_frame::MAX_FRAME_PAYLOAD;
    // Datagram payload byte counters, bumped on each delivered datagram. Shared
    // (Arc) so the two relay arms can both report into them and the totals
    // survive the `select!` arm that drops the others.
    let bytes_tunnel_to_app = Arc::new(AtomicU64::new(0));
    let bytes_app_to_tunnel = Arc::new(AtomicU64::new(0));
    // Single framed-write deadline: reuse the idle window when configured, else a
    // fixed fallback so a stalled tunnel write can never hang forever (codex r3).
    // A write is ALWAYS bounded, even when the idle watchdog is disabled (`idle ==
    // None`) — which is exactly the case where an unbounded write would leak the
    // task.
    let write_deadline = idle.unwrap_or(HBONE_UDP_WRITE_DEADLINE);

    // Shared last-activity clock (monotonic millis — never rewinds under NTP
    // slew). Bumped on a delivered datagram in either direction; read by the
    // watchdog.
    let last_activity = Arc::new(AtomicU64::new(crate::socket_opts::monotonic_now_ms()));

    // Tunnel → local app: read framed datagrams off the tunnel and send each to
    // the connected destination socket. Activity here keeps the session alive.
    let send_socket = socket.clone();
    let to_app_activity = last_activity.clone();
    let to_app_bytes = bytes_tunnel_to_app.clone();
    let to_app = async move {
        let mut buf = BytesMut::with_capacity(max);
        loop {
            let read =
                crate::proxy::mesh_udp_frame::read_datagram(&mut tunnel_read, &mut buf).await;
            let payload = match read {
                Ok(Some(payload)) => payload,
                Ok(None) => return HboneUdpRelayEnd::TunnelClosed,
                // Framing errors from the tunnel peer itself (`InvalidData`,
                // `UnexpectedEof`) also reset the stream; that is intentional.
                Err(e) => return HboneUdpRelayEnd::TunnelReadFailed(e.kind()),
            };
            to_app_activity.store(
                crate::socket_opts::monotonic_now_ms(),
                std::sync::atomic::Ordering::Relaxed,
            );
            if let Err(e) = send_socket.send(&payload).await {
                return HboneUdpRelayEnd::AppSendFailed(e.kind());
            }
            to_app_bytes.fetch_add(payload.len() as u64, std::sync::atomic::Ordering::Relaxed);
        }
    };

    // Local app → tunnel: receive datagrams from the destination socket, frame
    // them, and write onto the tunnel. Activity here also keeps the session
    // alive; idle expiry is enforced by the shared watchdog below, not a
    // per-recv timeout (which would ignore tunnel→app activity).
    //
    // Datagrams that are ALREADY readable when one arrives are drained with
    // `try_recv` into a bounded `FrameBatch` and written as one tunnel write
    // (one h2 DATA frame instead of one per datagram). Nothing waits for a
    // batch to fill: an isolated datagram is written at once, and the drain
    // stops at the first `WouldBlock`. A datagram that does not fit the batch
    // bound is held in `recv_buf` and opens the next batch, preserving FIFO
    // order.
    let from_app_activity = last_activity.clone();
    let from_app_bytes = bytes_app_to_tunnel.clone();
    let from_app = async move {
        let mut recv_buf = vec![0u8; max];
        let mut batch = crate::proxy::mesh_udp_frame::FrameBatch::new();
        // A datagram received but not admitted to the just-written batch.
        let mut held: Option<usize> = None;
        // A `try_recv` error (not `WouldBlock`) ends the relay after the batch
        // it interrupted has been written, matching the blocking `recv` path.
        let mut recv_failed: Option<io::ErrorKind> = None;
        let end = loop {
            let first = match held.take() {
                Some(n) => n,
                None => match socket.recv(&mut recv_buf).await {
                    Ok(n) => n,
                    Err(e) => break HboneUdpRelayEnd::AppRecvFailed(e.kind()),
                },
            };
            from_app_activity.store(
                crate::socket_opts::monotonic_now_ms(),
                std::sync::atomic::Ordering::Relaxed,
            );
            batch.clear();
            // Unreachable for a real datagram (`recv` never exceeds the buffer);
            // skip rather than tear down, as before.
            let _ = batch.push(&recv_buf[..first]);
            loop {
                match socket.try_recv(&mut recv_buf) {
                    Ok(n) => {
                        if !batch.accepts(n) {
                            held = Some(n);
                            break;
                        }
                        let _ = batch.push(&recv_buf[..n]);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => {
                        recv_failed = Some(e.kind());
                        break;
                    }
                }
            }
            if batch.is_empty() {
                if let Some(kind) = recv_failed {
                    break HboneUdpRelayEnd::AppRecvFailed(kind);
                }
                continue;
            }
            // Bound the write: a stalled HBONE peer (stopped reading / h2
            // flow-control exhausted) must not pin this task forever, especially
            // when the idle watchdog is disabled (codex r3). On stall, tear the
            // relay down (break → the caller resets the tunnel, issue #5858).
            // Only the datagrams the tunnel fully accepted are counted as
            // relayed.
            match batch.write_to(&mut tunnel_write, write_deadline).await {
                Ok(()) => {
                    from_app_bytes.fetch_add(
                        batch.payload_bytes() as u64,
                        std::sync::atomic::Ordering::Relaxed,
                    );
                }
                Err(failure) => {
                    from_app_bytes.fetch_add(
                        failure.committed_payload_bytes as u64,
                        std::sync::atomic::Ordering::Relaxed,
                    );
                    break match failure.kind {
                        crate::proxy::mesh_udp_frame::BatchWriteFailureKind::Io(e) => {
                            HboneUdpRelayEnd::TunnelWriteFailed(e.kind())
                        }
                        crate::proxy::mesh_udp_frame::BatchWriteFailureKind::Stalled => {
                            HboneUdpRelayEnd::TunnelWriteStalled
                        }
                    };
                }
            }
            if let Some(kind) = recv_failed {
                break HboneUdpRelayEnd::AppRecvFailed(kind);
            }
        };
        // No half-close here: every `from_app` ending is an error, and a
        // half-close would queue a clean `END_STREAM` ahead of the caller's
        // `RST_STREAM` (issue #5781).
        end
    };

    // Idle watchdog: ends the relay when neither direction has been active for
    // `idle`. `None` disables it (the future never resolves, so the two relay
    // arms drive). Polls at a fraction of the window (clamped 100ms..1s) so an
    // expiry fires within ~one poll of the deadline (mirrors the DTLS watchdog).
    let watchdog = async move {
        let Some(idle) = idle else {
            return std::future::pending::<HboneUdpRelayEnd>().await;
        };
        let idle_ms = idle.as_millis().min(u64::MAX as u128) as u64;
        let poll_ms = (idle_ms / 4).clamp(100, 1_000);
        let mut interval = tokio::time::interval(Duration::from_millis(poll_ms));
        loop {
            interval.tick().await;
            let last = last_activity.load(std::sync::atomic::Ordering::Relaxed);
            if crate::socket_opts::monotonic_now_ms().saturating_sub(last) > idle_ms {
                break HboneUdpRelayEnd::IdleTimeout;
            }
        }
    };

    let end = tokio::select! {
        end = to_app => end,
        end = from_app => end,
        end = watchdog => end,
        () = revocation.cancelled() => HboneUdpRelayEnd::Revoked,
    };

    (
        bytes_tunnel_to_app.load(std::sync::atomic::Ordering::Relaxed),
        bytes_app_to_tunnel.load(std::sync::atomic::Ordering::Relaxed),
        end,
    )
}

/// Two-way datagram relay between an upgraded `udp`-CONNECT tunnel and a second
/// `udp`-CONNECT tunnel to the destination pod's NodeWaypoint (issue #8087).
///
/// Both tunnels carry the same `[u16 length][payload]` framing, so the framed
/// bytes pass through unchanged and no datagram is ever decoded here. The whole
/// relay is one task polling both directions, each through one fixed
/// [`FrameForwarder`] buffer: no lock, no split, and nothing allocated per
/// datagram.
///
/// The contract is [`relay_hbone_udp`]'s: either side ending ends the relay, the
/// idle window is refreshed by traffic in EITHER direction, a write that makes
/// no progress for the idle window (or [`HBONE_UDP_WRITE_DEADLINE`] when that is
/// disabled) ends it as stalled, `revocation` ends it as revoked, and the caller
/// ends the CONNECT stream from the returned reason. It returns the same payload
/// totals, `(tunnel→destination, destination→tunnel)`, without the length
/// prefixes.
async fn relay_hbone_udp_via_node_waypoint<T, H>(
    mut tunnel: T,
    mut hop: H,
    idle: Option<Duration>,
    revocation: tokio_util::sync::CancellationToken,
) -> (u64, u64, HboneUdpRelayEnd)
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    H: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use crate::proxy::mesh_udp_frame::{ForwardEnd, FrameForwarder};
    use crate::socket_opts::monotonic_now_ms;
    use std::task::Poll;
    use tokio::io::AsyncWriteExt;

    let as_ms = |window: Duration| u64::try_from(window.as_millis()).unwrap_or(u64::MAX);
    let idle_ms = idle.map(as_ms);
    let stall_ms = as_ms(idle.unwrap_or(HBONE_UDP_WRITE_DEADLINE));

    let mut to_hop = FrameForwarder::new();
    let mut to_tunnel = FrameForwarder::new();
    let mut last_activity_ms = monotonic_now_ms();
    // One timer for the idle window and both write stalls, at a fraction of the
    // window (100ms..1s) as in `relay_hbone_udp`.
    let mut timer = tokio::time::interval(Duration::from_millis((stall_ms / 4).clamp(100, 1_000)));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let revoked = revocation.cancelled();
    tokio::pin!(revoked);

    let end = std::future::poll_fn(|cx| {
        // First, so nothing more is relayed once the fence has cut the tunnel.
        if std::future::Future::poll(revoked.as_mut(), cx).is_ready() {
            return Poll::Ready(HboneUdpRelayEnd::Revoked);
        }
        if let Poll::Ready(end) =
            to_hop.poll_forward(cx, &mut tunnel, &mut hop, &mut last_activity_ms)
        {
            return Poll::Ready(match end {
                ForwardEnd::ReaderClosed => HboneUdpRelayEnd::TunnelClosed,
                ForwardEnd::ReadFailed(kind) => HboneUdpRelayEnd::TunnelReadFailed(kind),
                ForwardEnd::WriteFailed(kind) => HboneUdpRelayEnd::NodeWaypointWriteFailed(kind),
            });
        }
        if let Poll::Ready(end) =
            to_tunnel.poll_forward(cx, &mut hop, &mut tunnel, &mut last_activity_ms)
        {
            return Poll::Ready(match end {
                ForwardEnd::ReaderClosed => HboneUdpRelayEnd::NodeWaypointClosed,
                ForwardEnd::ReadFailed(kind) => HboneUdpRelayEnd::NodeWaypointReadFailed(kind),
                ForwardEnd::WriteFailed(kind) => HboneUdpRelayEnd::TunnelWriteFailed(kind),
            });
        }
        while timer.poll_tick(cx).is_ready() {
            let now = monotonic_now_ms();
            // Before the idle check: a stalled write also stops the reads that
            // refresh the idle clock, and the stall is the cause.
            if to_hop
                .write_blocked_ms(now)
                .is_some_and(|blocked| blocked >= stall_ms)
            {
                return Poll::Ready(HboneUdpRelayEnd::NodeWaypointWriteStalled);
            }
            if to_tunnel
                .write_blocked_ms(now)
                .is_some_and(|blocked| blocked >= stall_ms)
            {
                return Poll::Ready(HboneUdpRelayEnd::TunnelWriteStalled);
            }
            if idle_ms.is_some_and(|idle_ms| now.saturating_sub(last_activity_ms) > idle_ms) {
                return Poll::Ready(HboneUdpRelayEnd::IdleTimeout);
            }
        }
        Poll::Pending
    })
    .await;

    // A completed relay half-closes the hop, so the NodeWaypoint sees an ordinary
    // end after the last datagram. Any other ending just drops the tunnel, which
    // cancels its stream.
    if !end.resets_stream() {
        let _ = hop.shutdown().await;
    }
    (to_hop.payload_bytes(), to_tunnel.payload_bytes(), end)
}

/// Answer a CONNECT whose proxy is bound to an upstream that has no target to
/// select, with the body and log phase that an ordinary HTTP request gets.
async fn reject_connect_without_upstream_target(
    state: &ProxyState,
    plugins: &[Arc<dyn Plugin>],
    ctx: &mut RequestContext,
    start_time: Instant,
    plugin_execution_ns: u64,
) -> Response<ProxyBody> {
    let reject = finalize_reject_response_with_after_proxy_hooks(
        plugins,
        ctx,
        StatusCode::SERVICE_UNAVAILABLE,
        Bytes::from_static(super::NO_UPSTREAM_TARGET_REJECT_BODY),
        HashMap::new(),
        false,
    )
    .await;
    log_rejected_request(
        plugins,
        ctx,
        reject.http_status.as_u16(),
        start_time,
        super::NO_UPSTREAM_TARGET_PHASE,
        plugin_execution_ns,
    )
    .await;
    ctx.terminal_record.mark_counted();
    record_request(state, reject.http_status.as_u16());
    build_response_from_normalized_reject(reject)
}

/// Shared INTERNAL_SERVER_ERROR reject for the HBONE UDP upgrade-handle
/// invariants (missing handle / buffered body), mirroring the byte-stream relay.
async fn hbone_udp_internal_error(
    state: &ProxyState,
    plugins: &[Arc<dyn Plugin>],
    ctx: &mut RequestContext,
    start_time: Instant,
    plugin_execution_ns: u64,
    phase: &'static str,
    body: &'static [u8],
) -> Response<ProxyBody> {
    error!(phase, "HBONE UDP relay invariant violated");
    let reject = finalize_reject_response_with_after_proxy_hooks(
        plugins,
        ctx,
        StatusCode::INTERNAL_SERVER_ERROR,
        Bytes::from_static(body),
        HashMap::new(),
        false,
    )
    .await;
    log_rejected_request(
        plugins,
        ctx,
        reject.http_status.as_u16(),
        start_time,
        phase,
        plugin_execution_ns,
    )
    .await;
    record_request(state, reject.http_status.as_u16());
    build_response_from_normalized_reject(reject)
}

#[cfg(test)]
mod tests {
    use super::{
        build_hbone_relay_summary, hbone_relay_body_outcome,
        inbound_hbone_relay_effective_destination_decision,
        inbound_ingress_relay_effective_destination_allowed,
        registered_pod_target_for_udp_destination, try_reserve_mesh_egress_udp_session,
    };
    use crate::config::types::{Proxy, UpstreamTarget};
    use crate::identity::spiffe::{SpiffeId, TrustDomain};
    use crate::modes::mesh::MESH_INBOUND_HBONE_RELAY_PROXY_ID;
    use crate::modes::mesh::MESH_INGRESS_HBONE_RELAY_PROXY_ID;
    use crate::modes::mesh::config::{
        AppProtocol, InboundRelayDenial, MeshConfig, ResolvedIngressListener, Workload,
        WorkloadPort, WorkloadSelector,
    };
    use crate::plugins::{Direction, RequestContext};
    use crate::proxy::tcp_proxy::{StreamFirstFailure, StreamIoSide};
    use crate::retry::ErrorClass;
    use std::collections::HashMap;
    use std::time::Instant;

    fn minimal_proxy() -> Proxy {
        serde_json::from_value(serde_json::json!({
            "id": "hbone-proxy",
            "name": "HBONE Proxy",
            "backend_host": "backend.example",
            "backend_port": 15008
        }))
        .expect("minimal proxy should deserialize")
    }

    fn target(host: &str, port: u16) -> UpstreamTarget {
        UpstreamTarget {
            host: host.to_string(),
            port,
            service_port_policy_key: None,
            weight: 1,
            tags: HashMap::new(),
            locality: None,
            path: None,
        }
    }

    #[test]
    fn external_udp_session_admission_enforces_cap_and_rolls_back_refusal() {
        let active = std::sync::atomic::AtomicU64::new(0);
        assert!(try_reserve_mesh_egress_udp_session(&active, 2));
        assert!(try_reserve_mesh_egress_udp_session(&active, 2));
        assert!(!try_reserve_mesh_egress_udp_session(&active, 2));
        assert_eq!(
            active.load(std::sync::atomic::Ordering::Relaxed),
            2,
            "a refused reservation must roll its optimistic increment back"
        );

        active.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        assert!(try_reserve_mesh_egress_udp_session(&active, 2));
        assert_eq!(active.load(std::sync::atomic::Ordering::Relaxed), 2);
    }

    /// Slice shaped like a Sidecar terminator: the pod's own workload record,
    /// plus the apply-path markers so the accepted local address and the
    /// own-network-namespace loopback shortcut both count as destinations.
    fn mesh_with_workload_port(port: u16) -> MeshConfig {
        let mut mesh = MeshConfig {
            inbound_relay_admits_accepted_local_address: true,
            inbound_relay_admits_loopback_namespace: true,
            ..MeshConfig::default()
        };
        mesh.workloads.push(Workload {
            spiffe_id: SpiffeId::new("spiffe://cluster.local/ns/default/sa/app").unwrap(),
            selector: WorkloadSelector::default(),
            service_name: "app".to_string(),
            service_namespace: None,
            addresses: vec!["10.1.2.3".to_string()],
            ports: vec![WorkloadPort {
                port,
                protocol: AppProtocol::Http,
                name: None,
            }],
            trust_domain: TrustDomain::new("cluster.local").unwrap(),
            namespace: "default".to_string(),
            network: None,
            cluster: None,
            weight: None,
            locality: None,
            service_account: None,
            pod_uid: None,
            node_waypoint: None,
            remote_provenance: false,
            mesh_transport: None,
        });
        // The per-address port bound the apply path projects for an own-pod
        // terminator (issue #4249): the own-address / loopback arms read it,
        // never the declared workload view.
        let own_address_ports =
            crate::modes::mesh::config::own_address_port_bounds_from_workloads(&mesh.workloads);
        mesh.inbound_relay_own_address_ports = own_address_ports;
        mesh
    }

    /// Issue #4150: the post-plugin re-check enforces the SAME
    /// terminator-ownership rule the synthesis-time guard applied, including the
    /// own-pod arm — so a route override cannot move the dial onto a workload
    /// this proxy does not terminate for, and a legitimate own-pod relay is not
    /// refused because the re-check lost the accepted local address.
    #[test]
    fn inbound_relay_effective_destination_guard_checks_route_override_target() {
        let mesh = mesh_with_workload_port(8080);
        let own_ip: std::net::IpAddr = "10.1.2.3".parse().expect("own pod IP");
        let mut proxy = minimal_proxy();
        proxy.id = MESH_INBOUND_HBONE_RELAY_PROXY_ID.to_string();
        proxy.backend_host = "127.0.0.1".to_string();
        proxy.backend_port = 8080;
        let decide = |override_target: Option<&UpstreamTarget>, local: Option<std::net::IpAddr>| {
            inbound_hbone_relay_effective_destination_decision(
                &proxy,
                override_target,
                Some(&mesh),
                local,
            )
        };

        assert_eq!(decide(None, Some(own_ip)), Ok(()));
        assert_eq!(
            decide(Some(&target("127.0.0.1", 8080)), Some(own_ip)),
            Ok(())
        );
        // The terminator's own pod address, reached on this socket.
        assert_eq!(
            decide(Some(&target("10.1.2.3", 8080)), Some(own_ip)),
            Ok(())
        );
        assert_eq!(
            decide(Some(&target("203.0.113.10", 8080)), Some(own_ip)),
            Err(InboundRelayDenial::AddressNotTerminated)
        );
        assert_eq!(
            decide(Some(&target("127.0.0.1", 9999)), Some(own_ip)),
            Err(InboundRelayDenial::PortNotDeclared)
        );
        // Without the accepted local address there is no own-pod proof, so even
        // loopback on a declared port fails closed.
        assert_eq!(
            decide(Some(&target("127.0.0.1", 8080)), None),
            Err(InboundRelayDenial::AddressNotTerminated)
        );
    }

    /// Issue #6110: a relay synthesized for a stream-family port cannot be moved
    /// onto a Sidecar HTTP application port by a route override; the
    /// post-plugin re-check refuses the effective destination.
    #[test]
    fn inbound_relay_effective_destination_guard_refuses_an_override_onto_an_http_app_port() {
        let mut mesh = mesh_with_workload_port(8080);
        mesh.workloads[0].ports.push(WorkloadPort {
            port: 6379,
            protocol: AppProtocol::Tcp,
            name: None,
        });
        mesh.inbound_relay_own_address_ports =
            crate::modes::mesh::config::own_address_port_bounds_from_workloads(&mesh.workloads);
        mesh.sidecar_inbound_http_app_ports = vec![8080];
        let own_ip: std::net::IpAddr = "10.1.2.3".parse().expect("own pod IP");
        let mut proxy = minimal_proxy();
        proxy.id = MESH_INBOUND_HBONE_RELAY_PROXY_ID.to_string();
        proxy.backend_host = "127.0.0.1".to_string();
        proxy.backend_port = 6379;
        let decide = |override_target: Option<&UpstreamTarget>| {
            inbound_hbone_relay_effective_destination_decision(
                &proxy,
                override_target,
                Some(&mesh),
                Some(own_ip),
            )
        };

        // The synthesized stream-family destination relays.
        assert_eq!(decide(None), Ok(()));
        assert_eq!(decide(Some(&target("10.1.2.3", 6379))), Ok(()));
        // An override onto the HTTP application port, by loopback or by the
        // own pod address, is refused after ownership is proven.
        assert_eq!(
            decide(Some(&target("127.0.0.1", 8080))),
            Err(InboundRelayDenial::HttpApplicationPort)
        );
        assert_eq!(
            decide(Some(&target("10.1.2.3", 8080))),
            Err(InboundRelayDenial::HttpApplicationPort)
        );
        // Ownership still decides first.
        assert_eq!(
            decide(Some(&target("203.0.113.10", 8080))),
            Err(InboundRelayDenial::AddressNotTerminated)
        );
    }

    /// Issue #3260: the Sidecar ingress CONNECT remap dials a `defaultEndpoint`
    /// that need not be a declared workload port, so it has its OWN post-plugin
    /// guard — strictly the exact declared mapping, and fail-closed without the
    /// stamped listener port that also drives `mesh_authz`.
    #[test]
    fn ingress_relay_effective_destination_guard_requires_the_exact_declared_mapping() {
        let mesh = MeshConfig {
            local_ingress_listeners: vec![ResolvedIngressListener {
                port: 16379,
                endpoint_host: "127.0.0.1".to_string(),
                endpoint_port: 6379,
                protocol: AppProtocol::Redis,
                endpoint_unix_path: None,
                endpoint_unix_h2c: false,
                owner_namespace: "default".to_string(),
                owner_service: "redis".to_string(),
                bind: None,
            }],
            sidecar_ingress_declared: true,
            local_workload_addresses: vec!["10.244.1.7".parse().unwrap()],
            ..MeshConfig::default()
        };
        let mut proxy = minimal_proxy();
        proxy.id = MESH_INGRESS_HBONE_RELAY_PROXY_ID.to_string();
        proxy.backend_host = "127.0.0.1".to_string();
        proxy.backend_port = 6379;

        assert!(inbound_ingress_relay_effective_destination_allowed(
            &proxy,
            None,
            Some(&mesh),
            Some(16379)
        ));
        // A route override / upstream selection outside the declared mapping.
        assert!(!inbound_ingress_relay_effective_destination_allowed(
            &proxy,
            Some(&target("127.0.0.1", 5432)),
            Some(&mesh),
            Some(16379)
        ));
        assert!(!inbound_ingress_relay_effective_destination_allowed(
            &proxy,
            Some(&target("10.0.0.5", 6379)),
            Some(&mesh),
            Some(16379)
        ));
        // A lost listener-port stamp is itself a refusal: without it there is no
        // mapping to re-check and `mesh_authz` could not authorize on it either.
        assert!(!inbound_ingress_relay_effective_destination_allowed(
            &proxy,
            None,
            Some(&mesh),
            None
        ));
        // Withdrawal between synthesis and dial.
        assert!(!inbound_ingress_relay_effective_destination_allowed(
            &proxy,
            None,
            Some(&MeshConfig::default()),
            Some(16379)
        ));
        let stale_listener_without_declaration = MeshConfig {
            local_ingress_listeners: mesh.local_ingress_listeners.clone(),
            ..MeshConfig::default()
        };
        assert!(!inbound_ingress_relay_effective_destination_allowed(
            &proxy,
            None,
            Some(&stale_listener_without_declaration),
            Some(16379)
        ));
    }

    #[test]
    fn udp_relay_registry_lookup_matches_destination_pod_ip() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("pod-a"),
            "/sys/fs/cgroup/pod-a\nipv4=10.0.0.5\nipv6=fd00::5\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("pod-b"),
            "/sys/fs/cgroup/pod-b\nipv4=10.0.0.6\n",
        )
        .unwrap();

        let v4 = registered_pod_target_for_udp_destination(
            dir.path().to_str().unwrap(),
            "10.0.0.5".parse().unwrap(),
        )
        .expect("v4 pod target");
        assert_eq!(v4.pod_uid, "pod-a");

        let v6 = registered_pod_target_for_udp_destination(
            dir.path().to_str().unwrap(),
            "fd00::5".parse().unwrap(),
        )
        .expect("v6 pod target");
        assert_eq!(v6.pod_uid, "pod-a");

        assert!(
            registered_pod_target_for_udp_destination(
                dir.path().to_str().unwrap(),
                "127.0.0.1".parse().unwrap(),
            )
            .is_none(),
            "loopback relay destinations must stay in the current netns"
        );
        assert!(
            registered_pod_target_for_udp_destination(
                dir.path().to_str().unwrap(),
                "10.0.0.7".parse().unwrap(),
            )
            .is_none()
        );
    }

    #[test]
    fn hbone_relay_body_outcome_reports_clean_completion() {
        assert_eq!(hbone_relay_body_outcome(None), (true, false, None));
    }

    #[test]
    fn hbone_relay_body_outcome_classifies_client_disconnect() {
        let failure: StreamFirstFailure = (
            Direction::ClientToBackend,
            ErrorClass::ConnectionReset,
            Some(StreamIoSide::Read),
            "client reset".to_string(),
        );

        assert_eq!(
            hbone_relay_body_outcome(Some(&failure)),
            (false, true, Some(ErrorClass::ConnectionReset))
        );
    }

    #[test]
    fn hbone_relay_body_outcome_preserves_backend_error_class() {
        let failure: StreamFirstFailure = (
            Direction::BackendToClient,
            ErrorClass::ConnectionReset,
            Some(StreamIoSide::Read),
            "backend reset".to_string(),
        );

        assert_eq!(
            hbone_relay_body_outcome(Some(&failure)),
            (false, false, Some(ErrorClass::ConnectionReset))
        );
    }

    /// `ReadWriteTimeout` (idle timeout) is never attributed to the client —
    /// it fires when neither side sends data, so `client_disconnected` must
    /// be `false`.
    #[test]
    fn hbone_relay_body_outcome_idle_timeout_not_client_disconnected() {
        let failure: StreamFirstFailure = (
            Direction::ClientToBackend,
            ErrorClass::ReadWriteTimeout,
            None,
            "idle timeout".to_string(),
        );

        let (body_completed, client_disconnected, body_error_class) =
            hbone_relay_body_outcome(Some(&failure));
        assert!(!body_completed);
        assert!(
            !client_disconnected,
            "idle timeout must not be attributed to the client"
        );
        assert_eq!(body_error_class, Some(ErrorClass::ReadWriteTimeout));
    }

    /// `BackendToClient` + `Write` means we could not write to the client —
    /// the client is gone, so `client_disconnected` must be `true`.
    #[test]
    fn hbone_relay_body_outcome_backend_to_client_write_is_client_disconnected() {
        let failure: StreamFirstFailure = (
            Direction::BackendToClient,
            ErrorClass::ConnectionReset,
            Some(StreamIoSide::Write),
            "write to client failed".to_string(),
        );

        let (body_completed, client_disconnected, body_error_class) =
            hbone_relay_body_outcome(Some(&failure));
        assert!(!body_completed);
        assert!(
            client_disconnected,
            "BackendToClient+Write means the client is gone"
        );
        assert_eq!(body_error_class, Some(ErrorClass::ConnectionReset));
    }

    #[test]
    fn build_hbone_relay_summary_records_relay_bytes_and_body_state() {
        let proxy = minimal_proxy();
        let mut ctx = RequestContext::new(
            "203.0.113.8".to_string(),
            "CONNECT".to_string(),
            "spiffe://cluster.local/ns/default/sa/backend".to_string(),
        );
        ctx.headers
            .insert("user-agent".to_string(), "hbone-client".to_string());
        ctx.metadata
            .insert("request_protocol".to_string(), "hbone".to_string());

        let summary = build_hbone_relay_summary(
            &proxy,
            &ctx,
            "CONNECT",
            "tcp://backend.example:15008".to_string(),
            Some("192.0.2.10".to_string()),
            Instant::now(),
            Instant::now(),
            3.5,
            2_000_000,
            123,
            456,
            false,
            true,
            Some(ErrorClass::ConnectionReset),
        );

        assert_eq!(summary.proxy_id.as_deref(), Some("hbone-proxy"));
        assert_eq!(summary.proxy_name.as_deref(), Some("HBONE Proxy"));
        assert_eq!(summary.http_method, "CONNECT");
        assert_eq!(
            summary.backend_target.as_deref(),
            Some("tcp://backend.example:15008")
        );
        assert_eq!(summary.backend_resolved_ip.as_deref(), Some("192.0.2.10"));
        assert!(summary.response_streamed);
        assert_eq!(summary.bytes_sent, 123);
        assert_eq!(summary.bytes_received, 456);
        assert!(!summary.body_completed);
        assert!(summary.client_disconnected);
        assert_eq!(summary.body_error_class, Some(ErrorClass::ConnectionReset));
        assert_eq!(
            summary.metadata.get("request_protocol").map(String::as_str),
            Some("hbone")
        );
        assert_eq!(summary.request_user_agent.as_deref(), Some("hbone-client"));
        // Issue #6769: built after the relay ended, so the delivery boundary is
        // observed for an interrupted relay and a completed one alike.
        assert_eq!(
            summary.response_delivery,
            crate::plugins::ResponseDelivery::Observed
        );
        let completed = build_hbone_relay_summary(
            &proxy,
            &ctx,
            "CONNECT",
            "tcp://backend.example:15008".to_string(),
            None,
            Instant::now(),
            Instant::now(),
            3.5,
            0,
            1,
            1,
            true,
            false,
            None,
        );
        assert!(completed.body_completed);
        assert!(!completed.client_disconnected);
        assert_eq!(
            completed.response_delivery,
            crate::plugins::ResponseDelivery::Observed
        );
    }

    // Issue #5765: the datagram relay reports WHY it ended. These drive the
    // private relay loop over an in-memory tunnel and check the reason the
    // transaction summary and the CONNECT stream's end are built from. The
    // wire end over a real HBONE CONNECT (issue #5781) is covered in
    // tests/integration/mesh_hbone_tests.rs.

    fn framed_datagram(payload: &[u8]) -> Vec<u8> {
        let mut out = bytes::BytesMut::new();
        crate::proxy::mesh_udp_frame::encode_datagram(&mut out, payload).expect("encode");
        out.to_vec()
    }

    async fn relay_socket_connected_to(dest: std::net::SocketAddr) -> tokio::net::UdpSocket {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind relay socket");
        socket.connect(dest).await.expect("connect relay socket");
        socket
    }

    // Unix only: Windows reports the ICMP port-unreachable as WSAECONNRESET on
    // a later recv, and only when `SIO_UDP_CONNRESET` is left enabled.
    #[cfg(unix)]
    #[tokio::test]
    async fn udp_relay_ended_by_refused_app_socket_reports_the_error() {
        use super::{HboneUdpRelayEnd, build_hbone_udp_relay_summary, relay_hbone_udp};
        use tokio::io::AsyncWriteExt;

        // The workload port stays RESERVED (so nothing else can bind it while
        // the test runs) but refuses the relay: a connected UDP socket accepts
        // datagrams only from its own peer, so the kernel finds no socket for
        // the relay's datagram and answers with ICMP port-unreachable, which
        // the connected relay socket surfaces on its next send or recv.
        let other = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind the placeholder's peer");
        let placeholder = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind placeholder");
        placeholder
            .connect(other.local_addr().expect("peer addr"))
            .await
            .expect("connect placeholder to its peer");
        let refused_addr = placeholder.local_addr().expect("placeholder addr");

        let socket = relay_socket_connected_to(refused_addr).await;
        let (mut client, tunnel) = tokio::io::duplex(64 * 1024);
        let relay = tokio::spawn(relay_hbone_udp(
            tunnel,
            socket,
            None,
            tokio_util::sync::CancellationToken::new(),
        ));

        // Keep sending until the relay ends so the test does not depend on
        // when the ICMP error arrives.
        let datagram = framed_datagram(b"ping");
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while !relay.is_finished() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the relay never observed the refused workload socket"
            );
            if client.write_all(&datagram).await.is_err() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let (bytes_to_app, bytes_to_tunnel, end) = relay.await.expect("relay task");

        assert!(
            matches!(
                end,
                HboneUdpRelayEnd::AppSendFailed(_) | HboneUdpRelayEnd::AppRecvFailed(_)
            ),
            "a refused workload socket must end the relay as an app-socket error, got {end:?}"
        );
        assert_eq!(end.error_class(), Some(ErrorClass::ConnectionRefused));
        assert!(!end.client_disconnected());

        // The transaction line `handle_hbone_udp_request` writes for this
        // ending: an errored tunnel, not a completed one.
        let ctx = RequestContext::new(
            "203.0.113.8".to_string(),
            "CONNECT".to_string(),
            refused_addr.to_string(),
        );
        let summary = build_hbone_udp_relay_summary(
            &minimal_proxy(),
            &ctx,
            "CONNECT",
            format!("udp://{refused_addr}"),
            None,
            Instant::now(),
            Instant::now(),
            0.5,
            0,
            bytes_to_app,
            bytes_to_tunnel,
            end,
        );
        assert!(!summary.body_completed);
        assert!(!summary.client_disconnected);
        assert_eq!(
            summary.body_error_class,
            Some(ErrorClass::ConnectionRefused)
        );
        assert_eq!(
            summary
                .metadata
                .get(super::HBONE_UDP_TERMINATION_METADATA_KEY)
                .map(String::as_str),
            Some(end.as_str())
        );
        drop(placeholder);
        drop(other);
    }

    #[test]
    fn udp_relay_summary_marks_only_clean_endings_completed() {
        use super::{HboneUdpRelayEnd, build_hbone_udp_relay_summary};
        use std::io::ErrorKind;

        let ctx = RequestContext::new(
            "203.0.113.8".to_string(),
            "CONNECT".to_string(),
            "10.0.0.7:5353".to_string(),
        );
        let summary_for = |end: HboneUdpRelayEnd| {
            build_hbone_udp_relay_summary(
                &minimal_proxy(),
                &ctx,
                "CONNECT",
                "udp://10.0.0.7:5353".to_string(),
                None,
                Instant::now(),
                Instant::now(),
                0.5,
                0,
                12,
                34,
                end,
            )
        };
        let termination = |summary: &crate::plugins::TransactionSummary| {
            summary
                .metadata
                .get(super::HBONE_UDP_TERMINATION_METADATA_KEY)
                .cloned()
        };

        let closed = summary_for(HboneUdpRelayEnd::TunnelClosed);
        assert!(closed.body_completed);
        assert_eq!(closed.body_error_class, None);
        assert_eq!(termination(&closed).as_deref(), Some("tunnel_closed"));

        let idle = summary_for(HboneUdpRelayEnd::IdleTimeout);
        assert!(idle.body_completed);
        assert_eq!(termination(&idle).as_deref(), Some("idle_timeout"));

        let refused_end = HboneUdpRelayEnd::AppSendFailed(ErrorKind::ConnectionRefused);
        let refused = summary_for(refused_end);
        assert!(!refused.body_completed);
        assert!(!refused.client_disconnected);
        assert_eq!(
            refused.body_error_class,
            Some(ErrorClass::ConnectionRefused)
        );
        assert_eq!(termination(&refused).as_deref(), Some("app_send_error"));
        assert_eq!(refused.bytes_sent, 12);
        assert_eq!(refused.bytes_received, 34);

        let reset_end = HboneUdpRelayEnd::TunnelReadFailed(ErrorKind::ConnectionReset);
        let reset = summary_for(reset_end);
        assert!(!reset.body_completed);
        assert!(reset.client_disconnected);
        assert_eq!(reset.body_error_class, Some(ErrorClass::ClientDisconnect));
        assert_eq!(termination(&reset).as_deref(), Some("tunnel_read_error"));

        let fenced = summary_for(HboneUdpRelayEnd::Revoked);
        assert!(!fenced.body_completed);
        assert_eq!(fenced.body_error_class, Some(ErrorClass::ConnectionClosed));
        assert_eq!(termination(&fenced).as_deref(), Some("revoked"));
    }

    #[tokio::test]
    async fn udp_relay_ended_by_tunnel_close_is_clean() {
        use super::{HboneUdpRelayEnd, relay_hbone_udp};
        use tokio::io::AsyncWriteExt;

        let workload = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind workload");
        let workload_addr = workload.local_addr().expect("workload addr");
        let socket = relay_socket_connected_to(workload_addr).await;
        let wait = std::time::Duration::from_secs(10);
        let (mut client, tunnel) = tokio::io::duplex(64 * 1024);
        let relay = tokio::spawn(relay_hbone_udp(
            tunnel,
            socket,
            None,
            tokio_util::sync::CancellationToken::new(),
        ));

        client
            .write_all(&framed_datagram(b"ping"))
            .await
            .expect("write datagram");
        let mut buf = [0_u8; 64];
        let received = tokio::time::timeout(wait, workload.recv(&mut buf))
            .await
            .expect("workload receives the datagram")
            .expect("workload recv");
        assert_eq!(&buf[..received], b"ping");
        client.shutdown().await.expect("half-close the tunnel");

        let (bytes_to_app, _, end) = tokio::time::timeout(wait, relay)
            .await
            .expect("relay ends")
            .expect("relay task");
        assert_eq!(end, HboneUdpRelayEnd::TunnelClosed);
        assert_eq!(end.error_class(), None);
        assert_eq!(bytes_to_app, 4);
    }

    #[tokio::test]
    async fn udp_relay_ended_by_idle_expiry_is_clean() {
        use super::{HboneUdpRelayEnd, relay_hbone_udp};

        let workload = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind workload");
        let workload_addr = workload.local_addr().expect("workload addr");
        let socket = relay_socket_connected_to(workload_addr).await;
        let (_client, tunnel) = tokio::io::duplex(64 * 1024);

        let (_, _, end) = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            relay_hbone_udp(
                tunnel,
                socket,
                Some(std::time::Duration::from_millis(200)),
                tokio_util::sync::CancellationToken::new(),
            ),
        )
        .await
        .expect("idle relay ends");
        assert_eq!(end, HboneUdpRelayEnd::IdleTimeout);
        assert_eq!(end.error_class(), None);
    }

    #[test]
    fn udp_relay_end_reasons_are_distinct_and_classified() {
        use super::HboneUdpRelayEnd;
        use std::io::ErrorKind;

        let ends = [
            HboneUdpRelayEnd::TunnelClosed,
            HboneUdpRelayEnd::IdleTimeout,
            HboneUdpRelayEnd::Revoked,
            HboneUdpRelayEnd::TunnelReadFailed(ErrorKind::ConnectionReset),
            HboneUdpRelayEnd::TunnelWriteFailed(ErrorKind::BrokenPipe),
            HboneUdpRelayEnd::TunnelWriteStalled,
            HboneUdpRelayEnd::AppSendFailed(ErrorKind::ConnectionRefused),
            HboneUdpRelayEnd::AppRecvFailed(ErrorKind::ConnectionRefused),
            HboneUdpRelayEnd::NodeWaypointClosed,
            HboneUdpRelayEnd::NodeWaypointReadFailed(ErrorKind::ConnectionReset),
            HboneUdpRelayEnd::NodeWaypointWriteFailed(ErrorKind::BrokenPipe),
            HboneUdpRelayEnd::NodeWaypointWriteStalled,
        ];
        let labels: std::collections::HashSet<&str> = ends.iter().map(|end| end.as_str()).collect();
        assert_eq!(labels.len(), ends.len(), "labels must be distinct");
        for end in ends {
            let clean = matches!(
                end,
                HboneUdpRelayEnd::TunnelClosed
                    | HboneUdpRelayEnd::IdleTimeout
                    | HboneUdpRelayEnd::NodeWaypointClosed
            );
            assert_eq!(end.error_class().is_none(), clean, "{end:?}");
            // Issues #5781, #5858: every ending but a peer close or idle
            // expiry resets the CONNECT stream.
            assert_eq!(end.resets_stream(), !clean, "{end:?}");
        }

        let refused = HboneUdpRelayEnd::AppSendFailed(ErrorKind::ConnectionRefused);
        assert_eq!(refused.error_class(), Some(ErrorClass::ConnectionRefused));
        assert_eq!(refused.io_error_kind(), Some(ErrorKind::ConnectionRefused));
        assert_eq!(
            HboneUdpRelayEnd::TunnelWriteStalled.error_class(),
            Some(ErrorClass::ReadWriteTimeout)
        );
        assert_eq!(
            HboneUdpRelayEnd::Revoked.error_class(),
            Some(ErrorClass::ConnectionClosed)
        );
        let tunnel_read = HboneUdpRelayEnd::TunnelReadFailed(ErrorKind::ConnectionReset);
        assert_eq!(
            tunnel_read.error_class(),
            Some(ErrorClass::ClientDisconnect)
        );
        assert!(tunnel_read.client_disconnected());

        // A broken NodeWaypoint hop is an established tunnel that ended, never
        // a refused connect and never the client's fault.
        for (end, class) in [
            (
                HboneUdpRelayEnd::NodeWaypointReadFailed(ErrorKind::ConnectionReset),
                ErrorClass::ConnectionReset,
            ),
            (
                HboneUdpRelayEnd::NodeWaypointReadFailed(ErrorKind::ConnectionAborted),
                ErrorClass::ConnectionClosed,
            ),
            (
                HboneUdpRelayEnd::NodeWaypointWriteFailed(ErrorKind::BrokenPipe),
                ErrorClass::ConnectionClosed,
            ),
            (
                HboneUdpRelayEnd::NodeWaypointWriteStalled,
                ErrorClass::ReadWriteTimeout,
            ),
        ] {
            assert_eq!(end.error_class(), Some(class), "{end:?}");
            assert!(!end.client_disconnected(), "{end:?}");
        }
    }

    // Issue #8087: the same relay contract when the destination is reached
    // through its NodeWaypoint. In-memory tunnels on both sides; the end-to-end
    // hop over real HBONE is covered in
    // tests/integration/mesh_service_waypoint_tests/l7_termination.rs.

    type HopRelay = tokio::task::JoinHandle<(u64, u64, super::HboneUdpRelayEnd)>;

    /// A running NodeWaypoint-hop relay plus the client's and the NodeWaypoint's
    /// ends of its two tunnels, each `capacity` bytes deep.
    fn spawn_hop_relay(
        capacity: usize,
        idle: Option<std::time::Duration>,
        revocation: tokio_util::sync::CancellationToken,
    ) -> (tokio::io::DuplexStream, tokio::io::DuplexStream, HopRelay) {
        let (client, tunnel) = tokio::io::duplex(capacity);
        let (hop, node_waypoint) = tokio::io::duplex(capacity);
        let relay = tokio::spawn(super::relay_hbone_udp_via_node_waypoint(
            tunnel, hop, idle, revocation,
        ));
        (client, node_waypoint, relay)
    }

    async fn hop_relay_end(relay: HopRelay) -> (u64, u64, super::HboneUdpRelayEnd) {
        tokio::time::timeout(std::time::Duration::from_secs(10), relay)
            .await
            .expect("the relay ends")
            .expect("relay task")
    }

    #[tokio::test]
    async fn udp_hop_relay_forwards_both_ways_and_ends_with_the_tunnel() {
        use super::HboneUdpRelayEnd;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut client, mut node_waypoint, relay) =
            spawn_hop_relay(64 * 1024, None, tokio_util::sync::CancellationToken::new());

        // Two datagrams in one write, then a third cut in half on the wire: the
        // relay forwards framed bytes, so neither changes what arrives.
        let mut request = framed_datagram(b"ping");
        request.extend_from_slice(&framed_datagram(b""));
        let split = framed_datagram(b"second");
        client.write_all(&request).await.expect("first datagrams");
        client.write_all(&split[..3]).await.expect("first half");
        client.write_all(&split[3..]).await.expect("second half");
        request.extend_from_slice(&split);
        let mut arrived = vec![0_u8; request.len()];
        node_waypoint
            .read_exact(&mut arrived)
            .await
            .expect("framed datagrams at the NodeWaypoint");
        assert_eq!(arrived, request, "framed bytes pass through unchanged");

        let reply = framed_datagram(b"pong!");
        node_waypoint.write_all(&reply).await.expect("reply");
        let mut returned = vec![0_u8; reply.len()];
        client
            .read_exact(&mut returned)
            .await
            .expect("framed reply at the client");
        assert_eq!(returned, reply);

        client.shutdown().await.expect("half-close the tunnel");
        let (bytes_to_app, bytes_to_tunnel, end) = hop_relay_end(relay).await;
        assert_eq!(end, HboneUdpRelayEnd::TunnelClosed);
        assert_eq!(bytes_to_app, 10, "payload only, without length prefixes");
        assert_eq!(bytes_to_tunnel, 5);
        // The hop is half-closed, so the NodeWaypoint sees an ordinary end.
        let trailing = node_waypoint
            .read_to_end(&mut Vec::new())
            .await
            .expect("clean end at the NodeWaypoint");
        assert_eq!(trailing, 0);
    }

    #[tokio::test]
    async fn udp_hop_relay_ends_when_the_node_waypoint_does() {
        use super::HboneUdpRelayEnd;
        use tokio::io::AsyncWriteExt;

        let (_client, mut node_waypoint, relay) =
            spawn_hop_relay(1024, None, tokio_util::sync::CancellationToken::new());
        node_waypoint.shutdown().await.expect("NodeWaypoint ends");
        let (_, _, end) = hop_relay_end(relay).await;
        assert_eq!(end, HboneUdpRelayEnd::NodeWaypointClosed);
    }

    #[tokio::test]
    async fn udp_hop_relay_ends_on_revocation_and_on_idle_expiry() {
        use super::HboneUdpRelayEnd;

        let revocation = tokio_util::sync::CancellationToken::new();
        let (_client, _node_waypoint, relay) = spawn_hop_relay(1024, None, revocation.clone());
        revocation.cancel();
        let (_, _, end) = hop_relay_end(relay).await;
        assert_eq!(end, HboneUdpRelayEnd::Revoked);

        let (_client, _node_waypoint, relay) = spawn_hop_relay(
            1024,
            Some(std::time::Duration::from_millis(200)),
            tokio_util::sync::CancellationToken::new(),
        );
        let (_, _, end) = hop_relay_end(relay).await;
        assert_eq!(end, HboneUdpRelayEnd::IdleTimeout);
    }

    /// A side that stops reading ends the relay after the write deadline, named
    /// after the side that stalled. The idle window is that deadline.
    #[tokio::test]
    async fn udp_hop_relay_reports_which_side_stalled() {
        use super::HboneUdpRelayEnd;
        use tokio::io::AsyncWriteExt;

        let idle = std::time::Duration::from_millis(400);
        for (node_waypoint_stalls, expected) in [
            (true, HboneUdpRelayEnd::NodeWaypointWriteStalled),
            (false, HboneUdpRelayEnd::TunnelWriteStalled),
        ] {
            // One datagram larger than the stalled side's 64-byte window, so its
            // write can never complete.
            let (mut client, mut node_waypoint, relay) =
                spawn_hop_relay(64, Some(idle), tokio_util::sync::CancellationToken::new());
            let sender = if node_waypoint_stalls {
                &mut client
            } else {
                &mut node_waypoint
            };
            // Bounded by the relay's own end, which closes this pipe.
            let datagram = framed_datagram(&[7_u8; 4096]);
            let (_, relayed) = tokio::join!(sender.write_all(&datagram), hop_relay_end(relay));
            assert_eq!(relayed.2, expected);
            assert_eq!((relayed.0, relayed.1), (0, 0), "no datagram was delivered");
        }
    }
}
