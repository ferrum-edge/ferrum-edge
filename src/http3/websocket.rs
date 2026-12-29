//! HTTP/3 WebSocket bridging — RFC 9220 Extended CONNECT.
//!
//! [RFC 9220](https://www.rfc-editor.org/rfc/rfc9220) bootstraps a
//! WebSocket session over HTTP/3 using Extended CONNECT, the same
//! mechanism RFC 8441 defines for HTTP/2:
//!
//! 1. Server advertises `SETTINGS_ENABLE_CONNECT_PROTOCOL`
//!    (controlled by `FERRUM_HTTP3_WEBSOCKET_ENABLED`, default on; wired
//!    in `src/http3/server.rs::handle_h3_connection`).
//! 2. Client sends `:method = CONNECT` + `:protocol = "websocket"` +
//!    `:scheme = "https"` + `:authority = ...` + `:path = ...` on a
//!    new bidirectional QUIC stream.
//! 3. Server replies with `:status = 200` (no Upgrade / Sec-WebSocket-Accept
//!    headers — those are HTTP/1.1 only). The HTTP/3 DATA frames on the
//!    same stream now carry WebSocket protocol bytes.
//!
//! ## Architecture
//!
//! The gateway does not speak HTTP/3 to WebSocket *backends* (browsers,
//! Node `ws`, and every common backend library still bootstrap WebSocket
//! over HTTP/1.1 or HTTP/2). Instead the H3 frontend bridges to the same
//! HTTP/1.1-Upgrade backend code the H1/H2 frontends use — same
//! `connect_websocket_backend`, same `WebSocketStream` over
//! `MaybeTlsStream<TcpStream>`, same per-frame plugin pipeline, same
//! disconnect bookkeeping. Only the bytes-on-the-wire transport on the
//! *frontend* differs.
//!
//! The H3 RequestStream halves (after `.split()`) are bridged to a
//! tokio `DuplexStream` via two pump tasks:
//!
//! ```text
//!   QUIC stream (h3 frontend)         WebSocket backend (H1 Upgrade)
//!   ─────────────────────────         ──────────────────────────────
//!   RequestStream::send_data    ◄──── h3_send pump ◄── DuplexStream::write
//!   RequestStream::recv_data    ────► h3_recv pump ──► DuplexStream::read
//!                                                       │
//!                                                       ▼
//!                                  WebSocketStream<DuplexStream>
//!                                  (parses WS frames, runs plugin pipeline)
//!                                                       │
//!                                                       ▼
//!                                  run_websocket_proxy (generic over C)
//!                                                       │
//!                                                       ▼
//!                                  WebSocketStream<MaybeTlsStream<TcpStream>>
//! ```
//!
//! `run_websocket_proxy` (in `src/proxy/mod.rs`) is generic over the
//! client transport `C: AsyncRead + AsyncWrite + Unpin + Send + 'static`.
//! The H1/H2 path passes `TokioIo::new(upgraded)`; this module passes
//! the duplex half. Everything downstream — frame parsing, `on_ws_frame`
//! hooks, `on_ws_disconnect` hooks, cancellation, first-failure
//! attribution, frame counting — is identical to the H1/H2 path.
//!
//! ## Buffer sizing
//!
//! The duplex bridge uses a 64 KiB internal buffer
//! (`H3_WS_DUPLEX_BUFFER_BYTES`) plus a 16 KiB scratch buffer on the
//! send pump (`H3_WS_SEND_PUMP_READ_BUFFER_BYTES`). The duplex is large
//! enough that small WebSocket frames don't cause excessive context
//! switching on the pump tasks; the scratch buffer is intentionally
//! smaller because bytes are copied into `Bytes` immediately before
//! `send_data()`. Frame size is independently bounded by
//! `FERRUM_MAX_WEBSOCKET_FRAME_SIZE_BYTES` enforced by the WebSocket
//! framer, not the bridge buffers.
//!
//! ## Frame masking
//!
//! RFC 9220 §3 adopts RFC 8441's Extended CONNECT mechanism unchanged, and
//! RFC 8441 §5 says the peers "proceed with the WebSocket Protocol [RFC6455]
//! using the ... stream from the CONNECT transaction as if it were the TCP
//! connection". Neither document mentions masking, so RFC 6455 §5.1 still
//! governs: client-to-server frames MUST be masked and a server MUST close on
//! an unmasked one. H3 is therefore identical to H1 and H2 here — the pumps
//! relay bytes verbatim and the shared framer in `run_websocket_proxy` unmasks
//! compliant frames and rejects unmasked ones with close code 1002.
//!
//! There is no HTTP/3 masking exemption. Earlier revisions attributed one to
//! "RFC 9220 §5" (which is IANA Considerations) and rejected masked client
//! frames outright, breaking every standards-compliant client (issue #5011).
//!
//! ## Tunnel mode
//!
//! `FERRUM_WEBSOCKET_TUNNEL_MODE` does not apply to H3 — there is no raw
//! TCP underneath QUIC, and the H3-side bytes already pass through the
//! pump tasks regardless. Operators who enabled tunnel mode for H1/H2
//! throughput get H3 frame-parsing semantics automatically — frame-level
//! plugins (`on_ws_frame`, `ws_rate_limit`, `ws_message_size_limiting`,
//! `ws_frame_logging`) work on H3 sessions whether or not tunnel mode is set
//! globally. The one exception is a `websocket_permessage_deflate:
//! passthrough` session that actually negotiated the extension (issue #5769):
//! its RSV1-compressed frames cannot pass the frame parser, so it is relayed
//! as raw bytes between the duplex half and the backend. The offer is only
//! forwarded when no plugin on the chain requires the parsed relay. A
//! `terminate` session is the opposite: it always frame-parses, over
//! transports that inflate each leg's compressed frames beneath the framer.
//!
//! ## Circuit breaker + load balancer accounting
//!
//! The H3 path applies the same circuit-breaker + load-balancer
//! accounting as the H1/H2 path so backend isolation and target-level
//! connection counts stay consistent across frontends:
//!
//! - Backend dial or handshake failure → `settle(ticket, Failure { 502 or 504,
//!   is_pre_wire })` using the same `request_reached_wire` boundary as the
//!   H1/H2 retry loop. A class without a backend-health signal (the
//!   `maxConnections` ceiling, egress policy) settles `Neutral`.
//! - A backend's own `3xx`-`5xx` answer to the upgrade is settled by its status
//!   and does NOT charge passive health as a connect-class failure.
//! - Successful 200 upgrade response → `settle(ticket, Success)`
//!   so a half-open probe that bootstraps a WebSocket counts as a
//!   recovery sample.
//! - Pre-wire backend connect failures honor the proxy retry policy and
//!   rotate upstream targets using the same load-balancer snapshot as the
//!   H1/H2 WebSocket path. Backend-side upgrade rejections are post-wire
//!   and are not retried.
//! - `LoadBalancerConnectionGuard` is captured for the session lifetime;
//!   it increments the final selected target's connection counter on
//!   construction and decrements on drop, so a long-lived H3 WebSocket
//!   session correctly weights least-connection load balancing.
//!
//! ## Graceful shutdown
//!
//! The caller transfers its request-side `RequestGuard` to this module.
//! After WebSocket connection-limit admission succeeds, the H3 WS session
//! captures a fresh `ConnectionGuard` (the same RAII type the H1/H2 path
//! uses for its long-lived sessions) and then drops the request guard.
//! That handoff keeps backend handshake failures visible to overload
//! pressure and `SIGTERM` drain while avoiding counting an established,
//! long-lived upgraded socket as an active request.
//!
//! Process shutdown is observed through `RequestContext::websocket_shutdown_rx`
//! (cloned from the H3 connection's process watch, issue #4429) so drain can
//! emit Close `1001` (`Away`, `"gateway draining"`) during the H3 listener's
//! GOAWAY window. `OverloadState::wait_for_drain_start` remains the backstop
//! after `begin_shutdown_drain`.
//!
//! ## 0-RTT
//!
//! Extended CONNECT is NOT a default 0-RTT method — operators who
//! enable QUIC early data via `FERRUM_TLS_EARLY_DATA_METHODS` must
//! opt in by listing `CONNECT` explicitly. The gateway forwards
//! `Early-Data: 1` to the backend on 0-RTT replays as documented in
//! the global H3 architecture section; backends decide whether to
//! honor or reject WebSocket upgrades carried in early data.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};
use h3::server::RequestStream;
use http::{Response, StatusCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{debug, error, info, warn};

use crate::config::types::{Proxy, UpstreamTarget};
use crate::http3::frontend_stream::H3FrontendStream;
use crate::load_balancer::LoadBalancer;
use crate::plugins::{
    BackendAdmissionOutcome, BackendAdmissionPermitSet, Plugin, ProxyProtocol, RequestContext,
    TransactionSummary,
};
use crate::proxy::mesh_egress_observability::annotate_mesh_attempt;
use crate::proxy::{ProxyState, WsSessionMeta};
use crate::request_epoch::RequestEpoch;
use crate::retry;

/// Internal buffer size for the H3 ↔ WebSocket-framer duplex bridge.
/// See module-level docs for rationale.
const H3_WS_DUPLEX_BUFFER_BYTES: usize = 64 * 1024;

/// Scratch read buffer for the send pump. This is deliberately smaller
/// than the duplex capacity because each read is immediately copied into
/// an h3 DATA `Bytes`; keeping it at 16 KiB caps per-session bridge memory
/// while still batching small frames.
const H3_WS_SEND_PUMP_READ_BUFFER_BYTES: usize = 16 * 1024;
const H3_WS_PUMP_DRAIN_GRACE: Duration = Duration::from_secs(30);
/// Bound on the receive pump's own exit after teardown signals it (issue
/// #7188). The pump halts the client's request direction synchronously on the
/// signal, so this only bounds a pump parked in a duplex write.
const H3_WS_RECV_PUMP_HALT_GRACE: Duration = Duration::from_secs(1);

struct AbortOnDropJoinHandle<T = ()> {
    handle: Option<tokio::task::JoinHandle<T>>,
}

impl<T> AbortOnDropJoinHandle<T> {
    fn new(handle: tokio::task::JoinHandle<T>) -> Self {
        Self {
            handle: Some(handle),
        }
    }
}

/// Client-side transport verdict of the H3 WebSocket send pump: `None` when
/// every byte the framer produced was handed to QUIC and the stream finished,
/// otherwise the class of the first failed DATA write or FIN.
type H3WsSendPumpOutcome = Option<retry::ErrorClass>;

/// Classify a failed send-pump write (DATA or FIN) toward the client with the
/// same evidence rules the request-read path uses: a peer reset /
/// `STOP_SENDING` or a client-closed connection is the client going away, an
/// H3 framing violation is a protocol error, and anything gateway-side or
/// unobservable is a closed connection. A client that stopped reading for the
/// whole write-stall window is a write timeout, as a pump that outlives its
/// drain grace is.
fn classify_h3_ws_send_error(error: &h3::error::StreamError) -> retry::ErrorClass {
    use crate::http3::stream_util::{H3RequestReadFailure, classify_h3_request_read_error};
    if crate::proxy::client_write_stall::is_client_write_stall(error) {
        return retry::ErrorClass::ReadWriteTimeout;
    }
    match classify_h3_request_read_error(error) {
        H3RequestReadFailure::ClientAbort => retry::ErrorClass::ClientDisconnect,
        H3RequestReadFailure::Malformed => retry::ErrorClass::ProtocolError,
        H3RequestReadFailure::GatewayTerminated => retry::ErrorClass::ConnectionClosed,
    }
}

/// Settle the send pump for the shared relay's disconnect record.
///
/// Awaited by the framed relay after it dropped the client duplex (the pump's
/// end-of-stream signal) and before `on_ws_disconnect`, so a QUIC write/FIN
/// failure after the framer accepted the final Close is attributed to the
/// session instead of being lost behind a clean terminal record. Bounded by
/// `drain_grace`: a pump still blocked (for example in client flow control)
/// when the grace expires is aborted and recorded as a write timeout, which
/// keeps it distinguishable from a transport error. Every attribution is
/// `BackendToClient` + `Write`: the pump only carries gateway→client bytes.
/// Takes the handle out of `send_pump` once it resolves, so the caller's
/// later [`wait_for_h3_ws_pump`] is a no-op instead of a second grace.
async fn settle_h3_ws_send_pump(
    proxy_id: &str,
    send_pump: &mut AbortOnDropJoinHandle<H3WsSendPumpOutcome>,
    drain_grace: Duration,
) -> Option<crate::proxy::WsRelayFailure> {
    let waited = match send_pump.handle.as_mut() {
        Some(handle) => tokio::time::timeout(drain_grace, handle).await,
        None => return None,
    };
    let class = match waited {
        // A cancelled/panicked pump task carries no transport evidence.
        Ok(joined) => {
            send_pump.handle = None;
            joined.ok().flatten()
        }
        Err(_) => {
            warn!(
                proxy_id = %proxy_id,
                drain_grace_seconds = drain_grace.as_secs(),
                "H3 WS send pump drain grace expired; aborting pump"
            );
            if let Some(handle) = send_pump.handle.take() {
                handle.abort();
                let _ = handle.await;
            }
            Some(retry::ErrorClass::ReadWriteTimeout)
        }
    }?;
    Some((
        crate::plugins::Direction::BackendToClient,
        class,
        Some(crate::proxy::tcp_proxy::StreamIoSide::Write),
    ))
}

async fn wait_for_h3_ws_pump<T>(
    proxy_id: &str,
    pump: &'static str,
    mut pump_handle: AbortOnDropJoinHandle<T>,
    drain_grace: Duration,
) {
    let Some(mut handle) = pump_handle.handle.take() else {
        return;
    };
    if tokio::time::timeout(drain_grace, &mut handle)
        .await
        .is_err()
    {
        warn!(
            proxy_id = %proxy_id,
            pump,
            drain_grace_ms = drain_grace.as_millis() as u64,
            "H3 WS pump drain grace expired; aborting pump"
        );
        handle.abort();
        let _ = handle.await;
    }
}

impl<T> Drop for AbortOnDropJoinHandle<T> {
    fn drop(&mut self) {
        if let Some(handle) = &self.handle {
            handle.abort();
        }
    }
}

/// Convert any `h3::quic::RecvStream` `impl Buf` chunk into an owned
/// `Bytes` value. The h3 API returns `Result<Option<impl Buf>, ...>` —
/// `impl Buf` is opaque, so we materialise it before crossing the
/// task / channel boundary.
#[inline]
fn buf_into_bytes<B: Buf>(mut buf: B) -> Bytes {
    let len = buf.remaining();
    buf.copy_to_bytes(len)
}

/// Strip hop-by-hop headers and HTTP/1.1 WebSocket handshake artefacts
/// before forwarding the WebSocket request to the backend.
///
/// The shared predicate is the one the H1/H2 collector
/// (`crate::proxy::collect_forwardable_websocket_headers`) also applies:
/// `headers::is_websocket_backend_request_strip_header` (the canonical backend
/// request strip set, the WebSocket handshake set, and the consumer-assertion
/// namespace). The H3-only arms stay here: a client `early-data` is replaced by the gateway's
/// own value on 0-RTT, and H3 pseudo-headers never become HTTP/1.1 fields. The
/// H1/H2 `Connection`-nomination strip does not apply: `Connection` is
/// malformed on H3 (RFC 9114 §4.2) and ingress confinement runs first.
pub(crate) fn collect_forwardable_h3_headers(
    headers: &HashMap<String, String>,
    is_early_data: bool,
) -> Vec<(String, String)> {
    /// H3-only names: never forwarded from the client. RFC 8470 §5.2
    /// `early-data` is the other H3-only arm: clients do not set it, so the
    /// gateway strips every inbound spelling a backend reads as it
    /// (`headers::is_early_data_request_header`, issue #8053) and injects its
    /// authoritative value below.
    const H3_ONLY: &[&str] = &[
        // H3 pseudo-headers that may still be present in the
        // header map produced upstream — never forward.
        ":method",
        ":scheme",
        ":authority",
        ":path",
        ":protocol",
        ":status",
    ];

    let mut out: Vec<(String, String)> = headers
        .iter()
        .filter_map(|(name, value)| {
            let lower = name.to_ascii_lowercase();
            if crate::proxy::headers::is_websocket_backend_request_strip_header(&lower)
                || crate::proxy::headers::is_early_data_request_header(&lower)
                || H3_ONLY.contains(&lower.as_str())
            {
                return None;
            }
            Some((lower, value.clone()))
        })
        .collect();

    if is_early_data {
        out.push(("early-data".to_string(), "1".to_string()));
    }

    out
}

/// Insert or replace a header in the forwardable list, removing any existing
/// case-insensitive match first so a reserved name cannot appear twice. Mirrors
/// `proxy::push_forwardable_header_override` on the H1/H2 path.
fn push_h3_forwardable_header_override(
    headers: &mut Vec<(String, String)>,
    name: &str,
    value: String,
) {
    headers.retain(|(existing, _)| !existing.eq_ignore_ascii_case(name));
    headers.push((name.to_string(), value));
}

/// Write a small JSON error body on the H3 stream and finish.
pub(crate) async fn send_h3_error_body<S>(
    stream: &mut RequestStream<S, Bytes>,
    status: StatusCode,
    body: &'static str,
    initial_response_header_policy_plugins: &[Arc<dyn Plugin>],
) where
    S: h3::quic::RecvStream + h3::quic::SendStream<Bytes>,
{
    send_h3_reject_body(
        stream,
        status,
        // `&'static str` literal: `from_static` keeps this allocation-free.
        Bytes::from_static(body.as_bytes()),
        HashMap::new(),
        initial_response_header_policy_plugins,
    )
    .await;
}

/// [`send_h3_error_body`] for a failed backend dial/handshake: after the
/// header policies run, stamps the authoritative `X-Gateway-Error` for the
/// classified failure, as the HTTP/1.1-HTTP/2 WebSocket path does.
async fn send_h3_backend_failure_body<S>(
    stream: &mut RequestStream<S, Bytes>,
    status: StatusCode,
    body: &'static str,
    connection_error: bool,
    initial_response_header_policy_plugins: &[Arc<dyn Plugin>],
) where
    S: h3::quic::RecvStream + h3::quic::SendStream<Bytes>,
{
    let mut headers = HashMap::new();
    ensure_h3_reject_content_type(&mut headers);
    crate::plugins::apply_initial_response_header_policies(
        initial_response_header_policy_plugins,
        &mut headers,
    );
    crate::proxy::insert_x_gateway_error_for_backend_failure(
        &mut headers,
        connection_error,
        status.as_u16(),
    );
    write_h3_finalized_reject_body(stream, status, Bytes::from_static(body.as_bytes()), headers)
        .await;
}

/// Relay a backend's own `3xx`-`5xx` refusal of the WebSocket upgrade
/// (GHSA-7x2j-3389-2h35) on the H3 stream: the backend's status, its headers
/// under the initial response header policy and the WebSocket transport strip,
/// and its complete body (or an empty one) with an authoritative length. No
/// `X-Gateway-Error`: the backend answered.
async fn send_h3_backend_refusal<S>(
    stream: &mut RequestStream<S, Bytes>,
    refusal: crate::proxy::WebSocketBackendRefusal,
    initial_response_header_policy_plugins: &[Arc<dyn Plugin>],
) where
    S: h3::quic::RecvStream + h3::quic::SendStream<Bytes>,
{
    let crate::proxy::WebSocketBackendRefusal {
        status,
        mut headers,
        body,
    } = refusal;
    crate::plugins::apply_initial_response_header_policies(
        initial_response_header_policy_plugins,
        &mut headers,
    );
    write_h3_finalized_reject_body(stream, status, body, headers).await;
}

pub(crate) async fn send_h3_reject_body<S>(
    stream: &mut RequestStream<S, Bytes>,
    status: StatusCode,
    body: Bytes,
    mut headers: HashMap<String, String>,
    initial_response_header_policy_plugins: &[Arc<dyn Plugin>],
) where
    S: h3::quic::RecvStream + h3::quic::SendStream<Bytes>,
{
    ensure_h3_reject_content_type(&mut headers);
    // A gateway `401` keeps its `WWW-Authenticate` challenge through the
    // initial response header policy (RFC 9110 §15.5.2, issue #6774): a policy
    // may replace it with another well-formed challenge, never remove it.
    let seeded_challenge = (status == StatusCode::UNAUTHORIZED).then(|| {
        let mut challenges = Vec::new();
        for value in crate::plugins::utils::auth_flow::response_authentication_challenges(&headers)
        {
            crate::plugins::utils::auth_flow::push_authentication_challenge(&mut challenges, value);
        }
        crate::plugins::utils::auth_flow::render_authentication_challenges(&challenges)
    });
    crate::plugins::apply_initial_response_header_policies(
        initial_response_header_policy_plugins,
        &mut headers,
    );
    if let Some(seeded_challenge) = seeded_challenge
        && !crate::plugins::utils::auth_flow::response_authentication_challenges(&headers)
            .into_iter()
            .any(crate::plugins::utils::auth_flow::is_valid_authentication_challenge)
    {
        crate::plugins::utils::auth_flow::set_response_authentication_challenge(
            &mut headers,
            seeded_challenge,
        );
    }
    write_h3_finalized_reject_body(stream, status, body, headers).await;
}

/// Finalize a failed RFC 9220 handshake before its framing is derived. Response
/// hooks and policy overlays run before this boundary, so none can leak H1
/// Upgrade, WebSocket negotiation fields, or a policy-authored `Content-Length`
/// onto a non-upgrade H3 response. The gateway's own length repair runs *after*
/// this, so the failed handshake still advertises an authoritative body length.
/// Content-Type is seeded before those hooks run, so its absence here is an
/// authoritative policy removal and must not be defaulted back.
pub(crate) fn finalize_h3_websocket_reject_headers(headers: &mut HashMap<String, String>) {
    crate::proxy::strip_websocket_transport_managed_response_header_map(headers);
}

fn ensure_h3_reject_content_type(headers: &mut HashMap<String, String>) {
    if !headers
        .keys()
        .any(|key| key.eq_ignore_ascii_case("content-type"))
    {
        headers.insert("content-type".to_string(), "application/json".to_string());
    }
}

async fn write_h3_finalized_reject_body<S>(
    stream: &mut RequestStream<S, Bytes>,
    status: StatusCode,
    body: Bytes,
    mut headers: HashMap<String, String>,
) where
    S: h3::quic::RecvStream + h3::quic::SendStream<Bytes>,
{
    // Match the flavor-aware open-circuit reject writer: strip transport-owned
    // handshake fields (and any policy-authored `Content-Length`) first, then
    // sanitize so the gateway-derived body length is the only one that can
    // reach the failed Extended CONNECT response.
    finalize_h3_websocket_reject_headers(&mut headers);
    // A failed handshake is an ordinary HTTP error, so the body length is
    // authoritative — including an authoritative zero, which must replace any
    // plugin-authored `Content-Length`. Extended CONNECT is never `HEAD`, so
    // there is no representation length to preserve here; a no-body status is
    // handled inside the sanitizer.
    let framing = crate::proxy::headers::ClientResponseFraming::ExactBody {
        status: status.as_u16(),
        len: body.len() as u64,
    };
    crate::proxy::headers::sanitize_client_response_headers_for_wire(&mut headers, framing);
    let builder =
        crate::proxy::headers::apply_response_headers(Response::builder().status(status), &headers);
    let resp = match builder.body(()) {
        Ok(r) => r,
        Err(e) => {
            error!("H3 WS: failed to build reject response: {}", e);
            return;
        }
    };
    let resp = crate::diagnostic_ref::stamp_h3_response(resp);
    if let Err(e) = stream.send_response(resp).await {
        debug!("H3 WS: failed to send reject response: {}", e);
        return;
    }
    // GHSA-5fp3-pp5p-c4gh: move the owned `Bytes` straight into QUIC. A cached
    // synthetic / admission `RejectBinary` body keeps its shared allocation
    // identity here; re-adding a slice copy at this boundary restores the
    // advisory. Pinned by `h3_native_reject_bytes_share_tests`.
    if !body.is_empty()
        && let Err(e) = stream.send_data(body).await
    {
        debug!("H3 WS: failed to send reject body: {}", e);
    }
    if let Err(e) = stream.finish().await {
        debug!("H3 WS: failed to finish stream after reject: {}", e);
    }
    crate::http3::stream_util::halt_request_body(stream);
}

#[allow(clippy::too_many_arguments)]
async fn send_h3_backend_admission_rejection<S>(
    stream: &mut RequestStream<S, Bytes>,
    rejection: crate::proxy::backend_dispatch::BackendAdmissionRejection,
    plugins: &[Arc<dyn Plugin>],
    ctx: &mut RequestContext,
    state: &ProxyState,
    start_time: Instant,
    plugin_execution_ns: u64,
    original_request_path: &str,
) where
    S: h3::quic::RecvStream + h3::quic::SendStream<Bytes>,
{
    let mut rejection = rejection;
    let mut headers = rejection.headers;
    ensure_h3_reject_content_type(&mut headers);
    crate::proxy::apply_replaceable_after_proxy_hooks_to_rejection(
        plugins,
        ctx,
        &mut rejection.status_code,
        &mut rejection.body,
        &mut headers,
    )
    .await;
    let status =
        StatusCode::from_u16(rejection.status_code).unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
    crate::proxy::log_rejected_request_with_path(
        plugins,
        ctx,
        status.as_u16(),
        start_time,
        &rejection.plugin_name,
        plugin_execution_ns,
        Some(original_request_path),
    )
    .await;
    crate::proxy::record_request(state, status.as_u16());
    write_h3_finalized_reject_body(stream, status, rejection.body, headers).await;
}

/// Status, body, and transaction-log rejection phase for an H3 WebSocket
/// upgrade refused because its session deadline already elapsed. Mirrors the
/// H1/H2 mapping in `handle_websocket_request_authenticated` exactly so the
/// three frontends stay auditable under the same phase names. The bodies are
/// fixed constants: no claim, token, identity, or deadline value is echoed.
fn h3_websocket_deadline_rejection(
    reason: crate::proxy::WsTerminationReason,
) -> (StatusCode, &'static str, &'static str) {
    match reason {
        crate::proxy::WsTerminationReason::CredentialExpired => (
            StatusCode::UNAUTHORIZED,
            r#"{"error":"Credential expired before WebSocket upgrade"}"#,
            "websocket_credential_expired",
        ),
        _ => (
            StatusCode::SERVICE_UNAVAILABLE,
            r#"{"error":"WebSocket maximum lifetime elapsed before upgrade"}"#,
            "websocket_max_lifetime",
        ),
    }
}

/// Send [`h3_websocket_deadline_rejection`]'s refusal. The credential-expiry
/// `401` names the committing mechanism's challenge (RFC 9110 §15.5.2, issue
/// #6774), exactly as the H1/H2 path does.
async fn send_h3_deadline_rejection<S>(
    stream: &mut RequestStream<S, Bytes>,
    ctx: &RequestContext,
    status: StatusCode,
    body: &'static str,
    initial_response_header_policy_plugins: &[Arc<dyn Plugin>],
) where
    S: h3::quic::RecvStream + h3::quic::SendStream<Bytes>,
{
    let mut headers = HashMap::new();
    if status == StatusCode::UNAUTHORIZED {
        crate::proxy::insert_reauthentication_challenge(&mut headers, ctx);
    }
    send_h3_reject_body(
        stream,
        status,
        Bytes::from_static(body.as_bytes()),
        headers,
        initial_response_header_policy_plugins,
    )
    .await;
}

/// One HTTP/3 WebSocket bridge future, heap-allocated so it is not a frame
/// slot in `handle_h3_request`. See [`boxed_handle_h3_websocket`].
pub(crate) type BoxedH3WebSocketFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), anyhow::Error>> + Send>>;

/// The RFC 9220 WebSocket bridge, CONSTRUCTED OUT OF LINE and returned boxed.
///
/// Same stack-budget invariant as `boxed_handle_h3_connect_udp` and
/// `boxed_proxy_to_backend_h3_streaming`: `handle_h3_request` is the single
/// generic H3 request future, and at `opt-level = 0` awaiting the full
/// WebSocket bridge inline charges its entire state machine to every H3
/// request, including plain HTTP/3 cross-protocol bridge requests on a 2 MiB
/// Tokio test worker. Boxing the thin `async move` trampoline keeps the
/// concrete WebSocket future off `handle_h3_request`'s frame until polled; the
/// allocation only happens on requests already classified as WebSocket. Do not
/// fold this back into `handle_h3_request` without re-measuring that generic
/// future's stack frame.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(crate) fn boxed_handle_h3_websocket(
    stream: RequestStream<H3FrontendStream, Bytes>,
    state: Arc<ProxyState>,
    request_guard: crate::overload::RequestGuard,
    per_ip_guard: Option<crate::proxy::PerIpRequestGuard>,
    epoch: Arc<RequestEpoch>,
    proxy: Arc<Proxy>,
    ctx: RequestContext,
    plugins: Arc<Vec<Arc<dyn Plugin>>>,
    initial_response_header_policy_plugins: Arc<Vec<Arc<dyn Plugin>>>,
    backend_admission_plugins: Arc<Vec<Arc<dyn Plugin>>>,
    plugin_execution_ns: u64,
    upstream_target: Option<Arc<UpstreamTarget>>,
    upstream_balancer: Option<Arc<LoadBalancer>>,
    lb_hash_key: Option<String>,
    sticky_cookie_needed: bool,
    start_time: Instant,
    cb_target_key: Option<String>,
    cb_probe: crate::proxy::HalfOpenProbeGuard,
    backend_url: String,
    query_string: String,
    proxy_headers: HashMap<String, String>,
    requires_websocket_framing: bool,
    is_early_data: bool,
    strip_len: usize,
    backend_path_is_policy_bound: bool,
    original_request_path: String,
    request_host: Option<String>,
) -> BoxedH3WebSocketFuture {
    Box::pin(async move {
        handle_h3_websocket(
            stream,
            state,
            request_guard,
            per_ip_guard,
            epoch,
            proxy,
            ctx,
            plugins,
            initial_response_header_policy_plugins,
            backend_admission_plugins,
            plugin_execution_ns,
            upstream_target,
            upstream_balancer,
            lb_hash_key,
            sticky_cookie_needed,
            start_time,
            cb_target_key,
            cb_probe,
            backend_url,
            query_string,
            proxy_headers,
            requires_websocket_framing,
            is_early_data,
            strip_len,
            backend_path_is_policy_bound,
            original_request_path,
            request_host,
        )
        .await
    })
}

/// H3 WebSocket entry point. Called from `handle_h3_request` through
/// [`boxed_handle_h3_websocket`] when `HttpFlavor::WebSocket` is detected on an
/// HTTP/3 request and `FERRUM_HTTP3_WEBSOCKET_ENABLED` is true.
///
/// Consumes the full `RequestStream` because we need to `split()` it
/// into independent send/recv halves to drive the bridge pumps from
/// separate tasks.
///
/// Authentication, authorization, and `before_proxy` plugin phases
/// have already run by the time this function is called — the caller
/// has the full plugin chain and the resolved `RequestContext`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_h3_websocket(
    mut stream: RequestStream<H3FrontendStream, Bytes>,
    state: Arc<ProxyState>,
    request_guard: crate::overload::RequestGuard,
    per_ip_guard: Option<crate::proxy::PerIpRequestGuard>,
    epoch: Arc<RequestEpoch>,
    proxy: Arc<Proxy>,
    ctx: RequestContext,
    plugins: Arc<Vec<Arc<dyn Plugin>>>,
    initial_response_header_policy_plugins: Arc<Vec<Arc<dyn Plugin>>>,
    backend_admission_plugins: Arc<Vec<Arc<dyn Plugin>>>,
    plugin_execution_ns: u64,
    upstream_target: Option<Arc<UpstreamTarget>>,
    upstream_balancer: Option<Arc<LoadBalancer>>,
    lb_hash_key: Option<String>,
    sticky_cookie_needed: bool,
    start_time: Instant,
    cb_target_key: Option<String>,
    // Ownership of the HALF_OPEN circuit-breaker probe slot admitted for this
    // upgrade, moved in from the H3 dispatcher. Dropping it releases the slot
    // NEUTRALLY (GHSA-4cq4-3f3f-mq76).
    cb_probe: crate::proxy::HalfOpenProbeGuard,
    backend_url: String,
    query_string: String,
    proxy_headers: HashMap<String, String>,
    requires_websocket_framing: bool,
    is_early_data: bool,
    strip_len: usize,
    backend_path_is_policy_bound: bool,
    // The client-requested path before any VirtualService `rewrite.uri` was
    // applied. Used for `request_path` in transaction logs so that access
    // logs record what the client sent, not the backend-rewritten path in
    // `ctx.path`.
    original_request_path: String,
    // Validated inbound routing host already used for initial wildcard
    // concretization. Retries must reuse this exact authority.
    request_host: Option<String>,
) -> Result<(), anyhow::Error> {
    // Defense in depth: dispatcher already checked this. If the flag
    // got toggled mid-flight, return 501 rather than half-bridging.
    if !state.env_config.http3_websocket_enabled {
        warn!(
            proxy_id = %proxy.id,
            "H3 WebSocket is disabled but request was dispatched here; returning 501"
        );
        send_h3_error_body(
            &mut stream,
            StatusCode::NOT_IMPLEMENTED,
            r#"{"error":"WebSocket over HTTP/3 is disabled on this gateway"}"#,
            &initial_response_header_policy_plugins,
        )
        .await;
        crate::proxy::record_request(&state, 501);
        // Gateway-side reject after the caller's CB check — release a claimed
        // HALF_OPEN probe slot so the breaker doesn't wedge.
        cb_probe.release_neutral();
        return Ok(());
    }

    info!(
        proxy_id = %proxy.id,
        client_ip = %ctx.client_ip,
        "H3 WebSocket (RFC 9220) upgrade request received"
    );
    let mut ctx = ctx;
    // Issue #3857: captured before any later move of `ctx` so the upgraded H3
    // WebSocket session carries the QUIC connection's client-trust session into
    // the shared relay's stop arbiter.
    let ws_client_trust_session = ctx.client_trust_session.clone();
    // Issue #4429: prefer the process shutdown watch cloned into this
    // connection so drain can emit Close 1001 ("gateway draining") instead
    // of waiting for the later `begin_drain` latch (which fires only after
    // the H3 listener — and this session — have already returned).
    let ws_shutdown_rx = ctx.websocket_shutdown_rx.clone();
    let ws_shutdown_rx = ws_shutdown_rx.or_else(|| state.health_check_shutdown_rx.clone());
    let ws_session_deadline = crate::proxy::effective_websocket_session_deadline(
        &ctx,
        state.env_config.websocket_max_lifetime_seconds,
    );
    if ws_session_deadline.at <= tokio::time::Instant::now() {
        let (status, body, phase) = h3_websocket_deadline_rejection(ws_session_deadline.reason);
        // Same rejection record the H1/H2 path emits, so a credential-expiry or
        // maximum-lifetime refusal is auditable on every frontend instead of
        // only on H1 Upgrade / H2 Extended CONNECT.
        crate::proxy::log_rejected_request_with_path(
            &plugins,
            &ctx,
            status.as_u16(),
            start_time,
            phase,
            plugin_execution_ns,
            Some(&original_request_path),
        )
        .await;
        send_h3_deadline_rejection(
            &mut stream,
            &ctx,
            status,
            body,
            &initial_response_header_policy_plugins,
        )
        .await;
        crate::proxy::record_request(&state, status.as_u16());
        cb_probe.release_neutral();
        return Ok(());
    }

    // ── Connection admission ─────────────────────────────────────────
    let ws_connection_permit = match crate::proxy::try_acquire_websocket_connection_permit(
        state.websocket_conn_limit.as_ref(),
    ) {
        Ok(permit) => permit,
        Err(_) => {
            warn!(
                proxy_id = %proxy.id,
                client_ip = %ctx.client_ip,
                websocket_limit = state.env_config.websocket_max_connections,
                "Rejecting H3 WebSocket upgrade: connection limit reached"
            );
            // Log the rejection through the same `log_rejected_request_with_path`
            // helper the H1/H2 path uses so transaction logs are uniform
            // across frontends (rejection_phase = "websocket_connection_limit",
            // metadata redaction, log_with_mirror, etc.). Supply the original
            // client path so the log records what the client requested, not the
            // VirtualService-rewritten backend path stored in ctx.path.
            crate::proxy::log_rejected_request_with_path(
                &plugins,
                &ctx,
                503,
                start_time,
                "websocket_connection_limit",
                plugin_execution_ns,
                Some(&original_request_path),
            )
            .await;
            crate::proxy::record_request(&state, 503);
            send_h3_error_body(
                &mut stream,
                StatusCode::SERVICE_UNAVAILABLE,
                r#"{"error":"WebSocket connection limit exceeded"}"#,
                &initial_response_header_policy_plugins,
            )
            .await;
            // Gateway-side reject after the caller's CB check — release a
            // claimed HALF_OPEN probe slot so the breaker doesn't wedge.
            cb_probe.release_neutral();
            return Ok(());
        }
    };

    // Per-source session bound. Same key and 503 shape as the H1/H2 path.
    // Held for the session lifetime below (moved past the request-guard
    // drop at the upgrade boundary).
    let per_ip_ws_guard = match crate::proxy::try_acquire_per_ip_websocket_session_with_prefix(
        state.per_ip_websocket_sessions.as_ref(),
        &ctx.client_ip,
        state.websocket_max_connections_per_ip,
        state.per_ip_ipv6_prefix,
    ) {
        Ok(guard) => guard,
        Err(_) => {
            warn!(
                proxy_id = %proxy.id,
                client_ip = %ctx.client_ip,
                websocket_per_ip_limit = state.websocket_max_connections_per_ip,
                "Rejecting H3 WebSocket upgrade: per-source connection limit reached"
            );
            crate::proxy::log_rejected_request_with_path(
                &plugins,
                &ctx,
                503,
                start_time,
                "websocket_per_ip_connection_limit",
                plugin_execution_ns,
                Some(&original_request_path),
            )
            .await;
            crate::proxy::record_request(&state, 503);
            send_h3_error_body(
                &mut stream,
                StatusCode::SERVICE_UNAVAILABLE,
                r#"{"error":"WebSocket connection limit exceeded"}"#,
                &initial_response_header_policy_plugins,
            )
            .await;
            cb_probe.release_neutral();
            return Ok(());
        }
    };

    // Handoff overload accounting from "active request/stream" to
    // "long-lived WebSocket connection" before the backend handshake. This
    // keeps slow or failing backend connects visible to graceful drain and
    // connection pressure, while avoiding request-count double accounting for
    // the established session lifetime.
    let ws_session_guard = crate::overload::ConnectionGuard::new(&state.overload);
    drop(request_guard);

    // ── Build forwardable header list for the backend handshake ─────
    let mut client_headers = collect_forwardable_h3_headers(&proxy_headers, is_early_data);
    // Override semantics (not append): collect_forwardable_h3_headers already
    // strips any reserved identity headers from the forwarded map, but use the
    // override helper anyway so a single authoritative value is guaranteed even
    // if a future change reintroduces one of these names upstream.
    if let Some(username) = ctx.backend_consumer_username() {
        push_h3_forwardable_header_override(
            &mut client_headers,
            "x-consumer-username",
            username.to_string(),
        );
    }
    if let Some(identity) = ctx.backend_authenticated_identity() {
        push_h3_forwardable_header_override(
            &mut client_headers,
            "x-authenticated-identity",
            identity.to_string(),
        );
    }
    if let Some(custom_id) = ctx.backend_consumer_custom_id() {
        push_h3_forwardable_header_override(
            &mut client_headers,
            "x-consumer-custom-id",
            custom_id.to_string(),
        );
    }
    if let Some(country) = ctx.backend_geo_country() {
        push_h3_forwardable_header_override(
            &mut client_headers,
            "x-geo-country",
            country.to_string(),
        );
    }
    crate::modes::mesh::hbone::strip_egress_baggage_in_vec(
        &mut client_headers,
        &state.mesh_egress_strip_baggage_keys,
    );
    // RFC 7692 passthrough (issue #5769), the same shared gate as H1/H2.
    let ws_deflate_offered = crate::proxy::forward_permessage_deflate_offer(
        proxy.websocket_permessage_deflate,
        requires_websocket_framing,
        &mut client_headers,
        &proxy_headers,
    );
    // RFC 7692 terminate (issue #5769), the same shared negotiation as H1/H2.
    let ws_deflate_termination = crate::proxy::begin_permessage_deflate_termination(
        proxy.websocket_permessage_deflate,
        &mut client_headers,
        &proxy_headers,
    );

    // ── Backend WebSocket handshake (reuses H1.1 Upgrade path) ──────
    //
    // H3 mirrors H1/H2 WebSocket retry semantics: retry only pre-wire
    // setup failures when `retry_on_connect_failure` is enabled, and rotate
    // upstream targets through the same load-balancer cache. Backend-side
    // upgrade rejections are post-wire and must not be replayed.
    // Same admission point as H1/H2: a skipped size-limit instance must not
    // constrain either framer (issue #3734). Memoized on the upgrade context.
    let ws_size_limit_plugins =
        crate::proxy::collect_websocket_size_limit_plugins(&plugins, &mut ctx);
    // The backend framer reads backend frames: backend->client ceilings.
    let ws_size_limits = crate::proxy::EffectiveWsSizeLimits::from_plugins(
        state.max_websocket_frame_size_bytes,
        &ws_size_limit_plugins,
        crate::plugins::WebSocketFrameDirection::BackendToClient,
    );
    // Mesh WS client Host: same source as H1/H2 — the materialized
    // `ctx.headers` map, which already back-fills a missing Host from the H3
    // `:authority` (including an explicit port). `request_host` is the
    // port-stripped routing key and must not be substituted here.
    let ws_client_host = ctx.headers.get("host").cloned();
    let mut current_backend_url = backend_url;
    // The target selection bound this request to, retained across the retry
    // loop's rotations so the successful upgrade response can tell "the honored
    // affinity cookie still names the serving backend" from "retry moved us".
    let sticky_selected_target = upstream_target.clone();
    let mut current_target = upstream_target;
    let mut current_cb_target_key = cb_target_key;
    let mut backend_admission_permits: Option<BackendAdmissionPermitSet>;
    let mut backend_admission_start: Instant;
    let mut ws_attempt = 0u32;

    // Connection-wide idle tracker created BEFORE the backend dial so the
    // byte-level activity adapter can be installed under the backend framer
    // inside `connect_websocket_backend`; the same tracker is later wired
    // under the client framer by `run_websocket_proxy`. `None` disables the
    // idle bound entirely.
    //
    // NOTE (H3): this is NOT the only idle bound on the QUIC path. Quinn's
    // `max_idle_timeout` (from `FERRUM_HTTP3_IDLE_TIMEOUT`, default 30s; see
    // `http3::server`) closes an idle QUIC connection independently. A
    // WebSocket idle value larger than the QUIC idle timeout — including `0`
    // (disabled) — cannot guarantee that an otherwise-idle H3 connection stays
    // open past the connection idle timeout. Multiplexed H3 connections with
    // other active streams can remain alive. Startup/reload config warnings
    // surface this interaction only when an H3 WebSocket listener is actually
    // reachable.
    let ws_idle_tracker = crate::proxy::WsIdleTracker::from_timeout_seconds(
        proxy.effective_websocket_idle_timeout_seconds(
            state.env_config.websocket_idle_timeout_seconds,
        ),
    );
    // The backend WebSocket connection acquired below is held for the full
    // session lifetime (the inline relay below, until this function returns),
    // so this guard's slot releases exactly when the dedicated backend
    // connection closes. Captured out of the loop alongside the handshake.
    let backend_conn_guard;
    // The current attempt, for the caller's destination labels (issue #8114).
    let mut ws_mesh_attempt;
    let backend_handshake = loop {
        // Unix-socket targets remain network-only refusals: this bridge has no
        // Unix dialer and the target's host/port is a schema-only placeholder.
        // Mesh HBONE / Sidecar mTLS targets now ride the shared H1/H2 mesh
        // WebSocket egress (issue #3620) instead of failing closed here.
        // Sits at the loop top so the initial target AND every retry-rotated
        // target re-entering the loop are screened.
        if let Some(reason) =
            crate::proxy::backend_dispatch::h3_bridge_transport_refusal(current_target.as_deref())
        {
            warn!(
                proxy_id = %proxy.id,
                target_host = current_target.as_deref().map(|target| target.host.as_str()).unwrap_or(""),
                target_port = current_target.as_deref().map(|target| target.port).unwrap_or(0),
                reason,
                "H3 WebSocket: refusing direct dial to a target requiring another transport"
            );
            // Gateway-side dispatch-policy shed with no backend dialed: neutral
            // to the breaker (releases a claimed HALF_OPEN probe slot) and to
            // passive health / latency, matching the H3 plain bridge's refusal
            // arm. No conn slot, admission permits, or LB connection start are
            // held at the loop top, so nothing else needs releasing.
            crate::proxy::backend_dispatch::record_backend_outcome_no_conn_end(
                &state,
                &proxy,
                &epoch.load_balancer,
                upstream_balancer.as_ref(),
                current_target.as_deref(),
                current_cb_target_key.as_deref(),
                502,
                false,
                Some(retry::ErrorClass::DispatchPolicyRejected),
                cb_probe.settle(),
                false,
                start_time.elapsed(),
            );
            crate::proxy::record_request(&state, 502);
            emit_failed_upgrade_summary(
                &state,
                &proxy,
                &ctx,
                &proxy_headers,
                &plugins,
                plugin_execution_ns,
                start_time,
                &current_backend_url,
                crate::proxy::websocket_dns_resolution_host(&proxy, current_target.as_deref()),
                Some(retry::ErrorClass::DispatchPolicyRejected),
                &original_request_path,
                502,
            )
            .await;
            let reason_headers =
                HashMap::from([("gateway-error-reason".to_string(), reason.to_string())]);
            send_h3_reject_body(
                &mut stream,
                StatusCode::BAD_GATEWAY,
                Bytes::from_static(crate::http3::server::MESH_DISPATCH_REQUIRED_REJECT_BODY),
                reason_headers,
                &initial_response_header_policy_plugins,
            )
            .await;
            drop(ws_connection_permit);
            return Ok(());
        }

        // Enforce DestinationRule `connectionPool.tcp.maxConnections` for this
        // destination policy port BEFORE dialing — same semantics and ordering
        // as the H1/H2 path in `src/proxy/mod.rs`. No cap => `Ok(None)`, a
        // single check with no map touch.
        let (ws_dial_host, ws_dial_port, ws_policy_port) = match &current_target {
            Some(target) => (
                target.host.as_str(),
                target.port,
                target.dispatch_policy_port(),
            ),
            None => (
                proxy.backend_host.as_str(),
                proxy.backend_port,
                proxy.backend_port,
            ),
        };
        let ws_max_connections =
            crate::proxy::resolve_backend_max_connections(&proxy, ws_policy_port);
        let conn_slot = match state.backend_conn_limit.try_acquire(
            ws_dial_host,
            ws_policy_port,
            ws_max_connections,
        ) {
            Ok(slot) => slot,
            Err(limit) => {
                warn!(
                    proxy_id = %proxy.id,
                    client_ip = %ctx.client_ip,
                    backend_host = %ws_dial_host,
                    backend_port = ws_dial_port,
                    open_connections = limit.current,
                    max_connections = limit.cap,
                    "Rejecting H3 WebSocket upgrade: DestinationRule maxConnections reached for backend"
                );
                crate::proxy::log_rejected_request_with_path(
                    &plugins,
                    &ctx,
                    503,
                    start_time,
                    "backend_max_connections",
                    plugin_execution_ns,
                    Some(&original_request_path),
                )
                .await;
                crate::proxy::record_request(&state, 503);
                send_h3_error_body(
                    &mut stream,
                    StatusCode::SERVICE_UNAVAILABLE,
                    r#"{"error":"Backend connection limit exceeded"}"#,
                    &initial_response_header_policy_plugins,
                )
                .await;
                // Gateway-side reject after the CB check — release a claimed
                // HALF_OPEN probe slot so the breaker doesn't wedge.
                cb_probe.release_neutral();
                drop(ws_connection_permit);
                return Ok(());
            }
        };

        backend_admission_start = Instant::now();
        backend_admission_permits =
            match crate::proxy::backend_dispatch::run_backend_admission_plugins(
                &state,
                backend_admission_plugins.as_ref(),
                &ctx,
                &proxy,
                current_target.as_deref(),
                ProxyProtocol::WebSocket,
            ) {
                Ok(permits) => permits,
                Err(rejection) => {
                    drop(conn_slot);
                    cb_probe.release_neutral();
                    send_h3_backend_admission_rejection(
                        &mut stream,
                        rejection,
                        &plugins,
                        &mut ctx,
                        &state,
                        start_time,
                        plugin_execution_ns,
                        &original_request_path,
                    )
                    .await;
                    drop(ws_connection_permit);
                    return Ok(());
                }
            };

        let ws_connection_proxy = crate::proxy::resolve_backend_connection_proxy_for_target(
            &proxy,
            current_target.as_deref(),
        );
        let ws_dial_proxy = ws_connection_proxy.as_ref();
        // Mesh egress (Sidecar `mesh.mtls` / Ambient `mesh.hbone`): ride the
        // shared H1/H2 mesh WebSocket transports rather than a plaintext dial
        // (issue #3620). Recomputed per attempt because retry may rotate
        // `current_target`.
        let ws_mesh_egress = current_target
            .as_deref()
            .and_then(crate::proxy::websocket_mesh_egress);
        ws_mesh_attempt = ctx.begin_mesh_attempt(current_target.as_ref());
        let ws_backend_url_for_parse: std::borrow::Cow<'_, str> = match current_target.as_deref() {
            Some(target)
                if matches!(
                    &ws_mesh_egress,
                    Some(crate::proxy::MeshWsEgress::AmbientHbone)
                ) && crate::proxy::hbone_pool::target_hbone_cross_cluster(target) =>
            {
                match crate::proxy::hbone_pool::target_hbone_authority_host(target) {
                    Ok(app_host) => {
                        std::borrow::Cow::Owned(crate::proxy::rewrite_backend_url_authority_host(
                            &current_backend_url,
                            &target.host,
                            app_host,
                        ))
                    }
                    Err(_) => std::borrow::Cow::Borrowed(current_backend_url.as_str()),
                }
            }
            _ => std::borrow::Cow::Borrowed(current_backend_url.as_str()),
        };
        // Keep parse failure distinct from a valid authority with no explicit
        // path. The latter correctly means `/`; the former must fail a mesh
        // dispatch closed rather than silently change the authorized backend
        // request target to `/`.
        let ws_path_and_query: Option<std::borrow::Cow<'_, str>> = ws_backend_url_for_parse
            .parse::<hyper::Uri>()
            .ok()
            .map(|uri| {
                uri.path_and_query()
                    .map(|pq| std::borrow::Cow::Owned(pq.as_str().to_string()))
                    .unwrap_or(std::borrow::Cow::Borrowed("/"))
            });
        // Gateway-local dial refusals are decided BEFORE the attempt's
        // `otel_tracing` CLIENT span begins (issue #5875), as on the H1/H2
        // bridge: a mesh target whose target-effective URL does not parse, and
        // the direct dial's literal-IP egress denial and unsupported TLS SNI
        // override. A refusal reaches no backend, so it exports no span and
        // records no attempt. It still fails through the handshake-failure
        // handling below exactly as before.
        let ws_dial_refusal: Option<Box<dyn std::error::Error + Send + Sync>> = match (
            &ws_mesh_egress,
            current_target.as_deref(),
            ws_path_and_query.as_deref(),
        ) {
            (Some(_), Some(_), Some(_)) => None,
            (Some(_), Some(_), None) => {
                Some(crate::retry::WS_MESH_BACKEND_REQUEST_TARGET_INVALID.into())
            }
            _ => crate::proxy::websocket_backend_dial_refusal(
                &current_backend_url,
                ws_dial_proxy,
                &state.env_config,
            ),
        };
        let ws_attempt_dispatched = ws_dial_refusal.is_none();
        // The attempt's `otel_tracing` CLIENT span (issue #5867): the upgrade
        // request carries the attempt's own `traceparent`, and the handshake is
        // polled in the attempt's scope. It ends with the handshake below. A
        // refused dial begins none.
        let ws_attempt_span = if ws_attempt_dispatched {
            ctx.begin_backend_attempt_span_for_header_list(&current_backend_url, &client_headers)
        } else {
            crate::plugins::otel_tracing::BackendAttemptSpan::INACTIVE
        };
        let ws_attempt_headers = ws_attempt_span.header_list(&client_headers);
        let ws_dial = async {
            if let Some(refusal) = ws_dial_refusal {
                return Err(refusal);
            }
            match (
                &ws_mesh_egress,
                current_target.as_deref(),
                ws_path_and_query.as_deref(),
            ) {
                (Some(egress), Some(target), Some(path_and_query)) => {
                    crate::proxy::connect_mesh_websocket_backend(
                        &state,
                        ws_dial_proxy,
                        target,
                        egress,
                        ws_client_host.as_deref(),
                        path_and_query,
                        ws_attempt_headers,
                        ws_size_limits.max_frame_bytes,
                        ws_size_limits.max_message_bytes,
                        state.websocket_write_buffer_size,
                        ws_idle_tracker.clone(),
                        ctx.peer_spiffe_id.as_ref(),
                        &ws_mesh_attempt,
                    )
                    .await
                    .map(|handshake| crate::proxy::WsBackendHandshake::Mesh(Box::new(handshake)))
                }
                // Refused above, before the attempt began.
                (Some(_), Some(_), None) => {
                    Err(crate::retry::WS_MESH_BACKEND_REQUEST_TARGET_INVALID.into())
                }
                _ => crate::proxy::connect_websocket_backend(
                    &current_backend_url,
                    ws_dial_proxy,
                    &state.env_config,
                    ws_attempt_headers,
                    &state.connection_pool,
                    ws_size_limits.max_frame_bytes,
                    ws_size_limits.max_message_bytes,
                    state.websocket_write_buffer_size,
                    ws_idle_tracker.clone(),
                    Some(&state.dns_cache),
                    crate::proxy::websocket_preserved_backend_host(
                        proxy.preserve_host_header,
                        ws_client_host.as_deref(),
                    ),
                )
                .await
                .map(|handshake| crate::proxy::WsBackendHandshake::Direct(Box::new(handshake))),
            }
        };
        // Pinned in this block, so the dial future and its borrow of `ctx` end
        // with the dial.
        let ws_dial_result: Result<
            crate::proxy::WsBackendHandshake,
            Box<dyn std::error::Error + Send + Sync>,
        > = {
            tokio::pin!(ws_dial);
            ws_attempt_span.scope(ws_dial).await
        };
        match ws_dial_result {
            Ok(handshake) => {
                ctx.record_backend_attempt(None, true, handshake.backend_upgrade_status());
                if handshake.backend_answered_http1() {
                    crate::proxy::note_http1_answer_for_backend_target(
                        &state.backend_capabilities,
                        &proxy,
                        current_target.as_deref(),
                    );
                }
                backend_conn_guard = conn_slot;
                break handshake;
            }
            Err(e) => {
                // Connect/handshake failed: free this destination's slot before
                // a retry so a rotated target acquires its own slot and a
                // failed attempt never leaks a count.
                drop(conn_slot);
                // Direct and mesh WS dials cover more than TCP+TLS setup: they
                // ALSO send the WebSocket upgrade request and read the
                // backend's response. Use the same unified
                // `request_reached_wire` boundary as the H1/H2 path so a
                // backend-side upgrade rejection (post-wire) does NOT retry
                // and does NOT charge the breaker as a connect-class failure.
                let ws_transport_class = retry::classify_boxed_setup_error(e.as_ref());
                crate::proxy::record_port_exhaustion_if_class(&state.overload, ws_transport_class);
                // As on the H1/H2 path: the upgrade is an HTTP/1.1 request, so a
                // backend that serves only HTTP/2 cannot answer it.
                let ws_error_class =
                    crate::proxy::backend_dispatch::attribute_websocket_dial_failure(
                        &state.backend_capabilities,
                        &proxy,
                        current_target.as_deref(),
                        backend_admission_start,
                        e.as_ref(),
                        ws_transport_class,
                    );
                let is_ws_dns_error = ws_error_class == retry::ErrorClass::DnsLookupError;
                let ws_is_pre_wire = !retry::request_reached_wire(ws_transport_class);
                // One status for the wire response, metrics, the transaction
                // log, the circuit breaker and backend admission: a connect or
                // handshake timeout is 504 (#6770), everything else 502.
                let (ws_failure_status, ws_failure_body) =
                    crate::proxy::websocket_backend_failure_status_and_body(ws_error_class);
                // A backend that answered the upgrade with its own 3xx-5xx
                // (GHSA-7x2j-3389-2h35) is relayed with its real status, and
                // every outcome below is charged with that status and no error
                // class, exactly as on the H1/H2 path.
                let ws_backend_refusal = crate::proxy::websocket_backend_refusal(e.as_ref());
                let ws_failure_status = ws_backend_refusal
                    .as_ref()
                    .map_or(ws_failure_status, |refusal| refusal.status);
                let ws_outcome_error_class = ws_backend_refusal.is_none().then_some(ws_error_class);
                // A gateway-side egress-policy denial (denied literal/rebound H3
                // WebSocket backend) never reached a backend: non-retryable AND
                // neutral to backend health (no CB trip, no backend-admission
                // failure), matching the H1/H2 path.
                let ws_egress_denied =
                    matches!(ws_error_class, retry::ErrorClass::DispatchPolicyRejected);
                // Every failed handshake ends its attempt, retried or not. A
                // dial refused before its attempt began has none (issue #5875).
                if ws_attempt_dispatched {
                    ctx.record_backend_attempt(
                        ws_outcome_error_class,
                        // An egress-policy refusal never dialed (issue #7645).
                        retry::transport_failure_reached_wire(ws_transport_class),
                        ws_backend_refusal
                            .as_ref()
                            .map(|refusal| refusal.status.as_u16()),
                    );
                }
                // Passive health and least-latency see every dispatched
                // handshake attempt, retried or final, as on the H1/H2 path
                // (#7823). The breaker is settled by the retry and terminal
                // arms below, so it is skipped here. A dial refused before it
                // began, or an egress-policy refusal, reached no backend.
                if ws_attempt_dispatched && !ws_egress_denied {
                    crate::proxy::backend_dispatch::record_backend_outcome_no_conn_end(
                        &state,
                        &proxy,
                        &epoch.load_balancer,
                        upstream_balancer.as_ref(),
                        current_target.as_deref(),
                        current_cb_target_key.as_deref(),
                        ws_failure_status.as_u16(),
                        ws_is_pre_wire,
                        ws_outcome_error_class,
                        crate::proxy::BreakerSettlement::none(),
                        true,
                        backend_admission_start.elapsed(),
                    );
                }
                let retry_delay = proxy.retry.as_ref().and_then(|retry_config| {
                    let route_retry_ceiling =
                        crate::proxy::route_retry_ceiling(&proxy).unwrap_or(0);
                    (ws_attempt < route_retry_ceiling
                        && crate::proxy::current_retry_attempt_allowed(
                            route_retry_ceiling,
                            &proxy,
                            current_target.as_deref(),
                            ws_attempt,
                        )
                        && retry_config.retry_on_connect_failure
                        && ws_is_pre_wire
                        && !ws_egress_denied)
                        .then(|| retry::retry_delay(retry_config, ws_attempt))
                });

                let mut cb_failure_already_recorded = false;
                let mut backend_outcome_already_recorded = false;

                if let Some(delay) = retry_delay {
                    // Safety: retry_delay is only Some when proxy.retry is Some.
                    let route_retry_ceiling =
                        crate::proxy::route_retry_ceiling(&proxy).unwrap_or(0);
                    if let Some(permits) = backend_admission_permits.take() {
                        permits.record_backend_outcome(BackendAdmissionOutcome {
                            response_status: ws_failure_status.as_u16(),
                            connection_error: ws_is_pre_wire,
                            error_class: Some(ws_error_class),
                            backend_elapsed: backend_admission_start.elapsed(),
                        });
                        backend_outcome_already_recorded = true;
                    }
                    if let Some(cb) = cb_probe.current_breaker(
                        &state.circuit_breaker_cache,
                        &proxy.namespace,
                        &proxy.id,
                        current_cb_target_key.as_deref(),
                    ) {
                        crate::proxy::backend_dispatch::settle_circuit_breaker_attempt_failure(
                            &cb,
                            ws_failure_status.as_u16(),
                            ws_is_pre_wire,
                            Some(ws_error_class),
                            cb_probe.take_slot(),
                        );
                        cb_failure_already_recorded = true;
                    }

                    let mut retry_backend_url = current_backend_url.clone();
                    let mut retry_target = current_target.clone();
                    let mut retry_cb_target_key = current_cb_target_key.clone();
                    let mut retry_path_mismatch = false;

                    if let (Some(_upstream_id), Some(prev_target), Some(hash_key)) =
                        (&proxy.upstream_id, &current_target, lb_hash_key.as_deref())
                    {
                        // Shared H3-eligible selection (issue #3620). `Some(next)`
                        // still runs path + DestinationRule retry-budget gates.
                        // `None` means "no OTHER candidate survives exclusion +
                        // H3 eligibility" — including the ordinary single-target
                        // upstream — NOT "this transport is undispatchable".
                        // `current_target` was already screened by
                        // `h3_bridge_transport_refusal` at the loop top and is
                        // re-screened on re-entry, so retrying it is the same
                        // fall-through the H1/H2 WebSocket loop, the native-H3
                        // loop, and the H3 plain bridge
                        // (`CrossProtocolRetryTarget::Unchanged`) all take.
                        match crate::proxy::backend_dispatch::select_next_h3_eligible_retry_target(
                            &state,
                            &epoch,
                            &proxy,
                            prev_target,
                            crate::proxy::backend_dispatch::RetryTargetRequest {
                                base_hash_key: hash_key,
                                client_ip: &ctx.client_ip,
                                proxy_headers: &proxy_headers,
                                request_authority: request_host.as_deref(),
                            },
                        ) {
                            Some(next) => {
                                if !crate::proxy::retry_target_preserves_backend_path(
                                    backend_path_is_policy_bound,
                                    &proxy,
                                    &ctx.path,
                                    strip_len,
                                    prev_target,
                                    &next,
                                ) {
                                    retry_path_mismatch = true;
                                    warn!(
                                        proxy_id = %proxy.id,
                                        "Aborting H3 WebSocket retry because the candidate would change the authorized backend method path"
                                    );
                                } else if !crate::proxy::retry_attempt_allowed_for_target(
                                    route_retry_ceiling,
                                    &proxy,
                                    &next,
                                    ws_attempt,
                                ) {
                                    retry_path_mismatch = true;
                                    warn!(
                                        proxy_id = %proxy.id,
                                        attempt = ws_attempt,
                                        "Aborting H3 WebSocket retry because the candidate exceeds its DestinationRule maxRetries cap"
                                    );
                                } else {
                                    retry_backend_url =
                                        crate::proxy::build_websocket_backend_url_with_target(
                                            &proxy,
                                            &ctx.path,
                                            &query_string,
                                            &next.host,
                                            next.port,
                                            strip_len,
                                            next.path.as_deref(),
                                        )?;
                                    retry_cb_target_key = Some(crate::circuit_breaker::target_key(
                                        &next.host, next.port,
                                    ));
                                    retry_target = Some(next);
                                }
                            }
                            None => {
                                debug!(
                                    proxy_id = %proxy.id,
                                    "No alternative H3-eligible WebSocket retry candidate; \
                                     retrying the already-screened current target"
                                );
                            }
                        }
                    }

                    if !retry_path_mismatch {
                        ctx.end_mesh_attempt();
                        tokio::time::sleep(delay).await;
                        ws_attempt += 1;
                    }

                    let mut retry_admitted_by_cb = true;
                    if !retry_path_mismatch && let Some(cb_config) = &proxy.circuit_breaker {
                        match state.circuit_breaker_cache.can_execute(
                            &proxy.namespace,
                            &proxy.id,
                            retry_cb_target_key.as_deref(),
                            cb_config,
                        ) {
                            Ok((cb, probe_ticket, _admission_generation)) => {
                                // Re-point the probe guard at the rotated target's
                                // breaker: the prior target's slot was taken by the
                                // intermediate failure record above.
                                cb_probe.rearm(&cb, probe_ticket);
                            }
                            Err(_) => {
                                retry_admitted_by_cb = false;
                                warn!(
                                    proxy_id = %proxy.id,
                                    attempt = ws_attempt,
                                    "H3 WebSocket retry target rejected by circuit breaker"
                                );
                            }
                        }
                    }

                    if retry_admitted_by_cb && !retry_path_mismatch {
                        current_backend_url = retry_backend_url;
                        current_target = retry_target;
                        current_cb_target_key = retry_cb_target_key;

                        warn!(
                            proxy_id = %proxy.id,
                            attempt = ws_attempt,
                            max_retries = proxy.retry.as_ref().map(|r| r.max_retries).unwrap_or(0),
                            error_class = %ws_error_class,
                            "Retrying H3 WebSocket backend connection"
                        );
                        continue;
                    }
                }

                if ws_backend_refusal.is_some() {
                    debug!(
                        proxy_id = %proxy.id,
                        backend_url = %crate::proxy::strip_query_params(&current_backend_url),
                        status = ws_failure_status.as_u16(),
                        "H3 WebSocket backend refused the upgrade; relaying its response"
                    );
                } else {
                    error!(
                        proxy_id = %proxy.id,
                        backend_url = %crate::proxy::strip_query_params(&current_backend_url),
                        error_kind = retry::error_class_log_kind(ws_error_class),
                        error_class = %ws_error_class,
                        error = %e,
                        "H3 WebSocket backend connection failed"
                    );
                }
                if !backend_outcome_already_recorded
                    && !ws_egress_denied
                    && let Some(permits) = backend_admission_permits.take()
                {
                    permits.record_backend_outcome(BackendAdmissionOutcome {
                        response_status: ws_failure_status.as_u16(),
                        connection_error: ws_is_pre_wire,
                        error_class: ws_outcome_error_class,
                        backend_elapsed: backend_admission_start.elapsed(),
                    });
                }

                if !cb_failure_already_recorded
                    && let Some(cb) = cb_probe.current_breaker(
                        &state.circuit_breaker_cache,
                        &proxy.namespace,
                        &proxy.id,
                        current_cb_target_key.as_deref(),
                    )
                {
                    if ws_backend_refusal.is_some() {
                        // The backend answered: classify its status against
                        // `failure_status_codes` exactly as the HTTP path does,
                        // so a 401/403/404/429 refusal can never open the breaker.
                        crate::proxy::backend_dispatch::apply_circuit_breaker_outcome(
                            &cb,
                            ws_failure_status.as_u16(),
                            false,
                            None,
                            cb_probe.take_slot(),
                        );
                    } else {
                        // A class without a backend-health signal releases any
                        // admitted HALF_OPEN probe slot NEUTRALLY, as on the
                        // H1/H2 path, rather than leaking it by skipping the
                        // record.
                        crate::proxy::backend_dispatch::settle_circuit_breaker_attempt_failure(
                            &cb,
                            ws_failure_status.as_u16(),
                            ws_is_pre_wire,
                            Some(ws_error_class),
                            cb_probe.take_slot(),
                        );
                    }
                }

                crate::proxy::record_request(&state, ws_failure_status.as_u16());
                if !ws_is_pre_wire {
                    annotate_mesh_attempt(&mut ctx, &ws_mesh_attempt);
                }

                // Emit the TransactionSummary for the failed upgrade so
                // log plugins see the rejection.
                if !plugins.is_empty() {
                    emit_failed_upgrade_summary(
                        &state,
                        &proxy,
                        &ctx,
                        &proxy_headers,
                        &plugins,
                        plugin_execution_ns,
                        start_time,
                        &current_backend_url,
                        crate::proxy::websocket_dns_resolution_host(
                            &proxy,
                            current_target.as_deref(),
                        ),
                        ws_outcome_error_class,
                        &original_request_path,
                        ws_failure_status.as_u16(),
                    )
                    .await;
                }

                if let Some(refusal) = ws_backend_refusal {
                    // Boxed trampoline: this future is polled inside
                    // `handle_h3_request`'s stack budget, so the writer's
                    // future must be built inside the heap-allocated block
                    // rather than as a stack temporary of this frame
                    // (`Box::pin(writer(..))` would still materialize it here).
                    Box::pin(async {
                        send_h3_backend_refusal(
                            &mut stream,
                            refusal,
                            &initial_response_header_policy_plugins,
                        )
                        .await;
                    })
                    .await;
                    drop(ws_connection_permit);
                    return Ok(());
                }
                let ws_body = if is_ws_dns_error {
                    r#"{"error":"DNS resolution for backend failed"}"#
                } else {
                    ws_failure_body
                };
                send_h3_backend_failure_body(
                    &mut stream,
                    ws_failure_status,
                    ws_body,
                    ws_is_pre_wire || ws_egress_denied,
                    &initial_response_header_policy_plugins,
                )
                .await;
                drop(ws_connection_permit);
                return Ok(());
            }
        }
    };

    annotate_mesh_attempt(&mut ctx, &ws_mesh_attempt);

    // Backend handshake succeeded. If this request was admitted as a
    // half-open probe, record the success so the breaker can close.
    // Matches the H1/H2 path's behavior on the successful upgrade hop.
    if let Some(cb) = cb_probe.current_breaker(
        &state.circuit_breaker_cache,
        &proxy.namespace,
        &proxy.id,
        current_cb_target_key.as_deref(),
    ) {
        cb.settle(
            cb_probe.take_slot(),
            crate::circuit_breaker::BreakerOutcome::Success,
        );
    }

    if ws_session_deadline.at <= tokio::time::Instant::now() {
        let (status, body, phase) = h3_websocket_deadline_rejection(ws_session_deadline.reason);
        // The breaker already recorded this hop's success above, so only the
        // rejection record and the request counter are owed here.
        crate::proxy::log_rejected_request_with_path(
            &plugins,
            &ctx,
            status.as_u16(),
            start_time,
            phase,
            plugin_execution_ns,
            Some(&original_request_path),
        )
        .await;
        send_h3_deadline_rejection(
            &mut stream,
            &ctx,
            status,
            body,
            &initial_response_header_policy_plugins,
        )
        .await;
        crate::proxy::record_request(&state, status.as_u16());
        return Ok(());
    }

    let ws_deflate_negotiation = match ws_deflate_termination {
        None => crate::proxy::ws_permessage_deflate::NegotiatedTermination::default(),
        Some(handshake) => match crate::proxy::complete_permessage_deflate_termination(
            handshake,
            &backend_handshake,
            state
                .env_config
                .websocket_permessage_deflate_max_message_bytes,
        ) {
            Ok(negotiated) => negotiated,
            Err(reason) => {
                warn!(
                    proxy_id = %proxy.id,
                    reason,
                    "H3 WS: rejecting upgrade: invalid backend permessage-deflate answer"
                );
                // A backend protocol fault, as on the H1/H2 WebSocket path:
                // settle the admission permit as a failure before it drops so
                // the adaptive limiter backs off.
                if let Some(permits) = backend_admission_permits.as_ref() {
                    permits.record_backend_outcome(BackendAdmissionOutcome {
                        response_status: 502,
                        connection_error: false,
                        error_class: Some(retry::ErrorClass::ProtocolError),
                        backend_elapsed: backend_admission_start.elapsed(),
                    });
                }
                // The same fault reaches passive health and least-latency as a
                // failed handshake (#7823); the breaker already saw a success.
                crate::proxy::backend_dispatch::record_backend_outcome_no_conn_end(
                    &state,
                    &proxy,
                    &epoch.load_balancer,
                    upstream_balancer.as_ref(),
                    current_target.as_deref(),
                    current_cb_target_key.as_deref(),
                    502,
                    false,
                    Some(retry::ErrorClass::ProtocolError),
                    crate::proxy::BreakerSettlement::none(),
                    true,
                    backend_admission_start.elapsed(),
                );
                // Boxed: this future is polled inside `handle_h3_request`'s
                // stack budget, so the reject ladder must not add inline slots.
                Box::pin(async {
                    crate::proxy::log_rejected_request_with_path(
                        &plugins,
                        &ctx,
                        502,
                        start_time,
                        "websocket_permessage_deflate",
                        plugin_execution_ns,
                        Some(&original_request_path),
                    )
                    .await;
                    send_h3_error_body(
                        &mut stream,
                        StatusCode::BAD_GATEWAY,
                        r#"{"error":"Backend WebSocket extension negotiation failed"}"#,
                        &initial_response_header_policy_plugins,
                    )
                    .await;
                })
                .await;
                crate::proxy::record_request(&state, 502);
                return Ok(());
            }
        },
    };
    // A completed handshake whose extension answer was accepted is a
    // passive-health success and a least-latency sample for the target that
    // answered it (#7823). The breaker was settled when the handshake
    // returned; a session deadline that expired meanwhile is gateway-side and
    // reports nothing here. The status is the backend's own answer (`101`, or
    // a `2xx` from an h2c backend); a mesh tunnel does not retain its
    // handshake status and reports `101`.
    crate::proxy::backend_dispatch::record_backend_outcome_no_conn_end(
        &state,
        &proxy,
        &epoch.load_balancer,
        upstream_balancer.as_ref(),
        current_target.as_deref(),
        current_cb_target_key.as_deref(),
        backend_handshake
            .backend_upgrade_status()
            .unwrap_or(StatusCode::SWITCHING_PROTOCOLS.as_u16()),
        false,
        None,
        crate::proxy::BreakerSettlement::none(),
        true,
        backend_admission_start.elapsed(),
    );

    // Capture the LB connection guard NOW — before the 200 is sent — so
    // a panic anywhere below still releases the per-target connection
    // count. The guard is moved into the session task below.
    let ws_lb_guard = crate::proxy::LoadBalancerConnectionGuard::new(
        current_target.as_deref(),
        upstream_balancer.as_deref(),
    );
    if let Some(permits) = backend_admission_permits.as_ref() {
        // The permit is held for the full session (moved into the task below),
        // so record the handshake latency without growing the limit — matching
        // the H1/H2 WebSocket path. Growing here would ratchet the limit up on
        // every concurrent session and defeat the in-flight session cap.
        permits.record_backend_outcome_holding(BackendAdmissionOutcome {
            response_status: 200,
            connection_error: false,
            error_class: None,
            backend_elapsed: backend_admission_start.elapsed(),
        });
    }
    let _backend_admission_permits = backend_admission_permits;

    // ── Send 200 OK response on the H3 stream (RFC 9220 §4) ─────────
    //
    // No Upgrade / Connection / Sec-WebSocket-Accept headers (those
    // are HTTP/1.1 only). The QUIC stream becomes the WebSocket
    // transport as soon as the client sees the 200.
    // Seed the client handshake response from the backend's own end-to-end
    // handshake headers (issue #7391), as on H1/H2, then let response policy
    // govern them.
    let mut backend_handshake = backend_handshake;
    let mut response_headers = backend_handshake.take_backend_response_headers();
    crate::proxy::finalize_successful_websocket_response_headers(
        &plugins,
        &ctx,
        StatusCode::OK.as_u16(),
        &mut response_headers,
    );

    // Sticky session cookie on the WS upgrade response, mirroring the
    // H1/H2 path. Gateway affinity is injected after operator response
    // policy so the selected-target cookie cannot be removed or replaced.
    //
    // This response is only built after a successful upgrade, so the retry
    // loop's final `current_target` is the backend that actually served the
    // handshake. Re-derive the binding against it so a rotation reissues.
    {
        let ws_sticky_target = crate::proxy::backend_dispatch::sticky_cookie_reissue_target(
            sticky_cookie_needed,
            sticky_selected_target.as_deref(),
            current_target.as_deref(),
        );
        // The upgrade response goes straight on the wire, so this is the
        // non-provenance variant of the one shared mint site.
        crate::proxy::inject_sticky_affinity_cookie(
            &proxy,
            &epoch.load_balancer,
            ws_sticky_target,
            ws_sticky_target.is_some(),
            &mut response_headers,
        );
    }
    let mut response_builder = crate::proxy::headers::apply_response_headers(
        Response::builder().status(StatusCode::OK),
        &response_headers,
    );

    // Forward the backend's negotiated subprotocol (RFC 6455 §11.3.4,
    // applicable to RFC 9220 Extended CONNECT via RFC 8441 §5.2). Add this
    // transport-owned field after policy enforcement so policy cannot invent
    // or remove the backend-negotiated value.
    if let Some(proto) = backend_handshake.negotiated_subprotocol().cloned() {
        response_builder = response_builder.header("sec-websocket-protocol", proto);
    }
    // Forward the backend's permessage-deflate answer only when this upgrade
    // offered it; a negotiated session is relayed as raw bytes below.
    let ws_negotiated_deflate = if ws_deflate_offered {
        backend_handshake.negotiated_permessage_deflate()
    } else {
        None
    };
    let ws_tunnel = ws_negotiated_deflate.is_some();
    if let Some(extensions) = ws_negotiated_deflate {
        response_builder = response_builder.header("sec-websocket-extensions", extensions);
    }
    // A `terminate` proxy answers the client with the gateway's own agreement.
    if let Some(extensions) = ws_deflate_negotiation.client_response {
        response_builder = response_builder.header("sec-websocket-extensions", extensions);
    }
    let ws_deflate_session = ws_deflate_negotiation.session;
    let response = match response_builder.body(()) {
        Ok(r) => r,
        Err(e) => {
            error!(proxy_id = %proxy.id, "H3 WS: failed to build 200 response: {}", e);
            return Err(anyhow::anyhow!("failed to build H3 WebSocket 200: {}", e));
        }
    };
    crate::proxy::record_request(&state, 200);

    let response = crate::diagnostic_ref::stamp_h3_response(response);
    if let Err(e) = stream.send_response(response).await {
        error!(proxy_id = %proxy.id, "H3 WS: failed to send 200 response: {}", e);
        return Err(anyhow::anyhow!("H3 WebSocket send_response: {}", e));
    }

    // Per-IP request accounting handoff: the upgrade is complete and the
    // session is now a long-lived "connection" tracked by
    // `ws_session_guard` (overload `active_connections`), the WebSocket
    // connection permit, and `per_ip_ws_guard` (per-source session budget).
    // Dropping the per-IP REQUEST guard here matches the H1/H2 path —
    // there, `handle_websocket_request_authenticated` returns the upgrade
    // response and the caller's `_per_ip_guard` drops as the function
    // unwinds, BEFORE the spawned WS session continues. Keeping the
    // request guard for the full session lifetime would let one
    // long-lived H3 WebSocket block normal H1/H2/H3 requests from the
    // same IP for the entire session duration.
    drop(per_ip_guard);

    // Emit the successful-upgrade TransactionSummary now — same shape
    // the H1/H2 path emits at upgrade time.
    emit_successful_upgrade_summary(
        &state,
        &proxy,
        &ctx,
        &proxy_headers,
        &plugins,
        plugin_execution_ns,
        start_time,
        &current_backend_url,
        crate::proxy::websocket_dns_resolution_host(&proxy, current_target.as_deref()),
        &original_request_path,
    )
    .await;

    // ── Split the H3 stream and spawn pump tasks ────────────────────
    let (mut h3_send, mut h3_recv) = stream.split();
    let (client_io, pump_io) = tokio::io::duplex(H3_WS_DUPLEX_BUFFER_BYTES);
    let (mut pump_read, mut pump_write) = tokio::io::split(pump_io);

    let proxy_id_for_pumps = proxy.id.clone();

    // h3_recv → pump_write : client-frame bytes flow to the WS parser
    //
    // The bridge is byte-transparent: it never inspects WebSocket frame
    // headers. RFC 9220 §3 adopts RFC 8441's Extended CONNECT mechanism and
    // RFC 8441 §5 then proceeds with RFC 6455 on the stream "as if it were the
    // TCP connection", so RFC 6455 §5.1 masking applies to H3 client frames
    // exactly as it does on H1/H2. Enforcement therefore belongs to the one
    // shared tungstenite framer inside `run_websocket_proxy`, which unmasks
    // compliant frames and rejects unmasked ones with the same 1002 close every
    // frontend emits.
    //
    // The gateway ends the session cleanly (a WebSocket close, the idle
    // window, a drain) while the client's request direction may still be
    // open. Teardown signals `recv_close` and the pump halts that direction
    // with `STOP_SENDING(H3_NO_ERROR)` itself (issue #7188): dropping the half
    // instead surfaces as `STOP_SENDING(0)`, which is not an HTTP/3 code, so
    // the client would log a reset on a successful session. A cancelled
    // `recv_data` leaves the stream halt-able (`stream_util::halt_request_body`).
    let (recv_close_tx, mut recv_close_rx) = tokio::sync::oneshot::channel::<()>();
    let recv_pump = AbortOnDropJoinHandle::new(tokio::spawn(async move {
        let gateway_closed = loop {
            let received = tokio::select! {
                biased;
                _ = &mut recv_close_rx => break true,
                received = h3_recv.recv_data() => received,
            };
            match received {
                Ok(Some(chunk)) => {
                    let bytes = buf_into_bytes(chunk);
                    if bytes.is_empty() {
                        continue;
                    }
                    let written = tokio::select! {
                        biased;
                        _ = &mut recv_close_rx => break true,
                        written = pump_write.write_all(&bytes) => written,
                    };
                    if let Err(e) = written {
                        debug!(
                            proxy_id = %proxy_id_for_pumps,
                            "H3 WS recv pump: duplex write closed: {}",
                            e
                        );
                        // The framer is gone: the session ended gateway-side.
                        break true;
                    }
                }
                Ok(None) => {
                    debug!(
                        proxy_id = %proxy_id_for_pumps,
                        "H3 WS recv pump: end of stream"
                    );
                    break false;
                }
                Err(e) => {
                    debug!(
                        proxy_id = %proxy_id_for_pumps,
                        "H3 WS recv pump: stream error: {}",
                        e
                    );
                    break false;
                }
            }
        };
        if gateway_closed {
            crate::http3::stream_util::halt_request_body(&mut h3_recv);
        }
        // Dropping pump_write signals EOF to the WS framer reading
        // from the other duplex half.
    }));

    let proxy_id_for_send_pump = proxy.id.clone();

    // pump_read → h3_send : WS framer's encoded bytes flow back over QUIC.
    // Resolves to the first DATA/FIN failure (see `H3WsSendPumpOutcome`) so the
    // shared relay can attribute it on the disconnect record.
    let mut send_pump = AbortOnDropJoinHandle::new(tokio::spawn(async move {
        let mut buf = vec![0u8; H3_WS_SEND_PUMP_READ_BUFFER_BYTES];
        let mut failure: H3WsSendPumpOutcome = None;
        loop {
            // Every server-bound close — including the 1002 a client protocol
            // violation earns — is encoded by the shared relay's framer and
            // arrives here as ordinary duplex bytes, so the pump needs no
            // out-of-band close channel of its own.
            let n = match pump_read.read(&mut buf).await {
                Ok(0) => break, // EOF — WS framer dropped its sink half
                Ok(n) => n,
                Err(e) => {
                    debug!(
                        proxy_id = %proxy_id_for_send_pump,
                        "H3 WS send pump: duplex read error: {}",
                        e
                    );
                    break;
                }
            };
            let chunk = Bytes::copy_from_slice(&buf[..n]);
            if let Err(e) = h3_send.send_data(chunk).await {
                debug!(
                    proxy_id = %proxy_id_for_send_pump,
                    "H3 WS send pump: h3 send_data error: {}",
                    e
                );
                failure = Some(classify_h3_ws_send_error(&e));
                break;
            }
        }
        if let Err(e) = h3_send.finish().await {
            debug!(
                proxy_id = %proxy_id_for_send_pump,
                "H3 WS send pump: h3 finish error: {}",
                e
            );
            // Keep the first failure: a FIN error after a failed DATA write is
            // a consequence of it.
            if failure.is_none() {
                failure = Some(classify_h3_ws_send_error(&e));
            }
        }
        failure
    }));

    // ── Collect parsed-relay and disconnect plugin lists ────────────
    let (ws_framing_plugins, ws_frame_plugins) = crate::proxy::collect_websocket_relay_plugins(
        &plugins,
        requires_websocket_framing,
        &mut ctx,
    );
    // Same per-instance admission decision as the frame path, so an instance
    // skipped for frames is skipped for disconnect on H3 Extended CONNECT too.
    let ws_disconnect_plugins: Vec<Arc<dyn Plugin>> =
        crate::proxy::collect_websocket_disconnect_plugins(&plugins, &mut ctx);

    let proxy_id_for_relay = proxy.id.clone();
    // Allocate before building session_meta so framed disconnect hooks receive
    // the same process-local ID as every on_ws_frame call for this session.
    let ws_conn_id = state.ws_connection_counter.fetch_add(1, Ordering::Relaxed);
    let session_meta = WsSessionMeta {
        namespace: proxy.namespace.clone(),
        proxy_name: proxy.name.clone(),
        client_ip: ctx.client_ip.clone(),
        backend_target: crate::proxy::strip_query_params(&current_backend_url).to_string(),
        http_method: "CONNECT".to_string(),
        request_path: original_request_path.clone(),
        handshake_status_code: 200,
        listen_port: crate::proxy::websocket_session_listen_port(&ctx, true, &state.env_config),
        // The client side is QUIC, not a rustls stream.
        tls_on_both_sides: false,
        connection_id: ws_conn_id,
        consumer_username: ctx.effective_identity().map(str::to_owned),
        principal_origin: ctx.principal_origin(),
        auth_method: ctx.auth_method,
        metadata: crate::proxy::clone_log_metadata(&ctx),
        proxy_lifecycle_generation: ctx.proxy_lifecycle_generation,
        session_start: crate::time_compat::UtcTimestamp::now(),
        session_start_mono: std::time::Instant::now(),
    };
    let max_ws_frame = state.max_websocket_frame_size_bytes;
    let ws_write_buf = state.websocket_write_buffer_size;
    let adaptive_buf = state.adaptive_buffer.clone();
    let tunnel_safety_cap = crate::proxy::websocket_tunnel_idle_disabled_safety_cap(
        state.env_config.tcp_half_close_max_wait_seconds,
    );

    // ── Run the shared frame-relay code (same as H1/H2) ─────────────
    //
    // tunnel mode is off unless a passthrough session negotiated
    // permessage-deflate — QUIC ≠ TCP, there is no raw socket to splice,
    // but the duplex half carries the same frame bytes. The same shared
    // `run_websocket_proxy` handles per-frame
    // plugins, cancellation, and on_ws_disconnect bookkeeping. Dispatch
    // on Direct vs Mesh so both backend transports share one relay
    // (issue #3620). The client-trust session is the same transport-owned
    // fence the H1/H2 path passes (issue #3857); Unix stays a fail-closed
    // refusal because H3 has no Unix dialer.
    let relay_result = match backend_handshake {
        crate::proxy::WsBackendHandshake::Direct(handshake) => {
            let handshake = *handshake;
            let pump_settle: crate::proxy::WsClientTransportSettle<'_> = Box::pin(
                settle_h3_ws_send_pump(&proxy.id, &mut send_pump, H3_WS_PUMP_DRAIN_GRACE),
            );
            crate::proxy::run_websocket_session(
                client_io,
                handshake.stream,
                &proxy_id_for_relay,
                ws_conn_id,
                ws_framing_plugins,
                ws_frame_plugins,
                ws_disconnect_plugins,
                session_meta,
                ws_connection_permit,
                max_ws_frame,
                ws_write_buf,
                ws_tunnel,
                tunnel_safety_cap,
                ws_idle_tracker,
                ws_session_deadline,
                ws_shutdown_rx.clone(),
                Arc::clone(&state.overload),
                crate::proxy::WsFragmentPolicy::from_env(&state.env_config),
                &adaptive_buf,
                ws_client_trust_session,
                ws_deflate_session,
                Some(pump_settle),
            )
            .await
        }
        crate::proxy::WsBackendHandshake::Mesh(handshake) => {
            let handshake = *handshake;
            let pump_settle: crate::proxy::WsClientTransportSettle<'_> = Box::pin(
                settle_h3_ws_send_pump(&proxy.id, &mut send_pump, H3_WS_PUMP_DRAIN_GRACE),
            );
            crate::proxy::run_websocket_session(
                client_io,
                handshake.stream,
                &proxy_id_for_relay,
                ws_conn_id,
                ws_framing_plugins,
                ws_frame_plugins,
                ws_disconnect_plugins,
                session_meta,
                ws_connection_permit,
                max_ws_frame,
                ws_write_buf,
                ws_tunnel,
                tunnel_safety_cap,
                ws_idle_tracker,
                ws_session_deadline,
                ws_shutdown_rx.clone(),
                Arc::clone(&state.overload),
                crate::proxy::WsFragmentPolicy::from_env(&state.env_config),
                &adaptive_buf,
                ws_client_trust_session,
                ws_deflate_session,
                Some(pump_settle),
            )
            .await
        }
        // H3 has no Unix backend dialer; `h3_bridge_transport_refusal` screens Unix
        // targets before the connect loop can build this variant. Handle the arm
        // for exhaustiveness after main's `WsBackendHandshake::Unix` without
        // weakening that gate or frame-relaying an admitted socket.
        #[cfg(unix)]
        crate::proxy::WsBackendHandshake::Unix(handshake) => {
            let _handshake = *handshake;
            warn!(
                proxy_id = %proxy_id_for_relay,
                "H3 WebSocket: refusing Unix socket backend relay (no H3 Unix dialer)"
            );
            Err("Unix socket dispatch required for this backend target".into())
        }
    };

    if let Err(e) = relay_result {
        error!(
            proxy_id = %proxy_id_for_relay,
            "H3 WebSocket relay error: {}",
            e
        );
    }

    // ── Tear down pump tasks ─────────────────────────────────────────
    //
    // The send pump exits naturally when its duplex half (`pump_read`)
    // sees EOF — which happens as soon as the relay drops `client_io`
    // (the other end of the duplex pair). Awaiting it ensures the H3
    // send side calls `finish()` so the peer sees a clean FIN rather
    // than a force-drop / protocol abort. On the framed relay path the
    // shared relay already settled the pump before `on_ws_disconnect`
    // (`settle_h3_ws_send_pump`), so this wait returns immediately; it
    // still bounds the raw tunnel path and any early relay exit.
    //
    // The recv pump, however, is blocked in
    // `h3_recv.recv_data().await`. For a cooperative client this
    // unblocks promptly when the client closes its sending half after
    // the WebSocket close handshake — but a non-cooperative client
    // that exchanges close frames without closing the QUIC stream
    // would leave the recv pump pinned until quinn's idle timeout
    // expires (worst case: tens of seconds). We have no more user
    // data to forward (the WS framer is gone), so signal the pump to halt
    // the client's request direction with `H3_NO_ERROR` and release the
    // QUIC stream resources promptly (issue #7188). The abort stays as the
    // bounded fallback, so a pump that cannot observe the signal still
    // cannot outlive the session.
    let _ = recv_close_tx.send(());
    wait_for_h3_ws_pump(&proxy.id, "recv", recv_pump, H3_WS_RECV_PUMP_HALT_GRACE).await;
    wait_for_h3_ws_pump(&proxy.id, "send", send_pump, H3_WS_PUMP_DRAIN_GRACE).await;

    // Drop guards explicitly so their `Drop` impl runs before the
    // info!() below — keeps the "session ended" log adjacent to the
    // accounting release in interleaved tracing output. The backend
    // connection slot (DestinationRule `maxConnections`) releases here too,
    // exactly when the dedicated backend connection closes — `None` when no
    // cap is configured for the destination port.
    drop(ws_session_guard);
    drop(ws_lb_guard);
    drop(backend_conn_guard);
    drop(per_ip_ws_guard);

    info!(
        proxy_id = %proxy.id,
        "H3 WebSocket session ended"
    );

    Ok(())
}

/// Emit a `TransactionSummary` describing the successful WebSocket
/// upgrade. Mirrors the H1/H2 summary in `handle_websocket_request_authenticated` so log
/// plugins see a consistent shape across frontends.
///
/// `proxy_headers` is the source of truth for the backend-bound header
/// view. The H3 dispatcher in `handle_h3_request` populates it by either
/// cloning `ctx.headers` (when identity headers need injection) or
/// `std::mem::take`-ing it (the common case), so `ctx.headers` cannot be
/// read from here for diagnostic fields like `user-agent` — it may be
/// empty by the time we get called. Every other H3 path in
/// `src/http3/server.rs` reads `user-agent` from `proxy_headers` for the
/// same reason; keep this in sync.
#[allow(clippy::too_many_arguments)]
async fn emit_successful_upgrade_summary(
    state: &ProxyState,
    proxy: &Proxy,
    ctx: &RequestContext,
    proxy_headers: &HashMap<String, String>,
    plugins: &[Arc<dyn Plugin>],
    plugin_execution_ns: u64,
    start_time: Instant,
    backend_url: &str,
    resolve_host: &str,
    // The client-requested path before any VirtualService `rewrite.uri` was
    // applied. Logged as `request_path` so access logs record what the client
    // sent, not the backend-rewritten path in `ctx.path`.
    original_request_path: &str,
) {
    if plugins.is_empty() {
        return;
    }
    let total_ms = start_time.elapsed().as_secs_f64() * 1000.0;
    let plugin_execution_ms = plugin_execution_ns as f64 / 1_000_000.0;
    let plugin_external_io_ms =
        ctx.plugin_http_call_ns.load(Ordering::Relaxed) as f64 / 1_000_000.0;
    let gateway_overhead_ms = (total_ms - plugin_execution_ms).max(0.0);

    let resolved_ip = state
        .dns_cache
        .resolve(
            resolve_host,
            proxy.dns_override.as_deref(),
            proxy.dns_cache_ttl_seconds,
        )
        .await
        .ok()
        .map(|ip| ip.to_string());

    let summary = TransactionSummary {
        namespace: proxy.namespace.clone(),
        timestamp_received: ctx.timestamp_received.to_rfc3339(),
        client_ip: ctx.client_ip.clone(),
        consumer_username: ctx.effective_identity().map(str::to_owned),
        principal_origin: ctx.principal_origin(),
        auth_method: ctx.auth_method,
        // RFC 9220 Extended CONNECT uses :method=CONNECT, mirroring the
        // H2 RFC 8441 path's "CONNECT" label.
        http_method: "CONNECT".to_string(),
        // Record the path the client sent, not the VirtualService-rewritten
        // backend path stored in ctx.path after the rewrite in the caller.
        request_path: original_request_path.to_owned(),
        proxy_id: Some(proxy.id.clone()),
        proxy_name: proxy.name.clone(),
        backend_target: Some(crate::proxy::strip_query_params(backend_url).to_string()),
        backend_resolved_ip: resolved_ip,
        response_status_code: 200,
        latency_total_ms: total_ms,
        latency_gateway_processing_ms: total_ms,
        latency_backend_ttfb_ms: 0.0,
        latency_backend_total_ms: 0.0,
        latency_plugin_execution_ms: plugin_execution_ms,
        latency_plugin_external_io_ms: plugin_external_io_ms,
        latency_gateway_overhead_ms: gateway_overhead_ms,
        request_user_agent: proxy_headers.get("user-agent").cloned(),
        metadata: crate::proxy::clone_log_metadata(ctx),
        ai_usage_export: ctx.ai_usage_export.clone(),
        proxy_lifecycle_generation: ctx.proxy_lifecycle_generation,
        ..TransactionSummary::default()
    };
    crate::plugins::log_with_mirror(plugins, &summary, ctx).await;
}

/// Emit a `TransactionSummary` describing a failed upgrade (backend
/// rejected, connect timeout, TLS handshake failure, etc.). The
/// `rejection_phase` metadata field labels which gateway phase recorded
/// the failure — useful for SRE dashboards keying on
/// `metadata.rejection_phase = "websocket_backend_error"`.
///
/// `proxy_headers` is the source of truth for diagnostic header fields
/// (`user-agent`). See `emit_successful_upgrade_summary` for the
/// rationale on why this is not read from `ctx.headers`.
#[allow(clippy::too_many_arguments)]
async fn emit_failed_upgrade_summary(
    state: &ProxyState,
    proxy: &Proxy,
    ctx: &RequestContext,
    proxy_headers: &HashMap<String, String>,
    plugins: &[Arc<dyn Plugin>],
    plugin_execution_ns: u64,
    start_time: Instant,
    backend_url: &str,
    resolve_host: &str,
    // `None` for a relayed backend refusal (GHSA-7x2j-3389-2h35): the backend
    // answered, so the transaction carries its status and no error class.
    error_class: Option<retry::ErrorClass>,
    // The client-requested path before any VirtualService `rewrite.uri` was
    // applied. Logged as `request_path` so access logs record what the client
    // sent, not the backend-rewritten path in `ctx.path`.
    original_request_path: &str,
    // The status the client actually receives for this failed upgrade.
    response_status: u16,
) {
    if plugins.is_empty() {
        return;
    }
    let total_ms = start_time.elapsed().as_secs_f64() * 1000.0;
    let plugin_execution_ms = plugin_execution_ns as f64 / 1_000_000.0;
    let plugin_external_io_ms =
        ctx.plugin_http_call_ns.load(Ordering::Relaxed) as f64 / 1_000_000.0;
    let gateway_overhead_ms = (total_ms - plugin_execution_ms).max(0.0);

    let resolved_ip = state
        .dns_cache
        .resolve(
            resolve_host,
            proxy.dns_override.as_deref(),
            proxy.dns_cache_ttl_seconds,
        )
        .await
        .ok()
        .map(|ip| ip.to_string());

    let mut metadata = crate::proxy::clone_log_metadata(ctx);
    if error_class.is_some() {
        metadata.insert(
            "rejection_phase".to_string(),
            "websocket_backend_error".to_string(),
        );
    }

    let summary = TransactionSummary {
        namespace: proxy.namespace.clone(),
        timestamp_received: ctx.timestamp_received.to_rfc3339(),
        client_ip: ctx.client_ip.clone(),
        consumer_username: ctx.effective_identity().map(str::to_owned),
        principal_origin: ctx.principal_origin(),
        auth_method: ctx.auth_method,
        http_method: "CONNECT".to_string(),
        // Record the path the client sent, not the VirtualService-rewritten
        // backend path stored in ctx.path after the rewrite in the caller.
        request_path: original_request_path.to_owned(),
        proxy_id: Some(proxy.id.clone()),
        proxy_name: proxy.name.clone(),
        backend_target: Some(crate::proxy::strip_query_params(backend_url).to_string()),
        backend_resolved_ip: resolved_ip,
        response_status_code: response_status,
        latency_total_ms: total_ms,
        latency_gateway_processing_ms: total_ms,
        latency_backend_ttfb_ms: -1.0,
        latency_backend_total_ms: -1.0,
        latency_plugin_execution_ms: plugin_execution_ms,
        latency_plugin_external_io_ms: plugin_external_io_ms,
        latency_gateway_overhead_ms: gateway_overhead_ms,
        request_user_agent: proxy_headers.get("user-agent").cloned(),
        error_class,
        metadata,
        ai_usage_export: ctx.ai_usage_export.clone(),
        proxy_lifecycle_generation: ctx.proxy_lifecycle_generation,
        ..TransactionSummary::default()
    };
    crate::plugins::log_with_mirror(plugins, &summary, ctx).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_headers(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    fn has_key(out: &[(String, String)], key: &str) -> bool {
        out.iter().any(|(k, _)| k == key)
    }

    fn value_for<'a>(out: &'a [(String, String)], key: &str) -> Option<&'a str> {
        out.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }

    #[test]
    fn collect_strips_hop_by_hop_headers() {
        // RFC 9110 §7.6.1 hop-by-hop list — none of these should be
        // forwarded to a backend even on an Extended CONNECT upgrade.
        let headers = make_headers(&[
            ("connection", "upgrade, close"),
            ("upgrade", "websocket"),
            ("keep-alive", "timeout=5"),
            ("transfer-encoding", "chunked"),
            ("te", "trailers"),
            ("trailer", "Expires"),
            ("proxy-authenticate", "Basic"),
            ("proxy-authorization", "Bearer xyz"),
            ("proxy-connection", "keep-alive"),
            ("host", "example.com"),
            ("x-custom", "passthrough"),
        ]);
        let out = collect_forwardable_h3_headers(&headers, false);
        for stripped in [
            "connection",
            "upgrade",
            "keep-alive",
            "transfer-encoding",
            "te",
            "trailer",
            "proxy-authenticate",
            "proxy-authorization",
            "proxy-connection",
            "host",
        ] {
            assert!(
                !has_key(&out, stripped),
                "hop-by-hop header `{}` must be stripped",
                stripped,
            );
        }
        assert_eq!(value_for(&out, "x-custom"), Some("passthrough"));
    }

    #[test]
    fn collect_strips_websocket_handshake_artefacts() {
        // RFC 6455 client → server handshake bits that have no meaning
        // on the backend H1.1 Upgrade — the backend client (tungstenite)
        // synthesises its own `Sec-WebSocket-Key` and the server's
        // `Sec-WebSocket-Accept` is computed there too.
        let headers = make_headers(&[
            ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
            ("sec-websocket-version", "13"),
            ("sec-websocket-accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
            ("sec-websocket-protocol", "chat"),
            ("sec-websocket-extensions", "permessage-deflate"),
        ]);
        let out = collect_forwardable_h3_headers(&headers, false);
        for stripped in [
            "sec-websocket-key",
            "sec-websocket-version",
            "sec-websocket-accept",
            "sec-websocket-extensions",
        ] {
            assert!(
                !has_key(&out, stripped),
                "WS handshake header `{}` must be stripped",
                stripped,
            );
        }
        // Subprotocol IS forwarded — the backend WS client re-negotiates it
        // with the upstream server. The client's extension offer is stripped
        // here (mirroring the H1/H2 strip in
        // proxy::headers::is_websocket_handshake_strip_header);
        // `forward_permessage_deflate_offer` / `begin_permessage_deflate_termination`
        // re-add it per the proxy's `websocket_permessage_deflate` mode.
        assert_eq!(value_for(&out, "sec-websocket-protocol"), Some("chat"));
    }

    #[test]
    fn collect_strips_h3_pseudo_headers() {
        // The h3 server surfaces `:method`/`:scheme`/`:authority`/`:path`/
        // `:protocol` on the request, and upstream code may also bake them
        // into the raw header map. They are never valid as HTTP/1.1
        // request-line / header fields.
        let headers = make_headers(&[
            (":method", "CONNECT"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/ws"),
            (":protocol", "websocket"),
            (":status", "200"),
            ("content-type", "text/plain"),
        ]);
        let out = collect_forwardable_h3_headers(&headers, false);
        for stripped in [
            ":method",
            ":scheme",
            ":authority",
            ":path",
            ":protocol",
            ":status",
        ] {
            assert!(
                !has_key(&out, stripped),
                "H3 pseudo-header `{}` must be stripped",
                stripped,
            );
        }
        assert_eq!(value_for(&out, "content-type"), Some("text/plain"));
    }

    #[test]
    fn collect_lowercases_header_names() {
        // HTTP/3 already requires lowercase header names on the wire, but
        // the input map type doesn't enforce that — guard against an
        // upstream that supplies mixed-case keys.
        let headers = make_headers(&[("X-Trace-Id", "abc123"), ("Authorization", "Bearer token")]);
        let out = collect_forwardable_h3_headers(&headers, false);
        assert_eq!(value_for(&out, "x-trace-id"), Some("abc123"));
        assert_eq!(value_for(&out, "authorization"), Some("Bearer token"));
    }

    #[test]
    fn collect_strips_client_supplied_early_data_header() {
        let headers = make_headers(&[("early-data", "1"), ("x-trace-id", "abc123")]);
        let out = collect_forwardable_h3_headers(&headers, false);
        assert!(
            !has_key(&out, "early-data"),
            "client-supplied Early-Data must be stripped when the QUIC request was not 0-RTT"
        );
        assert_eq!(value_for(&out, "x-trace-id"), Some("abc123"));
    }

    #[test]
    fn collect_injects_gateway_early_data_header_for_zero_rtt() {
        let headers = make_headers(&[("early-data", "0"), ("x-trace-id", "abc123")]);
        let out = collect_forwardable_h3_headers(&headers, true);
        let early_data_count = out.iter().filter(|(k, _)| k == "early-data").count();
        assert_eq!(
            early_data_count, 1,
            "client-supplied Early-Data must be replaced by exactly one gateway value"
        );
        assert_eq!(value_for(&out, "early-data"), Some("1"));
        assert_eq!(value_for(&out, "x-trace-id"), Some("abc123"));
    }

    #[test]
    fn h3_ws_send_pump_buffer_is_smaller_than_duplex_capacity() {
        const _: () = assert!(H3_WS_SEND_PUMP_READ_BUFFER_BYTES < H3_WS_DUPLEX_BUFFER_BYTES);
    }

    #[test]
    fn direct_backend_retry_resolves_proxy_for_current_target() {
        let source = include_str!("websocket.rs");
        let loop_start = source
            .find("let backend_handshake = loop {")
            .expect("H3 WebSocket backend handshake loop must remain present");
        let loop_body = &source[loop_start..];
        let resolve_idx = loop_body
            .find("resolve_backend_connection_proxy_for_target(")
            .expect("H3 WebSocket dial must resolve an effective proxy for the current target");
        let dial_idx = loop_body
            .find("connect_websocket_backend(")
            .expect("H3 WebSocket direct dial must use the target-effective proxy");
        assert!(loop_body[dial_idx..].contains("ws_dial_proxy,"));

        assert!(
            resolve_idx < dial_idx,
            "H3 WebSocket retry attempts must resolve the backend policy after target rotation"
        );
    }

    #[tokio::test]
    async fn abort_on_drop_join_handle_aborts_detached_task() {
        struct DropMarker(std::sync::Arc<std::sync::atomic::AtomicBool>);

        impl Drop for DropMarker {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let dropped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let dropped_in_task = dropped.clone();
        let handle = tokio::spawn(async move {
            let _marker = DropMarker(dropped_in_task);
            let _ = started_tx.send(());
            std::future::pending::<()>().await;
        });
        let guard = AbortOnDropJoinHandle::new(handle);
        started_rx.await.expect("task started");
        drop(guard);
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(200);
        while std::time::Instant::now() < deadline {
            if dropped.load(Ordering::SeqCst) {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("dropping AbortOnDropJoinHandle should abort and drop the task future");
    }

    #[tokio::test]
    async fn h3_ws_send_pump_wait_timeout_aborts_pending_task() {
        struct DropMarker(std::sync::Arc<std::sync::atomic::AtomicBool>);

        impl Drop for DropMarker {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let dropped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let dropped_in_task = dropped.clone();
        let handle = tokio::spawn(async move {
            let _marker = DropMarker(dropped_in_task);
            let _ = started_tx.send(());
            std::future::pending::<()>().await;
        });
        let guard = AbortOnDropJoinHandle::new(handle);
        started_rx.await.expect("task started");

        wait_for_h3_ws_pump("test-proxy", "send", guard, Duration::from_millis(5)).await;

        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(200);
        while std::time::Instant::now() < deadline {
            if dropped.load(Ordering::SeqCst) {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("send pump wait timeout should abort and drop the task future");
    }

    #[test]
    fn collect_strips_reserved_gateway_assertion_headers() {
        let headers = make_headers(&[
            ("X-Consumer-Username", "spoofed-or-injected"),
            ("X-Consumer-Custom-Id", "spoofed-or-injected-id"),
            ("X-Consumer-Role", "admin"),
            ("X-Geo-Country", "ATTACKER"),
            ("x-trace-id", "keepme"),
        ]);
        let out = collect_forwardable_h3_headers(&headers, false);
        assert!(
            !has_key(&out, "x-consumer-username"),
            "reserved x-consumer-username must be stripped from the forwarded map"
        );
        assert!(
            !has_key(&out, "x-consumer-custom-id"),
            "reserved x-consumer-custom-id must be stripped from the forwarded map"
        );
        assert!(
            !has_key(&out, "x-consumer-role"),
            "the complete consumer assertion namespace must be stripped"
        );
        assert!(
            !has_key(&out, "x-geo-country"),
            "reserved x-geo-country must be stripped from the forwarded map"
        );
        assert_eq!(value_for(&out, "x-trace-id"), Some("keepme"));
    }

    #[test]
    fn override_helper_yields_single_authoritative_gateway_assertions() {
        let headers = make_headers(&[
            ("X-Consumer-Username", "mixed-case-leftover"),
            ("x-trace-id", "keepme"),
        ]);
        let mut out = collect_forwardable_h3_headers(&headers, false);
        // Defensively re-introduce a stray case variant to prove the override
        // collapses it rather than appending a second value.
        out.push(("X-Consumer-Username".to_string(), "stray".to_string()));
        out.push(("X-Geo-Country".to_string(), "ATTACKER".to_string()));
        push_h3_forwardable_header_override(
            &mut out,
            "x-consumer-username",
            "authenticated-user".to_string(),
        );
        push_h3_forwardable_header_override(&mut out, "x-geo-country", "SE".to_string());
        let count = out
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("x-consumer-username"))
            .count();
        assert_eq!(
            count, 1,
            "exactly one x-consumer-username must reach the backend handshake"
        );
        assert_eq!(
            value_for(&out, "x-consumer-username"),
            Some("authenticated-user")
        );
        assert_eq!(
            out.iter()
                .filter(|(key, _)| key.eq_ignore_ascii_case("x-geo-country"))
                .count(),
            1
        );
        assert_eq!(value_for(&out, "x-geo-country"), Some("SE"));
        assert_eq!(value_for(&out, "x-trace-id"), Some("keepme"));
    }

    #[test]
    fn h3_websocket_dispatch_sequence_respects_add_forwarded_header_flag() {
        let trusted = crate::proxy::client_ip::TrustedProxies::parse_strict("10.0.0.7", "test")
            .expect("valid trusted proxy list");
        let base = make_headers(&[
            ("host", "ws.example"),
            ("x-forwarded-for", "203.0.113.50"),
            ("forwarded", "for=198.51.100.88;proto=https"),
            ("x-trace-id", "keepme"),
        ]);

        // Mirror `src/http3/server.rs` H3 WebSocket dispatch: normalize
        // effective scheme/forwarding headers, then collect forwardable headers.
        let mut headers_off = base.clone();
        crate::proxy::apply_effective_backend_scheme_headers(
            &mut headers_off,
            "203.0.113.50",
            "10.0.0.7",
            &trusted,
            true,
            false,
        );
        let out_off = collect_forwardable_h3_headers(&headers_off, false);
        assert_eq!(
            value_for(&out_off, "forwarded"),
            Some("for=198.51.100.88;proto=https"),
            "H3 WebSocket preserves valid UTF-8 Forwarded when FERRUM_ADD_FORWARDED_HEADER=false"
        );
        assert_eq!(
            value_for(&out_off, "x-forwarded-for"),
            Some("203.0.113.50, 10.0.0.7")
        );
        assert_eq!(value_for(&out_off, "x-trace-id"), Some("keepme"));

        let mut headers_on = base;
        crate::proxy::apply_effective_backend_scheme_headers(
            &mut headers_on,
            "203.0.113.50",
            "10.0.0.7",
            &trusted,
            true,
            true,
        );
        let out_on = collect_forwardable_h3_headers(&headers_on, false);
        assert_eq!(
            value_for(&out_on, "forwarded"),
            Some("for=203.0.113.50;proto=https;host=ws.example"),
            "H3 WebSocket replaces client Forwarded when FERRUM_ADD_FORWARDED_HEADER=true"
        );
    }
}
