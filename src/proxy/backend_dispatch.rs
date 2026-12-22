//! Shared backend dispatch helpers used by both the main HTTP/1.1+HTTP/2 proxy
//! path (`proxy/mod.rs`) and the HTTP/3 frontend (`http3/server.rs`).
//!
//! These functions encapsulate upstream target selection, circuit breaker checks,
//! post-request outcome recording (CB, passive health, latency), and runtime
//! HTTP-flavor detection. Extracting them prevents logic drift between the
//! two frontend paths.

use bytes::Bytes;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hyper::Request;
use tracing::{debug, warn};

use crate::config::types::{
    HttpFlavor, LoadBalancerAlgorithm, PassiveHealthCheck, Proxy, Upstream, UpstreamTarget,
};
use crate::health_check::HealthChecker;
use crate::load_balancer::{
    HashOnStrategy, HealthContext, LoadBalancer, LoadBalancerCache, LoadBalancerCacheInner,
    RetryCandidateFilter,
};
use crate::plugins::{
    BackendAdmissionContext, BackendAdmissionDecision, BackendAdmissionPermit,
    BackendAdmissionPermitSet, Plugin, ProxyProtocol, RequestContext,
};
use crate::proxy::ProxyState;
use crate::proxy::is_valid_websocket_key;
use crate::proxy::request_headers::RequestHeaderLookup;
use crate::proxy::stream_error::{StreamSetupError, StreamSetupKind};
use crate::request_epoch::RequestEpoch;
use crate::retry::ErrorClass;

// ---------------------------------------------------------------------------
// Runtime HTTP flavor detection
// ---------------------------------------------------------------------------

/// Detect the HTTP flavor of an incoming request.
///
/// Called from the hot path for every HTTP-family request. Cost:
/// - Fast-fails on the WebSocket upgrade / Extended CONNECT signals
///   (4 header lookups, short-circuit).
/// - Any other CONNECT is `Plain`: it asks for a tunnel and is never a gRPC
///   call, whatever its Content-Type. Its refusals must stay HTTP, because a
///   2xx answer to CONNECT (a gRPC Trailers-Only or gRPC-Web status) means
///   "tunnel established" (RFC 9110 §9.3.6).
/// - Falls through to a single content-type lookup + 16-byte ASCII prefix match.
/// - Total: ~80–100ns on a non-WebSocket, non-gRPC POST; well below noise.
///
/// **Do not cache the result per-proxy.** Flavors are per-request: a single
/// `Https` proxy can serve regular REST, gRPC, and WebSocket traffic mixed on
/// the same backend. A `DashMap` lookup would cost more than this function.
///
/// The body type `B` is generic so the same helper works for hyper's
/// `Incoming` body, the H3 request shell, and unit tests that pass `()`.
#[inline]
pub fn detect_http_flavor<B>(req: &Request<B>) -> HttpFlavor {
    // Cheap WebSocket check runs first — an Extended CONNECT with
    // `:protocol=websocket` carries no content-type, so the gRPC arm would
    // miss it.
    if is_extended_connect_websocket(req) || is_http1_websocket_upgrade(req) {
        return HttpFlavor::WebSocket;
    }
    if req.method() == hyper::Method::CONNECT {
        return HttpFlavor::Plain;
    }

    if let Some(ct) = req.headers().get(hyper::header::CONTENT_TYPE)
        && is_native_grpc_content_type(ct.as_bytes())
    {
        return HttpFlavor::Grpc;
    }

    HttpFlavor::Plain
}

/// Classify a `content-type` value as native gRPC: `application/grpc`
/// optionally followed by a `+`/`;` parameter or OWS (optional whitespace).
/// Case-insensitive on the prefix; operates on raw bytes (no UTF-8 validation).
///
/// This is the canonical classifier for the H1/H2/H3 dispatch path and the
/// early-reject path (`is_grpc_request` / `request_uses_grpc_content_type`).
/// Plugin-local helpers in `body_validator` and `workload_metrics` use simpler
/// prefix forms suited to their own contexts and are not governed by this
/// function.
///
/// Accepted suffixes after `application/grpc`:
/// - nothing (bare `application/grpc`)
/// - `+<subtype>` (e.g. `application/grpc+proto`)
/// - `;` or OWS then `;` (e.g. `application/grpc ;charset=utf-8`)
/// - OWS at end-of-value (e.g. `application/grpc ` or `application/grpc\t`)
///
/// Rejected: `-` or alphanumeric next byte (e.g. `application/grpc-web`,
/// `application/grpcfoo`).
#[inline]
pub(crate) fn is_native_grpc_content_type(value: &[u8]) -> bool {
    const PREFIX: &[u8] = b"application/grpc";
    let Some(prefix) = value.get(..PREFIX.len()) else {
        return false;
    };
    if !prefix.eq_ignore_ascii_case(PREFIX) {
        return false;
    }

    match value.get(PREFIX.len()) {
        None => true,
        Some(b'+') | Some(b';') => true,
        Some(b' ' | b'\t') => {
            // Skip OWS run; accept if we reach end-of-value or a ';'.
            let after_prefix = &value[PREFIX.len()..];
            let non_ows = after_prefix
                .iter()
                .copied()
                .find(|b| !matches!(b, b' ' | b'\t'));
            matches!(non_ows, None | Some(b';'))
        }
        _ => false,
    }
}

/// Extended CONNECT WebSocket check for HTTP/2 (RFC 8441) and HTTP/3
/// (RFC 9220). Mirrors `is_h2_websocket_connect` in `proxy/mod.rs` but lives
/// here so it can be called from both the H1/H2 server loop and the H3
/// frontend.
#[inline]
fn is_extended_connect_websocket<B>(req: &Request<B>) -> bool {
    req.method() == hyper::Method::CONNECT
        && matches!(
            req.version(),
            hyper::Version::HTTP_2 | hyper::Version::HTTP_3
        )
        && (req
            .extensions()
            .get::<hyper::ext::Protocol>()
            .is_some_and(|p| p.as_ref().eq_ignore_ascii_case(b"websocket"))
            || req
                .extensions()
                .get::<h3::ext::Protocol>()
                .is_some_and(|p| p.as_str().eq_ignore_ascii_case("websocket")))
}

/// HTTP/1.1 WebSocket upgrade check. Accepts only well-formed RFC 6455
/// handshakes: `Connection: Upgrade`, `Upgrade: websocket`, a base64-encoded
/// 16-byte `Sec-WebSocket-Key`, and `Sec-WebSocket-Version: 13`.
#[inline]
fn is_http1_websocket_upgrade<B>(req: &Request<B>) -> bool {
    if req.version() != hyper::Version::HTTP_11 {
        return false;
    }

    let headers = req.headers();
    let Some(connection) = headers.get("connection").and_then(|v| v.to_str().ok()) else {
        return false;
    };
    // `Connection` is a list header; any token == "upgrade" (case-insensitive).
    let has_upgrade_token = connection
        .split(',')
        .any(|t| t.trim().eq_ignore_ascii_case("upgrade"));
    if !has_upgrade_token {
        return false;
    }
    let is_websocket = headers
        .get("upgrade")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|u| u.eq_ignore_ascii_case("websocket"));
    if !is_websocket {
        return false;
    }
    let key_ok = headers
        .get("sec-websocket-key")
        .and_then(|v| v.to_str().ok())
        .is_some_and(is_valid_websocket_key);
    let version_ok = headers
        .get("sec-websocket-version")
        .and_then(|v| v.to_str().ok())
        == Some("13");
    key_ok && version_ok
}

/// Result of upstream target selection.
pub(crate) struct UpstreamSelection {
    /// Hash key used for consistent-hashing and sticky cookie decisions.
    /// `None` when no upstream is configured — the key is never read in that case
    /// and skipping it avoids a per-request `client_ip.to_owned()` allocation.
    pub lb_hash_key: Option<String>,
    /// Selected upstream target, or `None` if no upstream is configured or all
    /// targets are unavailable.
    pub target: Option<Arc<UpstreamTarget>>,
    /// Exact LB object used for selection, for same-generation accounting.
    pub balancer: Option<Arc<crate::load_balancer::LoadBalancer>>,
    /// `true` when all targets were unhealthy and the selection fell back to the
    /// least-unhealthy target.
    pub is_fallback: bool,
    /// `true` when a sticky session cookie needs to be set on the response.
    pub sticky_cookie_needed: bool,
}

impl UpstreamSelection {
    /// The "no member was selected" selection, for a dispatch surface that
    /// deliberately does not load balance.
    ///
    /// This is byte-for-byte what [`select_upstream_target`] returns for a proxy
    /// with no upstream, so every downstream selected-target gate degrades to
    /// its no-target arm. RFC 9298 CONNECT-UDP is the caller: its destination is
    /// client-named and merely admitted, so running load-balancer selection
    /// would both perturb round-robin/least-connections accounting for a request
    /// that dials no HTTP backend and let an unrelated member's health, breaker
    /// state, or transport tags decide someone else's tunnel.
    pub fn unselected() -> Self {
        Self {
            lb_hash_key: None,
            target: None,
            balancer: None,
            is_fallback: false,
            sticky_cookie_needed: false,
        }
    }
}

/// Whether a direct HTTP-family dial would bypass a target's required mesh
/// transport.
///
/// Same-cluster plain HTTP can ride HBONE or mesh-mTLS only through the mesh
/// dispatch paths. Cross-cluster mesh targets additionally require east-west
/// SNI/trust-domain handling, so a direct dial is invalid even if the transport
/// tag is malformed or missing.
pub(crate) fn direct_http_mesh_transport_refusal(
    target: Option<&UpstreamTarget>,
) -> Option<&'static str> {
    let target = target?;
    let hbone = crate::proxy::hbone_pool::target_hbone_enabled(target);
    let mesh_mtls = crate::proxy::mesh_mtls_pool::target_mesh_mtls_enabled(target);
    let cross_cluster = crate::proxy::hbone_pool::target_hbone_cross_cluster(target)
        || crate::proxy::mesh_mtls_pool::target_mesh_mtls_cross_cluster(target);

    if cross_cluster {
        Some("cross-cluster mesh transport dispatch required for this backend target")
    } else if hbone {
        Some("HBONE dispatch required for this backend target")
    } else if mesh_mtls {
        Some("Sidecar mTLS dispatch required for this backend target")
    } else {
        None
    }
}

/// Whether an H3 frontend can safely dispatch this target over a network
/// transport it owns (plain, HBONE, or Sidecar mesh-mTLS).
///
/// Unix-socket targets remain ineligible because H3 has no Unix dialer
/// (issue #3620). Mesh-tagged HBONE / Sidecar mTLS targets ARE eligible once
/// the plain and WebSocket bridges share the H1/H2 mesh egress pools.
pub(crate) fn h3_dispatch_target_eligible(target: &UpstreamTarget) -> bool {
    !crate::proxy::unix_backend::target_is_unix_backend(target)
}

/// Refusal for targets the H3 plain / WebSocket bridges still cannot dispatch
/// after mesh egress support (issue #3620).
///
/// Mesh HBONE and Sidecar mTLS are dispatchable through the shared pools;
/// only a `mesh.unix_socket` target remains refused (its host/port is a
/// schema-only loopback placeholder). Native H3 QUIC dispatch uses this same
/// Unix refusal after forcing mesh-tagged targets onto a bridge.
pub(crate) fn h3_bridge_transport_refusal(target: Option<&UpstreamTarget>) -> Option<&'static str> {
    target
        .is_some_and(crate::proxy::unix_backend::target_is_unix_backend)
        .then_some("Unix socket dispatch required for this backend target")
}

/// Whether a plain TCP or UDP socket cannot provide the transport a target
/// requires: HBONE, sidecar mTLS, cross-cluster east-west, or a Unix socket.
///
/// Such a socket is all that a TCP, UDP or DTLS proxy and a CONNECT-UDP tunnel
/// have. The host and port of a target with one of these transports can be a
/// placeholder, or an endpoint that expects the transport's own handshake.
pub(crate) fn direct_socket_transport_refusal(target: &UpstreamTarget) -> Option<&'static str> {
    direct_http_mesh_transport_refusal(Some(target))
        .or_else(|| h3_bridge_transport_refusal(Some(target)))
}

/// Refuse a target that load balancing selected for a TCP, UDP or DTLS proxy
/// when [`direct_socket_transport_refusal`] rules it out.
///
/// Both stream resolvers call this right after selection, so a refused
/// connection or session has no circuit-breaker admission, connection count,
/// name resolution or socket to give back.
pub(crate) fn admit_stream_target(
    upstream_id: &str,
    target: &UpstreamTarget,
) -> Result<(), StreamSetupError> {
    match direct_socket_transport_refusal(target) {
        None => Ok(()),
        Some(reason) => Err(StreamSetupError::with_colon_detail(
            StreamSetupKind::TargetTransportRequired,
            format_args!(
                "{}:{} of upstream {upstream_id}: {reason}",
                target.host, target.port
            ),
        )),
    }
}

/// Select an upstream target for the given proxy using load balancing with
/// health-aware filtering.
///
/// When the effective upstream id (after plugin overrides) is `None`,
/// returns a no-op selection with `lb_hash_key: None` — the key is never
/// read without an upstream.
///
pub(crate) fn select_upstream_target<H: RequestHeaderLookup + ?Sized>(
    proxy: &Proxy,
    state: &ProxyState,
    epoch: &RequestEpoch,
    client_ip: &str,
    proxy_headers: &H,
    orig_dst: Option<SocketAddr>,
) -> UpstreamSelection {
    let Some(upstream_id) = proxy.upstream_id.as_deref() else {
        return UpstreamSelection {
            lb_hash_key: None,
            target: None,
            balancer: None,
            is_fallback: false,
            sticky_cookie_needed: false,
        };
    };

    let balancers = &epoch.load_balancer;

    // Resolve the ejection cap with the SAME precedence the passive-health
    // thresholds use in `passive_health_for_target` (per-port > per-subset >
    // upstream) so the cap and the thresholds are always drawn from one tier.
    let (dispatch_port, port_scope) = initial_dispatch_lane(proxy, balancers, upstream_id);
    let has_port_override = port_scope.is_some();
    let health_ctx = health_context_for_selection(
        proxy,
        &state.health_checker,
        balancers,
        upstream_id,
        port_scope,
    );

    let subset_name = proxy.upstream_subset.as_deref();
    let strategy = LoadBalancerCache::get_hash_on_strategy_for_selection_from(
        balancers,
        &proxy.namespace,
        upstream_id,
        port_scope,
        subset_name,
    );
    let (mut hash_key, mut needs_set) = resolve_hash_key(&strategy, client_ip, proxy_headers);

    let selected_balancer = balancers.get_balancer(&proxy.namespace, upstream_id);

    let effective_algorithm = LoadBalancerCache::effective_algorithm_from(
        balancers,
        &proxy.namespace,
        upstream_id,
        port_scope,
        subset_name,
    );

    // Gateway API session persistence (BackendLBPolicy / XBackendTrafficPolicy
    // `sessionPersistence: Cookie`): a request that presents the affinity
    // cookie must return to the EXACT backend that produced the initial
    // response, not merely to a deterministic one. `resolve_hash_key` has
    // already extracted the cookie value; resolve it through the balancer's
    // precomputed token→target binding index instead of feeding an opaque token
    // into the consistent-hash ring (which has no reason to land back on the
    // minting target).
    //
    // Fallback contract — documented because Gateway API only requires
    // persistence for a *valid* session and explicitly permits re-selection
    // once the pinned endpoint is no longer eligible: when the token is
    // missing, malformed/oversized, scoped to another route/service/namespace/
    // policy, stale after the backend was removed, outside the current
    // subset/port pool, or currently unhealthy, the request falls through to
    // ordinary load-balanced selection (hashing on client IP, exactly as a
    // first-ever request does) and a fresh, correctly bound cookie is minted on
    // the response. This never dials an ineligible target and never bypasses
    // health, subset, port, TLS, authorization, retry, or connection-limit
    // semantics — it only decides which pool member to prefer.
    //
    // Restricted to consistent-hashing lanes so PASSTHROUGH and the other
    // algorithms keep their existing behavior unchanged.
    let mut sticky_rebind_needed = false;
    if !needs_set
        && effective_algorithm == Some(LoadBalancerAlgorithm::ConsistentHashing)
        && let HashOnStrategy::Cookie(ref presented_cookie_name) = strategy
    {
        match resolve_sticky_binding(
            proxy,
            balancers,
            upstream_id,
            &hash_key,
            presented_cookie_name,
            port_scope,
            subset_name,
            Some(&health_ctx),
        ) {
            Some(target) => {
                return UpstreamSelection {
                    lb_hash_key: Some(hash_key),
                    target: Some(target),
                    balancer: selected_balancer,
                    is_fallback: false,
                    sticky_cookie_needed: false,
                };
            }
            None => {
                // Never log or echo the presented token. This arm also covers a
                // binding whose target sits in a per-port policy lane that no
                // longer elects this cookie — see `resolve_sticky_binding`.
                debug!(
                    proxy_id = %proxy.id,
                    upstream_id = %upstream_id,
                    "Session persistence: presented affinity cookie has no usable \
                     backend binding, re-selecting and re-issuing"
                );
                hash_key = client_ip.to_owned();
                needs_set = true;
                sticky_rebind_needed = true;
            }
        }
    }

    // PASSTHROUGH (Istio `loadBalancer.simple=PASSTHROUGH`): when this upstream's
    // effective algorithm is Passthrough, dial the captured original destination
    // if it matches a healthy target in the (subset∩port-scoped) candidate pool,
    // bypassing load balancing. Absent or unmatched orig-dst falls through to the
    // normal selection below, which treats Passthrough as round-robin.
    if effective_algorithm == Some(LoadBalancerAlgorithm::Passthrough) {
        match orig_dst {
            Some(dst) => {
                if let Some(target) = LoadBalancerCache::select_passthrough_from(
                    balancers,
                    &proxy.namespace,
                    upstream_id,
                    dst,
                    port_scope,
                    subset_name,
                    Some(&health_ctx),
                ) {
                    debug!(
                        proxy_id = %proxy.id,
                        upstream_id = %upstream_id,
                        target_host = %target.host,
                        target_port = target.port,
                        orig_dst = %dst,
                        "PASSTHROUGH: dialing captured original destination"
                    );
                    return UpstreamSelection {
                        lb_hash_key: Some(hash_key),
                        target: Some(target),
                        balancer: selected_balancer,
                        is_fallback: false,
                        sticky_cookie_needed: needs_set,
                    };
                }
                warn!(
                    proxy_id = %proxy.id,
                    upstream_id = %upstream_id,
                    orig_dst = %dst,
                    "PASSTHROUGH: original destination unmatched, falling back to round-robin"
                );
            }
            None => {
                warn!(
                    proxy_id = %proxy.id,
                    upstream_id = %upstream_id,
                    "PASSTHROUGH: original destination absent, falling back to round-robin"
                );
            }
        }
    }

    // Use subset routing when the proxy specifies an upstream_subset.
    let selection_result = if let Some(ref subset_name) = proxy.upstream_subset {
        if has_port_override {
            LoadBalancerCache::select_target_for_port_subset_from(
                balancers,
                &proxy.namespace,
                upstream_id,
                &hash_key,
                dispatch_port,
                subset_name,
                Some(&health_ctx),
            )
        } else {
            LoadBalancerCache::select_target_subset_from(
                balancers,
                &proxy.namespace,
                upstream_id,
                &hash_key,
                subset_name,
                Some(&health_ctx),
            )
        }
    } else if has_port_override {
        LoadBalancerCache::select_target_for_port_from(
            balancers,
            &proxy.namespace,
            upstream_id,
            &hash_key,
            dispatch_port,
            Some(&health_ctx),
        )
    } else {
        LoadBalancerCache::select_target_from(
            balancers,
            &proxy.namespace,
            upstream_id,
            &hash_key,
            Some(&health_ctx),
        )
    };

    match selection_result {
        Some(selection) => {
            if selection.is_fallback {
                warn!(
                    proxy_id = %proxy.id,
                    upstream_id = %upstream_id,
                    target_host = %selection.target.host,
                    target_port = selection.target.port,
                    "All upstream targets unhealthy, using fallback target"
                );
            } else {
                debug!(
                    proxy_id = %proxy.id,
                    upstream_id = %upstream_id,
                    target_host = %selection.target.host,
                    target_port = selection.target.port,
                    "Upstream target selected"
                );
            }
            // Recompute sticky-cookie decision when the selected target's
            // port differs from the initial dispatch port — the target may
            // have landed in a port override lane with a different hash_on
            // strategy.
            let selected_policy_port = selection.target.dispatch_policy_port();
            let needs_set = if selected_policy_port != dispatch_port {
                let tp = selected_policy_port;
                let tp_override = has_effective_port_override(proxy, balancers, upstream_id, tp);
                let tp_strategy = LoadBalancerCache::get_hash_on_strategy_for_selection_from(
                    balancers,
                    &proxy.namespace,
                    upstream_id,
                    tp_override.then_some(tp),
                    subset_name,
                );
                // A stale/foreign binding still has to be re-issued even when
                // the landing port lane would consider the presented cookie
                // "already set" — that cookie no longer binds a usable target.
                resolve_hash_key(&tp_strategy, client_ip, proxy_headers).1 || sticky_rebind_needed
            } else {
                needs_set
            };
            UpstreamSelection {
                lb_hash_key: Some(hash_key),
                target: Some(selection.target),
                balancer: selected_balancer,
                is_fallback: selection.is_fallback,
                sticky_cookie_needed: needs_set,
            }
        }
        None => {
            warn!(proxy_id = %proxy.id, upstream_id = %upstream_id, "No upstream target available");
            UpstreamSelection {
                lb_hash_key: Some(hash_key),
                target: None,
                balancer: None,
                is_fallback: false,
                sticky_cookie_needed: false,
            }
        }
    }
}

#[inline]
pub(crate) fn initial_dispatch_port(proxy: &Proxy, upstream_port_override: u16) -> u16 {
    if upstream_port_override != 0 {
        return upstream_port_override;
    }

    proxy.backend_port
}

/// The policy port of an initial pick on this route, and the per-port LB lane
/// that pick is confined to: `Some(port)` when a live port override governs it,
/// `None` when the whole upstream (or the route's subset) is the pool.
///
/// CONNECT-UDP destination admission resolves the same lane, so a client-named
/// target is judged against the pool ordinary requests are balanced over.
#[inline]
pub(crate) fn initial_dispatch_lane(
    proxy: &Proxy,
    balancers: &LoadBalancerCacheInner,
    upstream_id: &str,
) -> (u16, Option<u16>) {
    let dispatch_port = initial_dispatch_port(
        proxy,
        LoadBalancerCache::initial_dispatch_port_override_from(
            balancers,
            &proxy.namespace,
            upstream_id,
        ),
    );
    let port_scope = has_effective_port_override(proxy, balancers, upstream_id, dispatch_port)
        .then_some(dispatch_port);
    (dispatch_port, port_scope)
}

#[inline]
pub(crate) fn has_effective_port_override(
    proxy: &Proxy,
    balancers: &LoadBalancerCacheInner,
    upstream_id: &str,
    port: u16,
) -> bool {
    proxy
        .dispatch_port_overrides
        .as_ref()
        .is_some_and(|overrides| overrides.contains_key(&port))
        && LoadBalancerCache::has_port_override_state_from(
            balancers,
            &proxy.namespace,
            upstream_id,
            port,
        )
}

#[inline]
pub(crate) fn stream_health_port_scope(
    proxy: &Proxy,
    balancers: &LoadBalancerCacheInner,
    upstream_id: &str,
    dispatch_port: u16,
) -> Option<u16> {
    (dispatch_port != 0
        && has_effective_port_override(proxy, balancers, upstream_id, dispatch_port))
    .then_some(dispatch_port)
}

/// Why a stream path refuses the per-port LB lane its effective port override
/// asks for. Each stream path maps the refusal onto its own surface (a typed
/// `StreamSetupError` on TCP and UDP/DTLS, a `warn!` plus close on mesh
/// egress), so the wording and the teardown stay per protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StreamPortLaneRefusal {
    /// Per-port `LEAST_LATENCY`. UDP/DTLS has no per-request RTT sample, so a
    /// per-port latency lane would be fed on TCP and silently inert elsewhere;
    /// it stays refused on every stream path until stream latency sampling
    /// exists on all of them.
    LeastLatency,
    /// The lane engages but the effective hash key is not the source IP. Stream
    /// paths have no request headers or cookies, so they hash only by client IP.
    NonIpHashKey,
}

/// The per-port LB lane admission policy shared by every stream path (TCP,
/// UDP/DTLS, mesh raw-TCP egress, mesh UDP egress).
///
/// `health_port_scope` is the value [`stream_health_port_scope`] returned for
/// the upstream's single dispatch port; `None` means no lane. A lane engages
/// only when the port's override sets a selection-affecting field (algorithm,
/// `hash_on`, or `locality_lb_setting`); timeout-, keepalive-, idle- and
/// passive-health-only overrides scope health without bypassing upstream LB.
/// Checks run in a fixed order: per-port `LEAST_LATENCY` is refused before the
/// selection-affecting test, and the source-IP hash requirement applies only
/// once a lane engages. `LEAST_CONN` is supported: every stream connection or
/// session holds a `LoadBalancerConnectionGuard` for its lifetime (issue
/// #4514), which feeds the counters `select_for_port` reads.
///
/// `selection_subset` is the subset the caller selects from. It is explicit
/// because the paths differ: TCP selects inside the route's `upstream_subset`,
/// UDP/DTLS rejects `upstream_subset` at validation, and mesh relay proxies
/// select from the entry upstream. With a subset and no per-port algorithm,
/// `hash_on` only affects selection when the subset's effective algorithm is
/// consistent hashing, and the hash-key lookup is subset-scoped too.
pub(crate) fn stream_port_lane(
    proxy: &Proxy,
    balancers: &LoadBalancerCacheInner,
    upstream_id: &str,
    health_port_scope: Option<u16>,
    selection_subset: Option<&str>,
) -> Result<Option<u16>, StreamPortLaneRefusal> {
    let Some(port) = health_port_scope else {
        return Ok(None);
    };
    let Some(override_config) = proxy
        .dispatch_port_overrides
        .as_ref()
        .and_then(|overrides| overrides.get(&port))
    else {
        return Ok(None);
    };
    if matches!(
        override_config.algorithm,
        Some(LoadBalancerAlgorithm::LeastLatency)
    ) {
        return Err(StreamPortLaneRefusal::LeastLatency);
    }
    if !stream_port_override_affects_selection(
        proxy,
        balancers,
        upstream_id,
        port,
        override_config,
        selection_subset,
    ) {
        return Ok(None);
    }
    let strategy = LoadBalancerCache::get_hash_on_strategy_for_selection_from(
        balancers,
        &proxy.namespace,
        upstream_id,
        Some(port),
        selection_subset,
    );
    if !matches!(strategy, HashOnStrategy::Ip) {
        return Err(StreamPortLaneRefusal::NonIpHashKey);
    }
    Ok(Some(port))
}

fn stream_port_override_affects_selection(
    proxy: &Proxy,
    balancers: &LoadBalancerCacheInner,
    upstream_id: &str,
    port: u16,
    override_config: &crate::config::types::ResolvedPortOverride,
    selection_subset: Option<&str>,
) -> bool {
    if selection_subset.is_some() && override_config.algorithm.is_none() {
        return override_config.locality_lb_setting.is_some()
            || (override_config.hash_on.is_some()
                && LoadBalancerCache::effective_algorithm_from(
                    balancers,
                    &proxy.namespace,
                    upstream_id,
                    Some(port),
                    selection_subset,
                ) == Some(LoadBalancerAlgorithm::ConsistentHashing));
    }
    override_config.algorithm.is_some()
        || override_config.hash_on.is_some()
        || override_config.locality_lb_setting.is_some()
}

pub(crate) fn health_context_for_selection<'a>(
    proxy: &Proxy,
    health_checker: &'a HealthChecker,
    balancers: &LoadBalancerCacheInner,
    upstream_id: &str,
    port_scope: Option<u16>,
) -> HealthContext<'a> {
    let proxy_passive = health_checker.passive_state(&proxy.namespace, &proxy.id);
    let (max_ejection_percent, min_health_percent) =
        LoadBalancerCache::passive_ejection_bounds_resolved_from(
            balancers,
            &proxy.namespace,
            upstream_id,
            proxy,
            port_scope,
        );

    HealthContext {
        active_unhealthy: &health_checker.active_unhealthy_targets,
        proxy_passive,
        max_ejection_percent,
        min_health_percent,
    }
}

#[inline]
pub(crate) fn hash_on_strategy_for_selected_target(
    proxy: &Proxy,
    balancers: &LoadBalancerCacheInner,
    upstream_id: &str,
    target: &UpstreamTarget,
) -> HashOnStrategy {
    let target_port = target.dispatch_policy_port();
    let port_scope = has_effective_port_override(proxy, balancers, upstream_id, target_port)
        .then_some(target_port);
    LoadBalancerCache::get_hash_on_strategy_for_selection_from(
        balancers,
        &proxy.namespace,
        upstream_id,
        port_scope,
        proxy.upstream_subset.as_deref(),
    )
}

/// Resolve a presented Gateway API session-persistence cookie to the backend it
/// binds, or `None` when the caller must fall back to ordinary load-balanced
/// selection and mint a fresh binding.
///
/// Two gates, both fail-closed:
///
/// 1. [`LoadBalancer::select_sticky`] resolves the opaque token inside the
///    `(subset ∩ port)` candidate pool the caller would have load-balanced over,
///    with the same active/passive health filtering.
/// 2. The resolved target's OWN per-port policy lane must still elect this
///    cookie. The lookup necessarily runs before the target is known, so gate 1
///    is validated against the INITIAL dispatch port's lane — and when that port
///    carries no per-port override the pool is the whole upstream, so a resolved
///    target may sit in a *different* `dispatch_policy_port()` lane whose
///    effective algorithm is not consistent hashing, or whose `hashOn` names a
///    different cookie. Honoring a binding there would let a token reach past
///    the per-port policy that actually governs the target — the precedence
///    every other path applies through
///    [`hash_on_strategy_for_selected_target`] and the post-selection
///    recomputation in [`select_upstream_target`].
///
/// Cold path: reached only when a syntactically valid token was presented, and
/// gate 2 costs two snapshot map lookups only when the target lands in a
/// different lane than selection was scoped to. No allocation.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_sticky_binding(
    proxy: &Proxy,
    balancers: &LoadBalancerCacheInner,
    upstream_id: &str,
    presented_token: &str,
    presented_cookie_name: &str,
    selection_port_scope: Option<u16>,
    subset_name: Option<&str>,
    health: Option<&HealthContext<'_>>,
) -> Option<Arc<UpstreamTarget>> {
    let target = LoadBalancerCache::select_sticky_from(
        balancers,
        &proxy.namespace,
        upstream_id,
        presented_token,
        selection_port_scope,
        subset_name,
        health,
    )?;

    let target_port = target.dispatch_policy_port();
    let target_has_override =
        has_effective_port_override(proxy, balancers, upstream_id, target_port);
    let target_scope = target_has_override.then_some(target_port);
    if target_scope == selection_port_scope {
        // The binding landed in the very lane it was validated against.
        return Some(target);
    }

    if LoadBalancerCache::effective_algorithm_from(
        balancers,
        &proxy.namespace,
        upstream_id,
        target_scope,
        subset_name,
    ) != Some(LoadBalancerAlgorithm::ConsistentHashing)
    {
        return None;
    }
    match LoadBalancerCache::get_hash_on_strategy_for_selection_from(
        balancers,
        &proxy.namespace,
        upstream_id,
        target_scope,
        subset_name,
    ) {
        HashOnStrategy::Cookie(name) if name == presented_cookie_name => Some(target),
        _ => None,
    }
}

/// Resolve the target a response must mint a fresh backend-bound affinity
/// cookie for, or `None` when the response must leave the client's session
/// cookie alone.
///
/// `selection_needs_set` is [`select_upstream_target`]'s decision, taken BEFORE
/// any backend was dialed: `true` when the request presented no usable binding
/// (a fresh one has to be minted), `false` when a valid binding was honored.
/// That flag alone is not the answer, because every retry-capable dispatch path
/// may rotate off the selected target after selection returned. A client left
/// holding the honored cookie would be steered straight back to the backend
/// that just failed — exactly what Gateway API session persistence must stop
/// doing once the pinned endpoint is no longer usable, and retry rotation does
/// not necessarily eject that endpoint. So a rotation is itself a reissue
/// trigger, and the reissued cookie names the FINAL successful target.
///
/// `served_target` must be the target that ACTUALLY produced the response.
/// Gateway-synthesized refusals that dialed nothing (mesh-transport and egress
/// denials screened on a rotated candidate) pass `None`, so a rejected response
/// never pins a client to a backend that did not serve it.
///
/// Callers still mint only when the returned target's own lane resolves to
/// [`HashOnStrategy::Cookie`] (via [`hash_on_strategy_for_selected_target`]), so
/// a rotation into a non-cookie port lane writes nothing.
///
/// Hot path: one pointer comparison in the common no-rotation case, at worst a
/// structural compare of the target's sticky-identity fields (port, host, the
/// per-port policy key, locality, path, and the small tag map). No allocation,
/// no digest.
#[inline]
pub(crate) fn sticky_cookie_reissue_target<'a>(
    selection_needs_set: bool,
    selected_target: Option<&UpstreamTarget>,
    served_target: Option<&'a UpstreamTarget>,
) -> Option<&'a UpstreamTarget> {
    let served = served_target?;
    if selection_needs_set {
        return Some(served);
    }
    match selected_target {
        // The honored binding still names the backend that served the
        // response: re-minting the identical token would be pure wire noise.
        Some(selected) if same_affinity_endpoint(selected, served) => None,
        _ => Some(served),
    }
}

/// Whether two targets carry the same sticky identity, i.e. whether the token
/// already held by the client also names the backend that served the response.
///
/// Delegates to [`crate::load_balancer::same_sticky_identity`], which lives
/// beside the digest encoder (`write_sticky_target_identity`) so the two can no
/// longer drift apart field by field. Comparing only `host:port` would skip
/// reissue after a rotation onto a *different* target that happens to share a
/// pod IP and port — a different Service, per-port policy lane, subset overlay,
/// locality, or backend path override — leaving the client pinned to a backend
/// that did not serve it. `weight` is excluded on both sides for the same reason
/// it is excluded from the digest: it never changes which backend a pinned
/// session reaches.
///
/// Both sides are compared as DIALED, i.e. after
/// [`concretize_wildcard_target_for_request`] has replaced a wildcard host with
/// the request authority. That is deliberate: this predicate only asks whether
/// the response came from the endpoint the request was bound to, and two
/// entries that concretize onto the same authority with every other identity
/// field equal reach the same backend under the same policy. Which CONFIGURED
/// identity a reissued cookie then names is a separate question, answered at the
/// mint site by
/// [`crate::load_balancer::LoadBalancer::configured_sticky_identity_target`].
///
/// Structural comparison rather than re-deriving two digests keeps this
/// allocation-free; the encoding is injective over these fields, so equality
/// here is exactly token equality.
#[inline]
fn same_affinity_endpoint(a: &UpstreamTarget, b: &UpstreamTarget) -> bool {
    crate::load_balancer::same_sticky_identity(a, b)
}

/// Replace a wildcard upstream target host (for example `*.example.com`) with
/// the concrete request authority that matched the route. This is used by mesh
/// egress wildcard ServiceEntries with DNS/None resolution: the proxy route is
/// wildcard-hosted, but the backend dial target must be the concrete authority.
///
/// The returned clone is a DIAL target: it drives connection, DNS resolution,
/// SNI, pool keying, and circuit-breaker attribution for this request only. It
/// is NOT the upstream's configured selection identity — `host` no longer
/// matches any entry the load balancer was built from, so it is absent from the
/// sticky-session binding index and from retry exclusion. Anything that must
/// persist or exclude across attempts (sticky cookies; retry rotation) has to
/// be expressed in the configured identity instead, via
/// [`crate::load_balancer::LoadBalancer::configured_sticky_identity_target`].
/// Retry selection then re-applies this same concretization before returning a
/// dial-ready candidate (see [`select_next_retry_target`]).
///
/// A request authority that does not match the wildcard leaves the configured
/// target untouched, so no concretization — and no binding — is invented for it.
pub(crate) fn concretize_wildcard_target_for_request(
    target: Option<Arc<UpstreamTarget>>,
    request_host: Option<&str>,
) -> Option<Arc<UpstreamTarget>> {
    let target = target?;
    let Some(request_host) = request_host else {
        return Some(target);
    };
    if !target.host.starts_with("*.")
        || !crate::config::types::wildcard_matches(&target.host, request_host)
    {
        return Some(target);
    }

    let mut concrete = target.as_ref().clone();
    concrete.host = request_host.to_string();
    Some(Arc::new(concrete))
}

/// Check whether the circuit breaker allows this request to proceed.
///
/// Returns `Ok((cb_target_key, admitted_breaker, probe_ticket,
/// admission_generation))` when the request is allowed, or `Err(())` when the
/// circuit is open and the request should be rejected with 503. The caller
/// hands the admission to a `HalfOpenProbeGuard`, which settles the attempt's
/// outcome and probe slot on exactly `admitted_breaker` (issue #6799) and only
/// decrements the half-open in-flight counter for a request that holds a slot.
///
/// `cb_target_key` is `None` when the proxy configures no breaker: every
/// consumer of the key (outcome recording, staleness checks, retry
/// admission) is gated on the same captured `proxy.circuit_breaker`, so the
/// per-request `host:port` key is built only when a breaker can use it
/// (issues #7166, #7207).
pub(crate) fn check_circuit_breaker(
    proxy: &Proxy,
    state: &ProxyState,
    upstream_target: Option<&UpstreamTarget>,
) -> Result<CircuitBreakerAdmission, ()> {
    if let Some(cb_config) = &proxy.circuit_breaker {
        let cb_target_key = circuit_breaker_target_key(proxy, upstream_target);
        // Capture the open generation at admission so a deferred streaming outcome
        // can detect that the breaker has since opened a new cycle (#1649 round-4 B)
        // and avoid healing/reopening a HALF_OPEN cycle it never probed. The epoch
        // is the one the admitting atomic operation itself decided in, so a
        // concurrent open racing this admission can only make the outcome look
        // stale, never too-new (#1649 R6 finding 3), and a probe guard bound to it
        // cannot release a later cycle's slot (#6177).
        match state.circuit_breaker_cache.can_execute(
            &proxy.namespace,
            &proxy.id,
            cb_target_key.as_deref(),
            cb_config,
        ) {
            // Keep the admitting breaker: the attempt's outcome and probe slot
            // settle on exactly this instance (issue #6799), never on one
            // re-resolved later from the request's captured config.
            Ok((cb, probe_ticket, admission_open_epoch)) => {
                return Ok((cb_target_key, Some(cb), probe_ticket, admission_open_epoch));
            }
            Err(_) => {
                warn!(proxy_id = %proxy.id, "Request rejected: circuit breaker open");
                return Err(());
            }
        }
    }

    Ok((None, None, crate::circuit_breaker::ProbeTicket::NonProbe, 0))
}

/// What [`check_circuit_breaker`] admitted: the breaker key, the admitting
/// breaker instance (`None` when the proxy configures none), the admission's
/// probe ticket, and the open generation the admission was decided in.
pub(crate) type CircuitBreakerAdmission = (
    Option<String>,
    Option<Arc<crate::circuit_breaker::CircuitBreaker>>,
    crate::circuit_breaker::ProbeTicket,
    u64,
);

fn circuit_breaker_target_key(
    proxy: &Proxy,
    upstream_target: Option<&UpstreamTarget>,
) -> Option<String> {
    upstream_target
        .map(|t| crate::circuit_breaker::target_key(&t.host, t.port))
        .or_else(|| {
            (proxy.upstream_id.is_none()
                && !proxy.backend_host.is_empty()
                && proxy.backend_port != 0)
                .then(|| {
                    crate::circuit_breaker::target_key(&proxy.backend_host, proxy.backend_port)
                })
        })
}

pub(crate) struct BackendAdmissionRejection {
    pub(crate) plugin_name: String,
    pub(crate) status_code: u16,
    pub(crate) body: Bytes,
    pub(crate) headers: HashMap<String, String>,
}

/// Rejection source recorded for a request shed by the destination-wide
/// `http2MaxRequests` breaker. A fixed constant: it is logged and would
/// otherwise be an unbounded label.
pub(crate) const DESTINATION_ACTIVE_REQUEST_REJECTION_SOURCE: &str =
    "__destination_active_requests";

/// Body returned for a destination at its `http2MaxRequests` ceiling. Names no
/// destination, Service, subset, or host.
const DESTINATION_ACTIVE_REQUEST_OVERFLOW_BODY: &[u8] =
    br#"{"error":"Destination active request limit reached"}"#;

/// Run backend admission for ONE upstream attempt.
///
/// Two gates, in this order:
///
/// 1. The DestinationRule `connectionPool.http.http2MaxRequests` destination-wide
///    ACTIVE-REQUEST breaker (issue #3775). This is the single place every
///    HTTP-family transport funnels through before dispatch — reqwest HTTP/1.1,
///    reqwest-negotiated HTTP/2, direct HTTP/2, native gRPC, HBONE / mesh-mTLS,
///    Unix-socket sidecar ingress, and the HTTP/3 bridges — so one logical
///    destination has ONE budget no matter how many connections, pool shards, or
///    frontends serve it, and no peer SETTINGS frame can raise it. The permit
///    rides the returned [`BackendAdmissionPermitSet`], which the response body
///    owns, so it is released exactly once when the exchange terminates
///    (buffered completion, stream EOF, gRPC trailers, client disconnect,
///    backend reset, deadline, or task cancellation) rather than at response
///    headers. Every retry attempt runs this function again and therefore
///    acquires its own permit; the prior attempt's permit set is released first.
/// 2. Backend-admission plugins (adaptive concurrency and friends).
///
/// A saturated destination is shed BEFORE any backend socket is dialed, so the
/// rejection carries no backend signal: callers route it through
/// `handle_backend_admission_rejection`, which never records passive health, a
/// circuit-breaker outcome, or an adaptive-concurrency sample, and preserves the
/// gRPC / gRPC-Web rejection shape (503 → `UNAVAILABLE`). Nothing is queued
/// behind the breaker.
pub(crate) fn run_backend_admission_plugins(
    state: &ProxyState,
    plugins: &[Arc<dyn Plugin>],
    ctx: &RequestContext,
    proxy: &Proxy,
    upstream_target: Option<&UpstreamTarget>,
    protocol: ProxyProtocol,
) -> Result<Option<BackendAdmissionPermitSet>, BackendAdmissionRejection> {
    // Hot path: no configured destination cap is one `Option` read on the
    // precomputed per-port map (plus the inherited fallback), and no cap plus no
    // admission plugin returns without touching the limiter map at all.
    let policy_port = crate::proxy::dispatch_policy_port_for_target(proxy, upstream_target);
    let destination_cap = crate::proxy::resolve_backend_http2_max_requests(proxy, policy_port);
    if destination_cap.is_none() && plugins.is_empty() {
        return Ok(None);
    }

    let mut permits: Vec<Arc<dyn BackendAdmissionPermit>> = Vec::new();
    if destination_cap.is_some() {
        let scope = crate::proxy::destination_active_request_scope(proxy, policy_port);
        match state
            .backend_active_request_limit
            .try_acquire(scope, destination_cap)
        {
            Ok(Some(guard)) => {
                permits.push(Arc::new(
                    crate::backend_active_request_limit::DestinationActiveRequestPermit::new(guard),
                ));
            }
            // Unreachable while `destination_cap.is_some()`; keep the arm total.
            Ok(None) => {}
            Err(limit) => {
                if let Some(suppressed_rejections) = state
                    .backend_active_request_limit
                    .record_rejection_warning()
                {
                    warn!(
                        proxy_id = %proxy.id,
                        policy_port,
                        active_requests = limit.current,
                        max_active_requests = limit.cap,
                        suppressed_rejections,
                        "Shedding request: DestinationRule http2MaxRequests reached for destination (upstream overflow)"
                    );
                }
                return Err(BackendAdmissionRejection {
                    plugin_name: DESTINATION_ACTIVE_REQUEST_REJECTION_SOURCE.to_string(),
                    status_code: 503,
                    body: Bytes::from_static(DESTINATION_ACTIVE_REQUEST_OVERFLOW_BODY),
                    headers: HashMap::new(),
                });
            }
        }
    }

    if plugins.is_empty() {
        return Ok(BackendAdmissionPermitSet::new(permits));
    }

    let admission = BackendAdmissionContext {
        proxy,
        upstream_target,
        protocol,
    };
    for plugin in plugins {
        match plugin.try_backend_admission(ctx, &admission) {
            BackendAdmissionDecision::Continue => {}
            BackendAdmissionDecision::Admit(permit) => permits.push(permit),
            BackendAdmissionDecision::Reject {
                status_code,
                body,
                headers,
            } => {
                return Err(BackendAdmissionRejection {
                    plugin_name: plugin.name().to_string(),
                    status_code,
                    body: Bytes::from(body),
                    headers,
                });
            }
        }
    }

    Ok(BackendAdmissionPermitSet::new(permits))
}

/// Record the outcome of a backend request across all observability systems:
/// - Circuit breaker (success/failure)
/// - Passive health checks
/// - Least-latency load balancer (backend TTFB)
///
/// It never touches least-connections accounting: every path that counts a
/// backend connection holds a `LoadBalancerConnectionGuard`, whose drop is
/// the one release, so an early return between start and end cannot leak a
/// count and an outcome record cannot release one twice. The name keeps its
/// `_no_conn_end` suffix although no connection-ending variant remains:
/// `record_backend_outcome(` is the admission-permit method, and several
/// source-contract tests key on these exact call texts.
///
/// Route-override plugins must pass the shadowed effective proxy so passive
/// health and least-latency reporting attribute to the upstream that was
/// actually dispatched to.
///
/// Client-side outcomes that never reached a backend (client disconnects and
/// gateway request-body-limit rejects) are handled centrally: they carry no
/// signal about backend health, so they route the circuit breaker to
/// `record_neutral` AND skip the least-latency sample and passive-health report
/// entirely. Callers that detect these outcomes can therefore set
/// `connection_error` to whatever is most accurate for their path without
/// worrying about poisoning backend health — the neutral arm suppresses
/// latency/passive regardless, and is evaluated before `connection_error` for
/// the breaker.
#[allow(clippy::too_many_arguments)]
pub(crate) fn record_backend_outcome_no_conn_end(
    state: &ProxyState,
    proxy: &Proxy,
    lb_snapshot: &LoadBalancerCacheInner,
    selected_balancer: Option<&Arc<LoadBalancer>>,
    upstream_target: Option<&UpstreamTarget>,
    final_cb_target_key: Option<&str>,
    response_status: u16,
    connection_error: bool,
    error_class: Option<ErrorClass>,
    cb_settlement: crate::proxy::BreakerSettlement,
    skip_circuit_breaker_record: bool,
    backend_elapsed: Duration,
) {
    record_backend_outcome_inner(
        state,
        proxy,
        lb_snapshot,
        selected_balancer,
        upstream_target,
        final_cb_target_key,
        response_status,
        connection_error,
        error_class,
        cb_settlement,
        skip_circuit_breaker_record,
        backend_elapsed,
    );
}

/// Whether an outcome's `error_class` carries NO signal about backend health,
/// so circuit-breaker / passive-health / least-latency / adaptive-concurrency
/// accounting must treat it as neutral (no failure ding, no permit shrink, no
/// latency sample):
///
/// * `ClientDisconnect` / `RequestBodyTooLarge` / `RequestHeaderTooLarge` —
///   client/gateway-side terminals; the client gave up or exceeded a request
///   body or backend header-section size limit, which says nothing about
///   backend health.
/// * `DispatchPolicyRejected` — a gateway-side dispatch-policy shed BEFORE the
///   backend was dialed (backend-TLS-SNI reject, or the
///   `http1MaxPendingRequests` in-flight-overflow 503). The request never
///   reached the backend, so the synthetic 503 must not trip the backend's
///   circuit breaker / passive health, nor shrink its adaptive-concurrency
///   permit — those would penalize a backend that was never contacted and let
///   an overflow burst falsely eject a healthy target. Without this, default
///   CB/AC failure classification (which counts 503) would do exactly that.
/// * `GatewayBufferCapacity` — the process-wide budget for *retained* response
///   bodies refused this response (GHSA-pwcm-6rh8-f2gh). The backend answered
///   correctly and within every configured per-response ceiling; the gateway
///   was simply out of retention capacity at that instant. Counting that 503
///   against the backend would let a gateway-local memory bound eject healthy
///   targets — including every target at once, since the budget is
///   process-global and shared by all of them.
/// * `BackendConnectionLimit` — the gateway refused to open one more physical
///   connection because the destination is at its DestinationRule
///   `connectionPool.tcp.maxConnections` ceiling. Nothing was dialed and the
///   ceiling is the operator's own gateway-side policy, so counting it against
///   the destination would let a saturated cap eject a perfectly healthy
///   backend (and, with several targets saturated, every target at once). The
///   raw-TCP over-cap path settles the breaker `Neutral` for exactly this
///   reason; this keeps the HTTP-family pooled transports identical. Unlike the
///   classes above it is still pre-wire, so `retry_on_connect_failure` may
///   rotate to another target with its own admission lane.
/// * `TrustWithdrawn` — an accepted gateway trust publication withdrew an
///   authority, so a gateway-to-mesh transport dialled under the outgoing
///   generation was refused at registration, or a checked-out one was retired
///   before it could open the next stream (issue #3859). Same shape as
///   `BackendConnectionLimit`: pre-wire (the redial builds from the already
///   published verifier and succeeds) and gateway policy rather than evidence
///   about the destination. Counting it would open breakers across every mesh
///   destination live at the instant of a revocation.
/// * `BackendProtocolMismatch` — the backend accepted the connection and could
///   not serve the HTTP version the client's request selected (gRPC to an
///   HTTP/1.1 backend, or a WebSocket upgrade or a request without a gRPC
///   `Content-Type` to a backend that serves only HTTP/2), and it has never
///   shown that it serves that version. The request chose the protocol, so the
///   failure describes the request and not the target. Refused and timed-out
///   connections, DNS and certificate failures keep their own classes and still
///   count.
#[inline]
pub(crate) fn client_side_no_backend_signal(error_class: Option<ErrorClass>) -> bool {
    matches!(
        error_class,
        Some(
            ErrorClass::ClientDisconnect
                | ErrorClass::RequestBodyTooLarge
                | ErrorClass::RequestHeaderTooLarge
                | ErrorClass::DispatchPolicyRejected
                | ErrorClass::GatewayBufferCapacity
                | ErrorClass::BackendConnectionLimit
                | ErrorClass::TrustWithdrawn
                | ErrorClass::BackendProtocolMismatch
        )
    )
}

/// Whether a deferred streaming outcome admitted at `admission_open_epoch` is now
/// stale for the breaker's current cycle: the breaker has opened a new generation
/// since admission, so this completion must NOT heal/reopen a HALF_OPEN cycle it
/// never probed (#1649 R4-B). Returns `false` when the proxy has no breaker
/// configured (nothing to stale-check). Shared by the body-deferred path
/// (`record_deferred_backend_dispatch`) and the synchronous after_proxy-reject
/// fallbacks (direct-H2 + buffered-gRPC) so the epoch check has a single source of
/// truth.
pub(crate) fn deferred_circuit_breaker_is_stale(
    state: &ProxyState,
    proxy: &Proxy,
    final_cb_target_key: Option<&str>,
    admission_open_epoch: u64,
) -> bool {
    let Some(cfg) = proxy.circuit_breaker.as_ref() else {
        return false;
    };
    // Inspect the CURRENT cached breaker read-only (#1649 R8): `get_or_create`
    // with this request's captured `proxy`/`cfg` would, after a config reload that
    // replaced the breaker, treat the old config as a change and write a stale
    // (old-config) breaker back into the live cache. `peek` never mutates.
    match state
        .circuit_breaker_cache
        .peek(&proxy.namespace, &proxy.id, final_cb_target_key)
    {
        // Same config still cached: stale iff a new open generation has begun since
        // admission.
        Some(cb) if cb.config() == cfg => cb.open_epoch() != admission_open_epoch,
        // Breaker evicted, or replaced by a reloaded config: the cycle this stream
        // was admitted under is gone, so the deferred outcome is stale — drop it
        // rather than record against (or resurrect) a bygone breaker.
        _ => true,
    }
}

/// Synchronous replacement for a deferred streaming dispatch outcome whose
/// response body an `after_proxy` reject replaced with a buffered one: the body
/// will never carry the deferred record, so record it now — the BACKEND's
/// captured status/error (never the plugin reject's), as the attempt's slotless
/// outcome (the probe slot was released at header time, #7030), on the breaker that admitted the attempt
/// (`cb_probe`, issue #6799). The breaker record is skipped when
/// `skip_circuit_breaker_record` is set or when the breaker opened a new cycle
/// since `admission_open_epoch` (#1649 R5); passive health and least-latency
/// still record.
///
/// Shared by the H1/H2 `StreamingH2` / `StreamingH3` reject path and the
/// buffered-request native-gRPC streaming reject path, so neither can drop the
/// outcome it exists to record.
#[allow(clippy::too_many_arguments)]
pub(crate) fn record_replaced_streaming_outcome(
    state: &ProxyState,
    proxy: &Proxy,
    lb_snapshot: &LoadBalancerCacheInner,
    selected_balancer: Option<&Arc<LoadBalancer>>,
    upstream_target: Option<&UpstreamTarget>,
    final_cb_target_key: Option<&str>,
    response_status: u16,
    connection_error: bool,
    error_class: Option<ErrorClass>,
    cb_probe: &crate::proxy::HalfOpenProbeGuard,
    skip_circuit_breaker_record: bool,
    admission_open_epoch: u64,
    backend_elapsed: Duration,
) {
    let cb_stale = !skip_circuit_breaker_record
        && deferred_circuit_breaker_is_stale(
            state,
            proxy,
            final_cb_target_key,
            admission_open_epoch,
        );
    record_backend_outcome_no_conn_end(
        state,
        proxy,
        lb_snapshot,
        selected_balancer,
        upstream_target,
        final_cb_target_key,
        response_status,
        connection_error,
        error_class,
        cb_probe.settlement_without_slot(),
        skip_circuit_breaker_record || cb_stale,
        backend_elapsed,
    );
}

/// A post-wire backend failure: the request reached the backend's application
/// layer (response headers already arrived) and then the response stalled, the
/// transport broke, or the backend over-sent before the body/trailers completed.
///
/// These classes are NOT connection errors — the request went on the wire, so
/// `connection_error` stays false and connect-failure retry replay must respect
/// method idempotency — but they ARE backend-health failures that the circuit
/// breaker / passive health / least-latency accounting AND the adaptive
/// concurrency limiter (`AdaptiveConcurrencyPermit::record`) must count. Without
/// this, a backend that returns `200` headers and then times out / RSTs
/// mid-stream (or floods past the response-size cap) is recorded as healthy
/// because neither `connection_error` nor a 5xx status is set (see the streaming
/// `IdleReadTimeoutBody` / native-H3 read-timeout paths and
/// `record_deferred_backend_admission`).
///
/// `ResponseBodyTooLarge` IS included: an oversized backend response is a backend
/// fault (the existing limiter contract), even though the gateway is the one that
/// cuts it. `ClientDisconnect` / `RequestBodyTooLarge` are excluded — they are
/// client/gateway-side and already neutralized by `client_side_no_backend_signal`;
/// `GracefulRemoteClose` is a clean close.
#[inline]
pub(crate) fn error_class_is_post_wire_backend_failure(error_class: Option<ErrorClass>) -> bool {
    matches!(
        error_class,
        Some(
            ErrorClass::ReadWriteTimeout
                | ErrorClass::ConnectionReset
                | ErrorClass::ConnectionClosed
                | ErrorClass::ProtocolError
                | ErrorClass::ResponseBodyTooLarge
        )
    )
}

/// The HTTP/1.1 exchange a dispatcher ran, which decides what a connection the
/// backend ended without an answer says ([`attribute_http1_dispatch_failure`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Http1Exchange {
    /// A request on a transport that does not record HTTP/1.1 answers (reqwest),
    /// or a connection that was still being set up. A missing answer keeps its
    /// transport class: nothing here could have shown that the target serves
    /// HTTP/1.1.
    Unrecorded,
    /// A plain request on the direct HTTP/1.1 pool or inside an HBONE tunnel.
    Request,
    /// A WebSocket upgrade. An HTTP/2-only server that a TLS client offers no
    /// ALPN protocol completes the TLS handshake and then closes, so a missing
    /// answer is what this request gets from a healthy gRPC server.
    WebSocketUpgrade,
}

/// Attribute a failed HTTP/1.1 dispatch that its transport classified as
/// `transport_class`.
///
/// The TCP connection was accepted, and the request (no gRPC `Content-Type`, or
/// a WebSocket upgrade) selected HTTP/1.1. The failure is the target's only if
/// the target has shown that it serves HTTP/1.1
/// ([`crate::proxy::backend_capabilities::ServedHttpVersions`]); otherwise it
/// becomes [`ErrorClass::BackendProtocolMismatch`], which counts against nobody:
///
/// * The backend refused the ALPN offer or answered with bytes that are not
///   HTTP/1.x: charged only if the target has answered HTTP/1.1 before. With
///   `dial_started`, the time the connection was dialled, that is charged once:
///   the target then no longer counts as serving HTTP/1.1, and only the failure
///   that ended the evidence counts. A target that has answered HTTP/1.1 since
///   the dial keeps its evidence, and the late failure counts against nobody.
///   A connection of unknown age (`None`: reqwest, or one from the idle set)
///   leaves the evidence alone.
/// * The backend closed or reset the connection without an answer: a
///   [`Http1Exchange::WebSocketUpgrade`] follows the same test. A plain
///   [`Http1Exchange::Request`] stays charged, because that is also how a
///   crashed HTTP/1.1 backend looks, unless the target has completed HTTP/2 and
///   never answered HTTP/1.1.
///
/// Every other failure keeps `transport_class` and still counts: a refused or
/// timed-out connection, DNS, certificates, read timeouts, port exhaustion.
///
/// Only the class changes. The request head may already be on the wire, so
/// callers derive `connection_error`, `request_on_wire`, and the client status
/// from `transport_class`. Error path only.
#[inline(never)]
pub(crate) fn attribute_http1_dispatch_failure(
    registry: &crate::proxy::backend_capabilities::BackendCapabilityRegistry,
    proxy: &Proxy,
    upstream_target: Option<&UpstreamTarget>,
    exchange: Http1Exchange,
    dial_started: Option<Instant>,
    error: &(dyn std::error::Error + 'static),
    transport_class: ErrorClass,
) -> ErrorClass {
    // The client or the gateway itself ended it: already nobody's failure.
    if client_side_no_backend_signal(Some(transport_class)) {
        return transport_class;
    }
    let served =
        || crate::proxy::served_http_versions_for_backend_target(registry, proxy, upstream_target);
    let mismatch = if crate::retry::error_is_non_http1_answer(error)
        || crate::retry::error_is_alpn_refusal(error)
    {
        match dial_started {
            Some(dial_started) => !crate::proxy::note_http1_refusal_for_backend_target(
                registry,
                proxy,
                upstream_target,
                dial_started,
            ),
            None => !served().http1,
        }
    } else {
        match exchange {
            Http1Exchange::Unrecorded => false,
            Http1Exchange::Request => {
                crate::retry::error_is_unanswered_close(error) && served().only_http2()
            }
            Http1Exchange::WebSocketUpgrade => {
                crate::retry::error_is_unanswered_close(error) && !served().http1
            }
        }
    };
    if mismatch {
        ErrorClass::BackendProtocolMismatch
    } else {
        transport_class
    }
}

/// [`attribute_http1_dispatch_failure`] for a failed WebSocket upgrade.
///
/// A backend that answered the upgrade with an ordinary HTTP response refused
/// it in HTTP/1.1, so this also records that the target serves HTTP/1.1. The
/// dispatch loops record a completed upgrade themselves.
#[inline(never)]
pub(crate) fn attribute_websocket_dial_failure(
    registry: &crate::proxy::backend_capabilities::BackendCapabilityRegistry,
    proxy: &Proxy,
    upstream_target: Option<&UpstreamTarget>,
    dial_started: Instant,
    error: &(dyn std::error::Error + 'static),
    transport_class: ErrorClass,
) -> ErrorClass {
    if crate::retry::error_is_websocket_http_refusal(error) {
        crate::proxy::note_http1_answer_for_backend_target(registry, proxy, upstream_target);
        return transport_class;
    }
    attribute_http1_dispatch_failure(
        registry,
        proxy,
        upstream_target,
        Http1Exchange::WebSocketUpgrade,
        Some(dial_started),
        error,
        transport_class,
    )
}

/// Settle the circuit breaker for a failed attempt that a retry supersedes or
/// that never produced a response head. A class with no backend-health signal
/// ([`client_side_no_backend_signal`]) returns the slot without moving health,
/// exactly as [`apply_circuit_breaker_outcome`] treats it on the served path,
/// so an attempt is judged the same whether or not it was retried.
pub(crate) fn settle_circuit_breaker_attempt_failure(
    cb: &crate::circuit_breaker::CircuitBreaker,
    response_status: u16,
    connection_error: bool,
    error_class: Option<ErrorClass>,
    ticket: crate::circuit_breaker::ProbeTicket,
) {
    use crate::circuit_breaker::BreakerOutcome;
    let outcome = if client_side_no_backend_signal(error_class) {
        BreakerOutcome::Neutral
    } else {
        BreakerOutcome::Failure {
            status_code: response_status,
            connection_error,
        }
    };
    cb.settle(ticket, outcome);
}

/// Classify a backend outcome and apply it to `cb`. This is the circuit-breaker
/// arm of [`record_backend_outcome_inner`], extracted so the gRPC streaming probe
/// recorder can settle the breaker at the upload-termination / response-completion
/// join (#1649 item 3) using the identical classification rules:
///   * client-side (disconnect / request-body-too-large) → NEUTRAL,
///   * pre-wire connection error → connection-level failure (gated by
///     `trip_on_connection_errors`),
///   * configured `failure_status_codes` → status failure (ungated),
///   * post-wire backend failure (mid-stream timeout / reset) → connection-level
///     failure even with a healthy status,
///   * otherwise → success.
pub(crate) fn apply_circuit_breaker_outcome(
    cb: &crate::circuit_breaker::CircuitBreaker,
    response_status: u16,
    connection_error: bool,
    error_class: Option<ErrorClass>,
    ticket: crate::circuit_breaker::ProbeTicket,
) {
    use crate::circuit_breaker::BreakerOutcome;
    let outcome = if client_side_no_backend_signal(error_class) {
        BreakerOutcome::Neutral
    } else if connection_error {
        BreakerOutcome::Failure {
            status_code: response_status,
            connection_error: true,
        }
    } else if cb.config().failure_status_codes.contains(&response_status) {
        BreakerOutcome::Failure {
            status_code: response_status,
            connection_error: false,
        }
    } else if error_class_is_post_wire_backend_failure(error_class) {
        BreakerOutcome::Failure {
            status_code: response_status,
            connection_error: true,
        }
    } else {
        BreakerOutcome::Success
    };
    cb.settle(ticket, outcome);
}

/// Like [`apply_circuit_breaker_outcome`], but for a DEFERRED streaming outcome:
/// if the breaker has advanced to a new open generation since this request was
/// admitted (`cb.open_epoch() != admission_open_epoch`), the completion is stale
/// for the current cycle — a stream admitted while the breaker was CLOSED must
/// not heal/reopen a later HALF_OPEN cycle it never probed (#1649 round-4 B). In
/// that case record NEUTRAL (release any slot, no health change); otherwise apply
/// the outcome normally.
pub(crate) fn apply_deferred_circuit_breaker_outcome(
    cb: &crate::circuit_breaker::CircuitBreaker,
    response_status: u16,
    connection_error: bool,
    error_class: Option<ErrorClass>,
    ticket: crate::circuit_breaker::ProbeTicket,
    admission_open_epoch: u64,
) {
    if cb.open_epoch() != admission_open_epoch {
        cb.settle(ticket, crate::circuit_breaker::BreakerOutcome::Neutral);
        return;
    }
    apply_circuit_breaker_outcome(cb, response_status, connection_error, error_class, ticket);
}

/// Whether [`apply_circuit_breaker_outcome`] would record a backend FAILURE (as
/// opposed to a success or a client-side neutral). Lets the gRPC streaming probe
/// recorder record failures promptly at response completion while deferring a
/// clean SUCCESS until request-upload termination, so a late client-upload
/// overflow cannot falsely heal the breaker.
pub(crate) fn circuit_breaker_outcome_is_failure(
    failure_status_codes: &[u16],
    response_status: u16,
    connection_error: bool,
    error_class: Option<ErrorClass>,
) -> bool {
    if client_side_no_backend_signal(error_class) {
        false
    } else {
        connection_error
            || failure_status_codes.contains(&response_status)
            || error_class_is_post_wire_backend_failure(error_class)
    }
}

#[allow(clippy::too_many_arguments)]
fn record_backend_outcome_inner(
    state: &ProxyState,
    proxy: &Proxy,
    lb_snapshot: &LoadBalancerCacheInner,
    selected_balancer: Option<&Arc<LoadBalancer>>,
    upstream_target: Option<&UpstreamTarget>,
    final_cb_target_key: Option<&str>,
    response_status: u16,
    connection_error: bool,
    error_class: Option<ErrorClass>,
    cb_settlement: crate::proxy::BreakerSettlement,
    skip_circuit_breaker_record: bool,
    backend_elapsed: Duration,
) {
    // Record backend TTFB for least-latency load balancing (passive path).
    // Only record when:
    //   1. The outcome is not a client-caused disconnect. A client that gave up
    //      before (or mid-) request tells us nothing about backend latency, so a
    //      synthetic status (e.g. a 413 we emitted) must not feed the EWMA.
    //   2. No connection error (timeouts/refused don't reflect real latency)
    //   3. Response is non-5xx (error responses may have artificially low latency
    //      from fast-failing backends, which would skew the EWMA toward broken targets)
    //   4. No active health checks configured for this upstream — when active probes
    //      exist, they provide consistent, controlled RTT measurements and take
    //      precedence over passive TTFB which includes variable application processing time.
    //      Use running probes (not merely configured active checks) so SD-only
    //      upstreams sample TTFB until discovery actually starts probe tasks.
    let client_side_no_backend_signal = client_side_no_backend_signal(error_class);
    // A post-wire backend failure (a streaming `ReadWriteTimeout`, or a
    // mid-response reset/close) is NOT a `connection_error` — the request
    // reached the wire — but it must still count as a backend-health failure.
    // Fold it into the failure signal used for latency / circuit-breaker /
    // passive-health accounting below, WITHOUT touching `connection_error`
    // itself (which gates connect-failure retry replay).
    let backend_failure = connection_error || error_class_is_post_wire_backend_failure(error_class);

    if !client_side_no_backend_signal
        && let (Some(upstream_id), Some(target)) = (proxy.upstream_id.as_deref(), upstream_target)
    {
        let has_active_hc = state
            .health_checker
            .has_running_active_probes(&proxy.namespace, upstream_id);
        if !has_active_hc && let Some(balancer) = selected_balancer {
            if backend_failure || response_status >= 500 {
                // Failed attempts count toward warm-up exit with a penalty EWMA
                // so a persistently failing target cannot remain biased-best.
                balancer.record_failed_attempt(target);
            } else if response_status < 500 {
                let latency_us = backend_elapsed.as_micros() as u64;
                balancer.record_latency(target, latency_us);
            }
        }
    }

    // Record circuit breaker result against the final target's breaker.
    // For retries, intermediate failures were already recorded per-target inside
    // the retry loop, so this only records the final attempt's outcome.
    //
    // The outcome settles on the breaker instance that ADMITTED this attempt
    // (`cb_settlement`), and only while that instance is still the cached
    // breaker for the final key. A breaker that has since been replaced by a
    // reload (A→B, or A→B→A) or reclaimed and recreated is a different
    // instance: the outcome is stale and is dropped, and any probe slot is
    // returned on the admitting breaker. Resolving the breaker again from the
    // request's captured config would instead overwrite live, possibly OPEN,
    // state (issue #6799).
    if !skip_circuit_breaker_record && let Some(cb) = cb_settlement.breaker.as_ref() {
        if state.circuit_breaker_cache.is_current(
            &proxy.namespace,
            &proxy.id,
            final_cb_target_key,
            cb,
        ) {
            apply_circuit_breaker_outcome(
                cb,
                response_status,
                connection_error,
                error_class,
                cb_settlement.ticket,
            );
        } else {
            cb.settle(
                cb_settlement.ticket,
                crate::circuit_breaker::BreakerOutcome::Neutral,
            );
        }
    }

    // Passive health check reporting (O(1) upstream lookup via index).
    //
    // Skip entirely for client-caused disconnects: the client gave up before (or
    // mid-) request, so the outcome carries no signal about backend health. The
    // synthetic status we emit (e.g. a 413 on an oversized upload, or a 502 when
    // the client aborts the upload) must touch neither a phantom <500 success
    // that would reset failure tracking and re-admit an unhealthy target, nor a
    // failure when that status happens to be in `unhealthy_status_codes`. The
    // sibling H3 oversized/abort paths rely on this so their "must not poison
    // backend passive health" comments hold.
    if !client_side_no_backend_signal
        && let (Some(upstream_id), Some(target)) = (proxy.upstream_id.as_deref(), upstream_target)
        && let Some(upstream) =
            LoadBalancerCache::get_upstream_from(lb_snapshot, &proxy.namespace, upstream_id)
    {
        let passive = passive_health_for_target(proxy, &upstream, target);
        state.health_checker.report_response(
            &proxy.namespace,
            &proxy.id,
            upstream_id,
            target,
            response_status,
            backend_failure,
            passive,
        );
    }
}

pub(crate) fn passive_health_for_target<'a>(
    proxy: &'a Proxy,
    upstream: &'a Upstream,
    target: &UpstreamTarget,
) -> Option<&'a PassiveHealthCheck> {
    // Precedence: per-port override (portLevelSettings[].outlierDetection) >
    // per-subset (subsets[].trafficPolicy.outlierDetection) > upstream-level.
    proxy
        .dispatch_port_overrides
        .as_ref()
        .and_then(|overrides| overrides.get(&target.dispatch_policy_port()))
        .and_then(|override_config| override_config.passive_health_check.as_ref())
        .or_else(|| {
            // Subset-bound proxy: prefer the subset's resolved passive-health
            // overlay over the upstream-level one. The maxEjectionPercent cap is
            // resolved with this SAME precedence by
            // `LoadBalancerCache::max_ejection_percent_resolved_from`, so the cap
            // and these thresholds always come from the same tier.
            proxy
                .upstream_subset
                .as_deref()
                .and_then(|subset| upstream.resolved_subset_tls.get(subset))
                .and_then(|resolved| resolved.passive_health_check.as_ref())
        })
        .or_else(|| {
            upstream
                .health_checks
                .as_ref()
                .and_then(|hc| hc.passive.as_ref())
        })
}

/// Resolve the hash key for consistent-hashing or sticky-session load balancing.
pub(crate) fn resolve_hash_key<H: RequestHeaderLookup + ?Sized>(
    strategy: &HashOnStrategy,
    client_ip: &str,
    headers: &H,
) -> (String, bool) {
    match strategy {
        HashOnStrategy::Ip => (client_ip.to_owned(), false),
        HashOnStrategy::Header(name) => {
            // Header names in ctx.headers are stored as-is from hyper (lowercased)
            let value = headers
                .request_header(name.as_str())
                .map(str::to_owned)
                .unwrap_or_default();
            if value.is_empty() {
                (client_ip.to_owned(), false)
            } else {
                (value, false)
            }
        }
        HashOnStrategy::Cookie(name) => {
            // Parse the Cookie header to find the named cookie
            if let Some(cookie_header) = headers.request_header("cookie") {
                for part in cookie_header.split(';') {
                    let part = part.trim();
                    if let Some((k, v)) = part.split_once('=')
                        && k.trim() == name.as_str()
                    {
                        let v = v.trim();
                        if !v.is_empty() {
                            return (v.to_string(), false);
                        }
                    }
                }
            }
            // Cookie not found — use IP and signal that we need to set the cookie
            (client_ip.to_owned(), true)
        }
    }
}

/// Request-derived inputs shared by every retry-target selection path.
#[derive(Clone, Copy)]
pub(crate) struct RetryTargetRequest<'a> {
    pub(crate) base_hash_key: &'a str,
    pub(crate) client_ip: &'a str,
    pub(crate) proxy_headers: &'a dyn RequestHeaderLookup,
    pub(crate) request_authority: Option<&'a str>,
}

/// Select the next retry DIAL target with per-port DestinationRule awareness.
///
/// Six retry sites (HTTP/H2, gRPC, and WebSocket in `src/proxy/mod.rs` plus
/// the three H3 paths in `src/http3/{cross_protocol,server,websocket}.rs`)
/// previously open-coded the same five-step sequence. This helper owns the
/// full retry-selection contract:
///
/// 1. Reconcile a concretized `prev_target` (wildcard dial clone) back to the
///    exact CONFIGURED selection identity it came from, via
///    [`LoadBalancerCache::configured_sticky_identity_target_from`]. Exclusion
///    walks the configured target set; comparing a concrete dial host to a
///    configured `*.example.com` entry would miss the just-tried backend.
/// 2. Compute the per-port override port that covers that configured identity
///    (if any).
/// 3. If the failed target sits in an override lane, recompute the retry hash
///    key from the same effective selection strategy used by initial dispatch
///    (per-port, subset, then upstream) so consistent-hash buckets stay
///    consistent on the retry attempt; otherwise reuse the steady-state
///    `base_hash_key`.
/// 4. Build a `HealthContext` whose `max_ejection_percent` honours the
///    per-port `passive_health_check` override when one is configured.
/// 5. Dispatch to the appropriate `select_next_target_*_from` variant —
///    subset-vs-no-subset crossed with port-vs-no-port (four variants) —
///    excluding the exact configured identity (full routing/policy field set).
/// 6. Re-concretize the selected CONFIGURED candidate with `request_authority`
///    before returning, so callers receive a DIAL target ready for URL / DNS /
///    SNI / pool / circuit-breaker use. A selected wildcard with missing or
///    non-matching authority fails closed (`None`) rather than dialing the
///    literal `*.example.com`.
///
/// `request_authority` must be the same validated inbound routing host already
/// used for the initial
/// [`concretize_wildcard_target_for_request`] call — never backend-controlled.
///
/// Drift between the open-coded copies of step 3 is what produced the H3
/// retry hash-key bug fixed in commit `a8d62bd1`. Centralising the sequence
/// here keeps future per-port LB additions from re-introducing that drift.
///
/// # Performance
///
/// The ordinary no-retry path does not call this helper. On retry, all-concrete
/// upstreams pay only the existing selection work (identity mapping is a
/// precomputed boolean). Wildcard upstreams may scan the small configured
/// target set for identity reconciliation; that cost is retry-only.
/// `epoch.load_balancer` is an already-cloned `Arc` snapshot, `HealthContext`
/// is borrowed, and the only steady-state allocation is the optional `String`
/// from `resolve_hash_key()` on the override-lane branch (plus a dial clone
/// when a wildcard candidate is selected).
pub(crate) fn select_next_retry_target(
    state: &ProxyState,
    epoch: &RequestEpoch,
    proxy: &Proxy,
    prev_target: &UpstreamTarget,
    request: RetryTargetRequest<'_>,
) -> Option<Arc<UpstreamTarget>> {
    select_next_retry_target_filtered(state, epoch, proxy, prev_target, None, request)
}

/// Like [`select_next_retry_target`], but additionally requires `eligible` of
/// every candidate.
///
/// Retry-only. `prev_target` still drives per-port lane / hash recomputation
/// and remains the excluded identity; `eligible` is handed to the load balancer
/// so it is applied in the SAME bounded pass that builds the candidate lane.
/// One selection runs regardless of how many pool entries are ineligible.
/// `None` for `eligible` is identical to [`select_next_retry_target`].
fn select_next_retry_target_filtered(
    state: &ProxyState,
    epoch: &RequestEpoch,
    proxy: &Proxy,
    prev_target: &UpstreamTarget,
    eligible: Option<&dyn Fn(&UpstreamTarget) -> bool>,
    request: RetryTargetRequest<'_>,
) -> Option<Arc<UpstreamTarget>> {
    let upstream_id = proxy.upstream_id.as_deref()?;

    // Configured selection identity for exclusion — not the dial clone.
    let primary_exclude = LoadBalancerCache::configured_sticky_identity_target_from(
        &epoch.load_balancer,
        &proxy.namespace,
        upstream_id,
        prev_target,
    );

    // Stack-only: a borrowed exclude plus an optional borrowed predicate. No
    // heap allocation on the ordinary single-exclusion retry path.
    let filter = match eligible {
        Some(eligible) => RetryCandidateFilter::excluding_eligible(primary_exclude, eligible),
        None => RetryCandidateFilter::excluding(primary_exclude),
    };

    let retry_override_port =
        crate::proxy::retry_port_override_dispatch_port(proxy, primary_exclude).filter(|port| {
            LoadBalancerCache::has_port_override_state_from(
                &epoch.load_balancer,
                &proxy.namespace,
                upstream_id,
                *port,
            )
        });

    // Recompute the retry hash key from the same effective strategy used by
    // initial port/subset dispatch. Steady-state retries without a live port
    // lane reuse the borrowed `base_hash_key`, keeping zero-allocation behavior.
    let rehashed;
    let retry_key: &str = if let Some(port) = retry_override_port {
        let strategy = LoadBalancerCache::get_hash_on_strategy_for_selection_from(
            &epoch.load_balancer,
            &proxy.namespace,
            upstream_id,
            Some(port),
            proxy.upstream_subset.as_deref(),
        );
        rehashed = resolve_hash_key(&strategy, request.client_ip, request.proxy_headers).0;
        &rehashed
    } else {
        request.base_hash_key
    };

    let (max_ejection_percent, min_health_percent) =
        LoadBalancerCache::passive_ejection_bounds_resolved_from(
            &epoch.load_balancer,
            &proxy.namespace,
            upstream_id,
            proxy,
            retry_override_port,
        );
    let health_ctx = HealthContext {
        active_unhealthy: &state.health_checker.active_unhealthy_targets,
        proxy_passive: state
            .health_checker
            .passive_state(&proxy.namespace, &proxy.id),
        // Same precedence as the steady-state path and `passive_health_for_target`
        // (per-port > per-subset > upstream). `retry_override_port` is already
        // `Some` only when a live per-port override covers the retried target.
        max_ejection_percent,
        min_health_percent,
    };

    let selected = if let Some(subset_name) = proxy.upstream_subset.as_deref() {
        if let Some(port) = retry_override_port {
            LoadBalancerCache::select_next_target_for_port_subset_filtered_from(
                &epoch.load_balancer,
                &proxy.namespace,
                upstream_id,
                retry_key,
                port,
                subset_name,
                filter,
                Some(&health_ctx),
            )
        } else {
            LoadBalancerCache::select_next_target_subset_filtered_from(
                &epoch.load_balancer,
                &proxy.namespace,
                upstream_id,
                retry_key,
                subset_name,
                filter,
                Some(&health_ctx),
            )
        }
    } else if let Some(port) = retry_override_port {
        LoadBalancerCache::select_next_target_for_port_filtered_from(
            &epoch.load_balancer,
            &proxy.namespace,
            upstream_id,
            retry_key,
            port,
            filter,
            Some(&health_ctx),
        )
    } else {
        LoadBalancerCache::select_next_target_filtered_from(
            &epoch.load_balancer,
            &proxy.namespace,
            upstream_id,
            retry_key,
            filter,
            Some(&health_ctx),
        )
    }?;

    // Return a DIAL target. Never hand callers a literal wildcard host.
    concretize_retry_dial_target(selected, request.request_authority)
}

/// Select the next retry dial target that satisfies `is_eligible`.
///
/// Shared by the H3→HTTP plain and H3 WebSocket retry paths (issue #3620).
/// Preserves the ordinary retry contract (LB algorithm, health/ejection,
/// locality, subset / per-port lanes, per-port `hash_on` recomputation,
/// wildcard concretization) while excluding the original failed identity.
///
/// `is_eligible` is pushed DOWN into load-balancer selection so ineligible
/// pool entries are dropped in the same bounded pass that already builds the
/// candidate mask. Exactly one selection runs, costing one scan of the target
/// lane and no additional allocation, regardless of how many entries are
/// ineligible. An all-ineligible lane therefore fails closed (`None`)
/// immediately rather than re-running selection per skipped target.
///
/// The predicate sees CONFIGURED pool entries, before wildcard concretization.
/// That is sound for transport eligibility, which reads only tags / port /
/// policy lane — fields concretization preserves — and it is what keeps the
/// filter inside the single selection pass. Do not reintroduce an outer
/// probe loop with a growing exclusion set: with
/// [`crate::config::types::MAX_TARGETS_PER_UPSTREAM`] configured targets that
/// is quadratic work plus a per-probe allocation on a request path.
pub(crate) fn select_next_eligible_retry_target(
    state: &ProxyState,
    epoch: &RequestEpoch,
    proxy: &Proxy,
    prev_target: &UpstreamTarget,
    request: RetryTargetRequest<'_>,
    is_eligible: &dyn Fn(&UpstreamTarget) -> bool,
) -> Option<Arc<UpstreamTarget>> {
    let eligible: Option<&dyn Fn(&UpstreamTarget) -> bool> = Some(is_eligible);
    select_next_retry_target_filtered(state, epoch, proxy, prev_target, eligible, request)
}

/// H3-eligible variant of [`select_next_eligible_retry_target`].
///
/// Unix-socket candidates are filtered; mesh HBONE / Sidecar mTLS targets
/// remain eligible once the plain and WebSocket bridges share those pools.
pub(crate) fn select_next_h3_eligible_retry_target(
    state: &ProxyState,
    epoch: &RequestEpoch,
    proxy: &Proxy,
    prev_target: &UpstreamTarget,
    request: RetryTargetRequest<'_>,
) -> Option<Arc<UpstreamTarget>> {
    select_next_eligible_retry_target(
        state,
        epoch,
        proxy,
        prev_target,
        request,
        &h3_dispatch_target_eligible,
    )
}

/// Concretize a CONFIGURED retry candidate into a DIAL target.
///
/// Concrete hosts pass through unchanged. Wildcard hosts require a matching
/// `request_authority`; missing or non-matching authority fails closed with
/// `None` rather than returning the literal `*.example.com` for dial / DNS /
/// SNI / pool use. This is intentionally stricter than
/// [`concretize_wildcard_target_for_request`], which leaves an unmatched
/// wildcard untouched for the initial-selection path.
fn concretize_retry_dial_target(
    configured: Arc<UpstreamTarget>,
    request_authority: Option<&str>,
) -> Option<Arc<UpstreamTarget>> {
    if !configured.host.starts_with("*.") {
        return Some(configured);
    }
    let request_host = request_authority?;
    if !crate::config::types::wildcard_matches(&configured.host, request_host) {
        return None;
    }
    let mut concrete = configured.as_ref().clone();
    concrete.host = request_host.to_string();
    Some(Arc::new(concrete))
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::Mutex;

    use tracing_subscriber::fmt::MakeWriter;

    use super::*;

    #[derive(Clone, Default)]
    struct SharedLogWriter(Arc<Mutex<Vec<u8>>>);

    impl io::Write for SharedLogWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for SharedLogWriter {
        type Writer = Self;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    fn capture_dispatch_warns<F, R>(f: F) -> (R, String)
    where
        F: FnOnce() -> R,
    {
        crate::diagnostic_test_interest::ensure_interest_floor();
        let writer = SharedLogWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_target(false)
            .without_time()
            .with_max_level(tracing::Level::WARN)
            .with_writer(writer.clone())
            .finish();
        let result = tracing::subscriber::with_default(subscriber, f);
        let log = String::from_utf8(writer.0.lock().unwrap().clone())
            .expect("dispatch log must be utf-8");
        (result, log)
    }

    crate::diagnostic_test_interest::capture_regression!(
        capture_dispatch_warns,
        tracing::Level::WARN,
        excluded = tracing::Level::DEBUG
    );

    fn target(host: &str) -> Arc<UpstreamTarget> {
        Arc::new(UpstreamTarget {
            host: host.to_string(),
            port: 443,
            service_port_policy_key: None,
            weight: 1,
            tags: HashMap::new(),
            locality: None,
            path: None,
        })
    }

    fn target_with_tags(tags: &[(&str, &str)]) -> UpstreamTarget {
        UpstreamTarget {
            host: "10.0.0.10".to_string(),
            port: 8080,
            service_port_policy_key: None,
            weight: 1,
            tags: tags
                .iter()
                .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
                .collect(),
            locality: None,
            path: None,
        }
    }

    #[test]
    fn direct_http_mesh_transport_refusal_detects_mesh_required_targets() {
        assert_eq!(direct_http_mesh_transport_refusal(None), None);
        assert_eq!(
            direct_http_mesh_transport_refusal(Some(&target_with_tags(&[]))),
            None
        );
        assert_eq!(
            direct_http_mesh_transport_refusal(Some(&target_with_tags(&[(
                crate::proxy::hbone_pool::HBONE_TARGET_TAG,
                "true",
            )]))),
            Some("HBONE dispatch required for this backend target")
        );
        assert_eq!(
            direct_http_mesh_transport_refusal(Some(&target_with_tags(&[(
                crate::proxy::mesh_mtls_pool::MESH_MTLS_TARGET_TAG,
                "true",
            )]))),
            Some("Sidecar mTLS dispatch required for this backend target")
        );
        assert_eq!(
            direct_http_mesh_transport_refusal(Some(&target_with_tags(&[(
                crate::proxy::mesh_mtls_pool::MESH_CROSS_CLUSTER_TAG,
                "true",
            )]))),
            Some("cross-cluster mesh transport dispatch required for this backend target")
        );
    }

    #[test]
    fn direct_http_mesh_transport_refusal_prioritizes_cross_cluster_shape() {
        assert_eq!(
            direct_http_mesh_transport_refusal(Some(&target_with_tags(&[
                (crate::proxy::hbone_pool::HBONE_TARGET_TAG, "true"),
                (crate::proxy::mesh_mtls_pool::MESH_CROSS_CLUSTER_TAG, "true",),
            ]))),
            Some("cross-cluster mesh transport dispatch required for this backend target")
        );
    }

    #[test]
    fn h3_bridge_transport_refusal_rejects_unix_targets() {
        let unix = target_with_tags(&[(
            crate::proxy::unix_backend::MESH_UNIX_SOCKET_TAG,
            "/run/ferrum/app.sock",
        )]);
        assert_eq!(
            direct_http_mesh_transport_refusal(Some(&unix)),
            None,
            "the H1/H2 mesh-only guard must leave Unix dispatch to its real socket path"
        );
        assert_eq!(
            h3_bridge_transport_refusal(Some(&unix)),
            Some("Unix socket dispatch required for this backend target")
        );
        assert!(!h3_dispatch_target_eligible(&unix));
    }

    #[test]
    fn h3_bridge_transport_refusal_allows_mesh_tagged_targets() {
        let hbone = target_with_tags(&[(crate::proxy::hbone_pool::HBONE_TARGET_TAG, "true")]);
        let mtls =
            target_with_tags(&[(crate::proxy::mesh_mtls_pool::MESH_MTLS_TARGET_TAG, "true")]);
        assert_eq!(h3_bridge_transport_refusal(Some(&hbone)), None);
        assert_eq!(h3_bridge_transport_refusal(Some(&mtls)), None);
        assert!(h3_dispatch_target_eligible(&hbone));
        assert!(h3_dispatch_target_eligible(&mtls));
    }

    #[test]
    fn a_direct_socket_refuses_every_target_with_a_transport_of_its_own() {
        use crate::proxy::{hbone_pool, mesh_mtls_pool, unix_backend};

        let hbone = "HBONE dispatch required for this backend target";
        let sidecar = "Sidecar mTLS dispatch required for this backend target";
        let remote = "cross-cluster mesh transport dispatch required for this backend target";
        let unix = "Unix socket dispatch required for this backend target";
        for (tag, value, reason) in [
            (hbone_pool::HBONE_TARGET_TAG, "true", hbone),
            (mesh_mtls_pool::MESH_MTLS_TARGET_TAG, "true", sidecar),
            (mesh_mtls_pool::MESH_CROSS_CLUSTER_TAG, "true", remote),
            (unix_backend::MESH_UNIX_SOCKET_TAG, "/run/app.sock", unix),
        ] {
            let target = target_with_tags(&[(tag, value)]);
            assert_eq!(
                direct_socket_transport_refusal(&target),
                Some(reason),
                "{tag}"
            );
            let refused = admit_stream_target("orders", &target)
                .expect_err("a stream proxy cannot provide this transport");
            assert_eq!(refused.kind, StreamSetupKind::TargetTransportRequired);
            assert_eq!(
                refused.to_string(),
                format!("Backend target refused: 10.0.0.10:8080 of upstream orders: {reason}")
            );
        }
    }

    #[test]
    fn a_direct_socket_accepts_targets_without_a_transport_tag() {
        let untagged: [&[(&str, &str)]; 3] = [
            &[],
            &[("version", "v2"), ("upstream.service.name", "orders")],
            &[(crate::proxy::hbone_pool::HBONE_TARGET_TAG, "false")],
        ];
        for tags in untagged {
            let target = target_with_tags(tags);
            assert_eq!(direct_socket_transport_refusal(&target), None, "{tags:?}");
            assert!(admit_stream_target("orders", &target).is_ok(), "{tags:?}");
        }
    }

    #[test]
    fn wildcard_target_uses_concrete_request_host() {
        let concrete = concretize_wildcard_target_for_request(
            Some(target("*.example.com")),
            Some("api.example.com"),
        )
        .expect("target remains");

        assert_eq!(concrete.host, "api.example.com");
        assert_eq!(concrete.port, 443);
    }

    #[test]
    fn wildcard_target_does_not_use_unmatched_request_host() {
        let original = target("*.example.com");
        let concrete =
            concretize_wildcard_target_for_request(Some(original.clone()), Some("example.net"))
                .expect("target remains");

        assert!(Arc::ptr_eq(&original, &concrete));
    }

    #[test]
    fn circuit_breaker_target_key_uses_direct_backend_override() {
        let proxy: Proxy = serde_json::from_value(serde_json::json!({
            "backend_host": "canary.svc",
            "backend_port": 9090,
        }))
        .expect("minimal proxy should deserialize");

        assert_eq!(
            circuit_breaker_target_key(&proxy, None).as_deref(),
            Some("canary.svc:9090"),
            "direct backend overrides must partition circuit breaker state by effective host:port"
        );
    }

    #[test]
    fn initial_dispatch_port_uses_precomputed_upstream_override() {
        let mut proxy: Proxy = serde_json::from_value(serde_json::json!({
            "backend_host": "unused.local",
            "backend_port": 0,
        }))
        .expect("minimal proxy should deserialize");
        proxy.dispatch_port_overrides = Some(HashMap::from([(
            8080,
            crate::config::types::ResolvedPortOverride::default(),
        )]));

        assert_eq!(initial_dispatch_port(&proxy, 0), 0);
        assert_eq!(initial_dispatch_port(&proxy, 8080), 8080);

        proxy.backend_port = 9090;
        assert_eq!(
            initial_dispatch_port(&proxy, 8080),
            8080,
            "a full-coverage upstream policy lane beats the proxy template backend_port"
        );
        assert_eq!(
            initial_dispatch_port(&proxy, 0),
            9090,
            "without a full-coverage lane, the proxy template backend_port remains the fallback"
        );
    }

    #[tokio::test]
    async fn upstream_selection_uses_port_override_when_proxy_backend_port_is_unset() {
        let mut config: crate::config::types::GatewayConfig =
            serde_json::from_value(serde_json::json!({
                "version": "1",
                "consumers": [],
                "plugin_configs": [],
                "proxies": [{
                    "id": "mesh-egress",
                    "listen_path": "/",
                    "backend_scheme": "http",
                    "backend_host": "unused.local",
                    "backend_port": 0,
                    "upstream_id": "mesh-upstream"
                }],
                "upstreams": [{
                    "id": "mesh-upstream",
                    "targets": [
                        {"host": "10.0.0.1", "port": 8080},
                        {"host": "10.0.0.2", "port": 8080}
                    ],
                    "algorithm": "round_robin",
                    "port_overrides": {
                        "8080": {
                            "algorithm": "consistent_hashing",
                            "hash_on": "header:x-user"
                        }
                    }
                }]
            }))
            .expect("test config should deserialize");
        config.normalize_fields();
        let dns_cache = crate::dns::DnsCache::new(crate::dns::DnsConfig::default());
        let env_config = crate::config::env_config::EnvConfig::default();
        let (state, _) = crate::proxy::ProxyState::new(config, dns_cache, env_config, None, None)
            .expect("test proxy state should build");
        let epoch = state.request_epoch.load();
        let proxy = &epoch.config.proxies[0];
        let mut headers = HashMap::new();
        headers.insert("x-user".to_string(), "alice".to_string());

        let selection = select_upstream_target(proxy, &state, &epoch, "192.0.2.10", &headers, None);

        assert_eq!(selection.lb_hash_key.as_deref(), Some("alice"));
        assert_eq!(selection.target.as_ref().map(|t| t.port), Some(8080));
    }

    #[tokio::test]
    async fn upstream_selection_prefers_policy_port_lane_over_template_backend_port() {
        let mut config: crate::config::types::GatewayConfig =
            serde_json::from_value(serde_json::json!({
                "version": "1",
                "consumers": [],
                "plugin_configs": [],
                "proxies": [{
                    "id": "mesh-egress",
                    "listen_path": "/",
                    "backend_scheme": "http",
                    "backend_host": "unused.local",
                    "backend_port": 8080,
                    "upstream_id": "mesh-upstream"
                }],
                "upstreams": [{
                    "id": "mesh-upstream",
                    "targets": [
                        {"host": "10.0.0.1", "port": 8080},
                        {"host": "10.0.0.2", "port": 8080}
                    ],
                    "algorithm": "round_robin",
                    "port_overrides": {
                        "80": {
                            "algorithm": "consistent_hashing",
                            "hash_on": "header:x-user"
                        }
                    }
                }]
            }))
            .expect("test config should deserialize");
        for target in &mut config.upstreams[0].targets {
            target.service_port_policy_key = Some(80);
        }
        config.normalize_fields();
        let dns_cache = crate::dns::DnsCache::new(crate::dns::DnsConfig::default());
        let env_config = crate::config::env_config::EnvConfig::default();
        let (state, _) = crate::proxy::ProxyState::new(config, dns_cache, env_config, None, None)
            .expect("test proxy state should build");
        let epoch = state.request_epoch.load();
        let proxy = &epoch.config.proxies[0];
        let mut headers = HashMap::new();
        headers.insert("x-user".to_string(), "alice".to_string());

        let selection = select_upstream_target(proxy, &state, &epoch, "192.0.2.10", &headers, None);

        let target = selection.target.as_ref().expect("target selected");
        assert_eq!(
            selection.lb_hash_key.as_deref(),
            Some("alice"),
            "selection must use the service-port lane policy, not the proxy template backend_port"
        );
        assert_eq!(target.port, 8080);
        assert_eq!(target.dispatch_policy_port(), 80);
    }

    #[tokio::test]
    async fn upstream_selection_does_not_apply_partial_port_override_before_selection() {
        let mut config: crate::config::types::GatewayConfig =
            serde_json::from_value(serde_json::json!({
                "version": "1",
                "consumers": [],
                "plugin_configs": [],
                "proxies": [{
                    "id": "mesh-egress",
                    "listen_path": "/",
                    "backend_scheme": "http",
                    "backend_host": "unused.local",
                    "backend_port": 0,
                    "upstream_id": "mesh-upstream"
                }],
                "upstreams": [{
                    "id": "mesh-upstream",
                    "targets": [
                        {"host": "10.0.0.1", "port": 8080},
                        {"host": "10.0.0.2", "port": 9090}
                    ],
                    "algorithm": "round_robin",
                    "port_overrides": {
                        "8080": {
                            "algorithm": "consistent_hashing",
                            "hash_on": "header:x-user"
                        }
                    }
                }]
            }))
            .expect("test config should deserialize");
        config.normalize_fields();
        let dns_cache = crate::dns::DnsCache::new(crate::dns::DnsConfig::default());
        let env_config = crate::config::env_config::EnvConfig::default();
        let (state, _) = crate::proxy::ProxyState::new(config, dns_cache, env_config, None, None)
            .expect("test proxy state should build");
        let epoch = state.request_epoch.load();
        let proxy = &epoch.config.proxies[0];
        let mut headers = HashMap::new();
        headers.insert("x-user".to_string(), "alice".to_string());

        let first = select_upstream_target(proxy, &state, &epoch, "192.0.2.10", &headers, None);
        let second = select_upstream_target(proxy, &state, &epoch, "192.0.2.10", &headers, None);

        assert_eq!(first.lb_hash_key.as_deref(), Some("192.0.2.10"));
        assert_eq!(second.lb_hash_key.as_deref(), Some("192.0.2.10"));
        assert_ne!(
            first.target.as_ref().map(|t| t.port),
            second.target.as_ref().map(|t| t.port),
            "mixed-port upstreams must keep using the upstream-level balancer until a target is selected"
        );
    }

    #[tokio::test]
    async fn retry_selection_uses_subset_hash_strategy_for_port_subset_without_port_hash_on() {
        let mut config: crate::config::types::GatewayConfig =
            serde_json::from_value(serde_json::json!({
                "version": "1",
                "consumers": [],
                "plugin_configs": [],
                "proxies": [{
                    "id": "mesh-egress",
                    "listen_path": "/",
                    "backend_scheme": "http",
                    "backend_host": "unused.local",
                    "backend_port": 8080,
                    "upstream_id": "mesh-upstream",
                    "upstream_subset": "v1"
                }],
                "upstreams": [{
                    "id": "mesh-upstream",
                    "targets": [
                        {
                            "host": "10.0.0.1",
                            "port": 8080,
                            "tags": {"version": "v1"}
                        },
                        {
                            "host": "10.0.0.2",
                            "port": 8080,
                            "tags": {"version": "v1"}
                        },
                        {
                            "host": "10.0.0.3",
                            "port": 8080,
                            "tags": {"version": "v1"}
                        },
                        {
                            "host": "10.0.0.4",
                            "port": 8080,
                            "tags": {"version": "v2"}
                        }
                    ],
                    "algorithm": "round_robin",
                    "hash_on": "ip",
                    "subsets": [{
                        "name": "v1",
                        "labels": {"version": "v1"},
                        "traffic_policy": {
                            "load_balancer_algorithm": "consistent_hashing",
                            "hash_on": "header:x-user-id"
                        }
                    }],
                    "port_overrides": {
                        "8080": {
                            "connect_timeout_ms": 250
                        }
                    }
                }]
            }))
            .expect("test config should deserialize");
        config.normalize_fields();
        let dns_cache = crate::dns::DnsCache::new(crate::dns::DnsConfig::default());
        let env_config = crate::config::env_config::EnvConfig::default();
        let (state, _) = crate::proxy::ProxyState::new(config, dns_cache, env_config, None, None)
            .expect("test proxy state should build");
        let epoch = state.request_epoch.load();
        let proxy = &epoch.config.proxies[0];
        let prev_target = &epoch.config.upstreams[0].targets[0];
        let mut headers = HashMap::new();
        headers.insert("x-user-id".to_string(), "alice".to_string());

        let expected = LoadBalancerCache::select_next_target_for_port_subset_from(
            &epoch.load_balancer,
            &proxy.namespace,
            "mesh-upstream",
            "alice",
            8080,
            "v1",
            prev_target,
            None,
        )
        .expect("expected subset retry target");
        let (client_ip, port_only_key) = [
            "192.0.2.10",
            "198.51.100.20",
            "203.0.113.30",
            "10.10.10.10",
            "172.16.4.8",
        ]
        .into_iter()
        .filter_map(|candidate| {
            let target = LoadBalancerCache::select_next_target_for_port_subset_from(
                &epoch.load_balancer,
                &proxy.namespace,
                "mesh-upstream",
                candidate,
                8080,
                "v1",
                prev_target,
                None,
            )?;
            ((target.host.as_str(), target.port) != (expected.host.as_str(), expected.port))
                .then_some((candidate, target))
        })
        .next()
        .expect("test keys must distinguish subset header hashing from upstream/IP hashing");
        let retry = select_next_retry_target(
            &state,
            &epoch,
            proxy,
            prev_target,
            RetryTargetRequest {
                base_hash_key: client_ip,
                client_ip,
                proxy_headers: &headers,
                request_authority: None,
            },
        )
        .expect("retry target should be selected");

        assert_eq!(
            (retry.host.as_str(), retry.port),
            (expected.host.as_str(), expected.port),
            "retry must preserve the subset-scoped hash_on key when the port override has no hash_on"
        );
        assert_ne!(
            (expected.host.as_str(), expected.port),
            (port_only_key.host.as_str(), port_only_key.port),
            "sanity check: selected client IP must exercise the old upstream/IP hash-key bug"
        );
    }

    /// Build a single-proxy `ProxyState` for an upstream using
    /// `loadBalancer.simple=PASSTHROUGH` (algorithm `passthrough`) with two
    /// same-port targets, so PASSTHROUGH orig-dst selection is unambiguous.
    async fn passthrough_state() -> crate::proxy::ProxyState {
        let mut config: crate::config::types::GatewayConfig =
            serde_json::from_value(serde_json::json!({
                "version": "1",
                "consumers": [],
                "plugin_configs": [],
                "proxies": [{
                    "id": "mesh-egress",
                    "listen_path": "/",
                    "backend_scheme": "http",
                    "backend_host": "unused.local",
                    "backend_port": 8080,
                    "upstream_id": "mesh-upstream"
                }],
                "upstreams": [{
                    "id": "mesh-upstream",
                    "targets": [
                        {"host": "10.0.0.1", "port": 8080},
                        {"host": "10.0.0.2", "port": 8080}
                    ],
                    "algorithm": "passthrough"
                }]
            }))
            .expect("test config should deserialize");
        config.normalize_fields();
        let dns_cache = crate::dns::DnsCache::new(crate::dns::DnsConfig::default());
        let env_config = crate::config::env_config::EnvConfig::default();
        crate::proxy::ProxyState::new(config, dns_cache, env_config, None, None)
            .expect("test proxy state should build")
            .0
    }

    /// PASSTHROUGH + orig-dst matching a pool target dials that exact target,
    /// repeatably (bypassing round-robin).
    #[tokio::test]
    async fn passthrough_selects_captured_orig_dst() {
        let state = passthrough_state().await;
        let epoch = state.request_epoch.load();
        let proxy = &epoch.config.proxies[0];
        let orig: SocketAddr = "10.0.0.2:8080".parse().unwrap();
        for _ in 0..20 {
            let selection = select_upstream_target(
                proxy,
                &state,
                &epoch,
                "192.0.2.10",
                &HashMap::new(),
                Some(orig),
            );
            assert_eq!(
                selection.target.as_ref().map(|t| (t.host.as_str(), t.port)),
                Some(("10.0.0.2", 8080)),
                "PASSTHROUGH must dial the captured original destination"
            );
            assert!(!selection.is_fallback);
        }
    }

    /// PASSTHROUGH with no captured orig-dst falls back to round-robin
    /// (selects a target, rotating across the pool) and warns.
    #[tokio::test]
    async fn passthrough_absent_orig_dst_falls_back_to_round_robin() {
        let state = passthrough_state().await;
        let epoch = state.request_epoch.load();
        let proxy = &epoch.config.proxies[0];
        let ((first, second), log) = capture_dispatch_warns(|| {
            (
                select_upstream_target(proxy, &state, &epoch, "192.0.2.10", &HashMap::new(), None),
                select_upstream_target(proxy, &state, &epoch, "192.0.2.10", &HashMap::new(), None),
            )
        });
        assert!(first.target.is_some(), "RR fallback must select a target");
        assert!(second.target.is_some());
        // Two same-port targets under RR rotate.
        assert_ne!(
            first.target.as_ref().map(|t| t.host.clone()),
            second.target.as_ref().map(|t| t.host.clone()),
            "RR fallback should rotate across the pool"
        );
        assert!(
            log.contains("PASSTHROUGH: original destination absent, falling back to round-robin"),
            "absent orig-dst must warn before RR fallback, got {log:?}"
        );
    }

    /// PASSTHROUGH with an orig-dst that matches no pool target falls back to
    /// round-robin (still selects a healthy target) and warns.
    #[tokio::test]
    async fn passthrough_unmatched_orig_dst_falls_back_to_round_robin() {
        let state = passthrough_state().await;
        let epoch = state.request_epoch.load();
        let proxy = &epoch.config.proxies[0];
        let orig: SocketAddr = "10.9.9.9:8080".parse().unwrap();
        let (selection, log) = capture_dispatch_warns(|| {
            select_upstream_target(
                proxy,
                &state,
                &epoch,
                "192.0.2.10",
                &HashMap::new(),
                Some(orig),
            )
        });
        assert!(
            selection.target.is_some(),
            "unmatched orig-dst must fall back to a round-robin target"
        );
        let host = selection.target.as_ref().map(|t| t.host.as_str());
        assert!(
            host == Some("10.0.0.1") || host == Some("10.0.0.2"),
            "RR fallback must pick a real pool target, got {host:?}"
        );
        assert!(
            log.contains(
                "PASSTHROUGH: original destination unmatched, falling back to round-robin"
            ),
            "unmatched orig-dst must warn before RR fallback, got {log:?}"
        );
    }

    /// An orig-dst that matches a pool target but is actively unhealthy is not
    /// dialed: PASSTHROUGH falls back to round-robin among remaining healthy
    /// targets and emits the unmatched warning (select_passthrough returns None).
    #[tokio::test]
    async fn passthrough_ejected_orig_dst_falls_back_to_round_robin() {
        let state = passthrough_state().await;
        let epoch = state.request_epoch.load();
        let proxy = &epoch.config.proxies[0];
        let ejected = epoch.config.upstreams[0].targets[0].clone();
        assert_eq!(ejected.host, "10.0.0.1");
        let key = crate::load_balancer::target_key(
            &crate::config::db_backend::namespaced_runtime_key(&proxy.namespace, "mesh-upstream"),
            &ejected,
        );
        state.health_checker.active_unhealthy_targets.insert(key, 1);
        let orig: SocketAddr = "10.0.0.1:8080".parse().unwrap();
        let (selection, log) = capture_dispatch_warns(|| {
            select_upstream_target(
                proxy,
                &state,
                &epoch,
                "192.0.2.10",
                &HashMap::new(),
                Some(orig),
            )
        });
        assert_eq!(
            selection.target.as_ref().map(|t| t.host.as_str()),
            Some("10.0.0.2"),
            "ejected orig-dst must fall back to the remaining healthy target"
        );
        assert!(
            log.contains(
                "PASSTHROUGH: original destination unmatched, falling back to round-robin"
            ),
            "ejected orig-dst must warn before RR fallback, got {log:?}"
        );
    }

    #[tokio::test]
    async fn upstream_selection_ignores_phantom_port_override_policy() {
        let port_passive = PassiveHealthCheck {
            unhealthy_threshold: 1,
            max_ejection_percent: Some(50),
            ..PassiveHealthCheck::default()
        };
        let mut config: crate::config::types::GatewayConfig =
            serde_json::from_value(serde_json::json!({
                "version": "1",
                "consumers": [],
                "plugin_configs": [],
                "proxies": [{
                    "id": "mesh-egress",
                    "listen_path": "/",
                    "backend_scheme": "http",
                    "backend_host": "unused.local",
                    "backend_port": 8080,
                    "upstream_id": "mesh-upstream"
                }],
                "upstreams": [{
                    "id": "mesh-upstream",
                    "targets": [
                        {"host": "10.0.0.1", "port": 9090},
                        {"host": "10.0.0.2", "port": 9090}
                    ],
                    "algorithm": "round_robin"
                }]
            }))
            .expect("test config should deserialize");
        config.upstreams[0].port_overrides.insert(
            8080,
            crate::config::types::UpstreamPortOverride {
                passive_health_check: Some(port_passive.clone()),
                ..Default::default()
            },
        );
        config.normalize_fields();
        let dns_cache = crate::dns::DnsCache::new(crate::dns::DnsConfig::default());
        let env_config = crate::config::env_config::EnvConfig::default();
        let (state, _) = crate::proxy::ProxyState::new(config, dns_cache, env_config, None, None)
            .expect("test proxy state should build");
        let epoch = state.request_epoch.load();
        let proxy = &epoch.config.proxies[0];
        let first_target = UpstreamTarget {
            host: "10.0.0.1".to_string(),
            port: 9090,
            service_port_policy_key: None,
            weight: 1,
            tags: HashMap::new(),
            locality: None,
            path: None,
        };
        let second_target = UpstreamTarget {
            host: "10.0.0.2".to_string(),
            port: 9090,
            service_port_policy_key: None,
            weight: 1,
            tags: HashMap::new(),
            locality: None,
            path: None,
        };
        state.health_checker.report_response(
            &proxy.namespace,
            &proxy.id,
            "test-upstream",
            &first_target,
            500,
            false,
            Some(&port_passive),
        );
        state.health_checker.report_response(
            &proxy.namespace,
            &proxy.id,
            "test-upstream",
            &second_target,
            500,
            false,
            Some(&port_passive),
        );

        let selection =
            select_upstream_target(proxy, &state, &epoch, "192.0.2.10", &HashMap::new(), None);

        assert!(
            selection.is_fallback,
            "a configured override for a port with no balancer lane must not re-admit upstream-level targets with port-scoped ejection policy"
        );
        assert_eq!(
            selection.target.as_ref().map(|target| target.port),
            Some(9090)
        );
    }

    #[tokio::test]
    async fn record_backend_outcome_no_conn_end_preserves_active_connection_count() {
        // F06 regression: the HTTP dispatch path holds a
        // LoadBalancerConnectionGuard (start in ctor, end on drop) AND used to
        // call a connection-ending outcome record -- so the least-connections
        // gauge was decremented twice per request. Outcome recording must
        // record CB/health/latency WITHOUT ending the connection; the guard's
        // drop is the one release (issue #5693). A second, concurrent
        // connection keeps the gauge above zero, so a double release would
        // show instead of saturating at zero.
        let mut config: crate::config::types::GatewayConfig =
            serde_json::from_value(serde_json::json!({
                "version": "1",
                "consumers": [],
                "plugin_configs": [],
                "proxies": [{
                    "id": "lc-proxy",
                    "listen_path": "/",
                    "backend_scheme": "http",
                    "backend_host": "unused.local",
                    "backend_port": 0,
                    "upstream_id": "lc-upstream"
                }],
                "upstreams": [{
                    "id": "lc-upstream",
                    "targets": [{"host": "10.0.0.1", "port": 8080}],
                    "algorithm": "least_connections"
                }]
            }))
            .expect("test config should deserialize");
        config.normalize_fields();
        let dns_cache = crate::dns::DnsCache::new(crate::dns::DnsConfig::default());
        let env_config = crate::config::env_config::EnvConfig::default();
        let (state, _) = crate::proxy::ProxyState::new(config, dns_cache, env_config, None, None)
            .expect("test proxy state should build");
        let epoch = state.request_epoch.load();
        let proxy = &epoch.config.proxies[0];

        let selection =
            select_upstream_target(proxy, &state, &epoch, "192.0.2.10", &HashMap::new(), None);
        let balancer = selection
            .balancer
            .clone()
            .expect("least-connections upstream proxy should resolve a balancer");
        let target = selection
            .target
            .clone()
            .expect("a target should be selected");

        let active = || {
            balancer
                .active_connection_counts()
                .iter()
                .map(|(_, count)| count)
                .sum::<i64>()
        };

        let concurrent = crate::proxy::LoadBalancerConnectionGuard::new(
            Some(target.as_ref()),
            Some(balancer.as_ref()),
        );
        let guard = crate::proxy::LoadBalancerConnectionGuard::new(
            Some(target.as_ref()),
            Some(balancer.as_ref()),
        );
        assert_eq!(active(), 2, "each guard's start increments the gauge");

        // no_conn_end must NOT decrement -- the guard owns the end.
        record_backend_outcome_no_conn_end(
            &state,
            proxy,
            &epoch.load_balancer,
            Some(&balancer),
            Some(target.as_ref()),
            None,
            200,
            false,
            None,
            crate::proxy::BreakerSettlement::none(),
            true,
            std::time::Duration::ZERO,
        );
        assert_eq!(
            active(),
            2,
            "record_backend_outcome_no_conn_end must not end the connection"
        );

        drop(guard);
        assert_eq!(active(), 1, "the guard's drop releases one count");
        drop(concurrent);
        assert_eq!(active(), 0);
    }

    #[tokio::test]
    async fn check_circuit_breaker_builds_no_key_without_a_breaker() {
        let mut config: crate::config::types::GatewayConfig =
            serde_json::from_value(serde_json::json!({
                "version": "1",
                "consumers": [],
                "plugin_configs": [],
                "proxies": [{
                    "id": "no-cb-proxy",
                    "listen_path": "/",
                    "backend_scheme": "http",
                    "backend_host": "backend.local",
                    "backend_port": 8080
                }],
                "upstreams": []
            }))
            .expect("test config should deserialize");
        config.normalize_fields();
        let dns_cache = crate::dns::DnsCache::new(crate::dns::DnsConfig::default());
        let env_config = crate::config::env_config::EnvConfig::default();
        let (state, _) = crate::proxy::ProxyState::new(config, dns_cache, env_config, None, None)
            .expect("test proxy state should build");
        let epoch = state.request_epoch.load();
        let proxy = &epoch.config.proxies[0];
        assert!(proxy.circuit_breaker.is_none());

        let (key, admitted, probe_ticket, epoch_value) =
            check_circuit_breaker(proxy, &state, None).expect("no breaker always admits");
        assert_eq!(key, None, "no breaker means no per-request breaker key");
        assert!(admitted.is_none());
        assert!(!probe_ticket.is_probe());
        assert_eq!(epoch_value, 0);
    }

    #[tokio::test]
    async fn request_body_too_large_outcome_releases_half_open_probe_neutrally() {
        // HBONE/native-H3 can detect an oversized Content-Length after
        // check_circuit_breaker() has reserved a HALF_OPEN probe but before any
        // backend connection is attempted. That synthetic 413 is a client-side
        // gateway rejection, not backend recovery, so it must release the probe
        // slot without counting as a successful recovery probe.
        let mut config: crate::config::types::GatewayConfig =
            serde_json::from_value(serde_json::json!({
                "version": "1",
                "consumers": [],
                "plugin_configs": [],
                "proxies": [{
                    "id": "cb-body-limit-proxy",
                    "listen_path": "/",
                    "backend_scheme": "http",
                    "backend_host": "backend.local",
                    "backend_port": 8080,
                    "circuit_breaker": {
                        "failure_threshold": 1,
                        "success_threshold": 1,
                        "timeout_seconds": 0,
                        "failure_status_codes": [500, 502, 503, 504],
                        "half_open_max_requests": 1,
                        "trip_on_connection_errors": true
                    }
                }],
                "upstreams": []
            }))
            .expect("test config should deserialize");
        config.normalize_fields();
        let dns_cache = crate::dns::DnsCache::new(crate::dns::DnsConfig::default());
        let env_config = crate::config::env_config::EnvConfig::default();
        let (state, _) = crate::proxy::ProxyState::new(config, dns_cache, env_config, None, None)
            .expect("test proxy state should build");
        let epoch = state.request_epoch.load();
        let proxy = &epoch.config.proxies[0];
        let cb_config = proxy
            .circuit_breaker
            .as_ref()
            .expect("proxy should have circuit breaker config");
        let cb_target_key = circuit_breaker_target_key(proxy, None);
        let cb = state.circuit_breaker_cache.get_or_create(
            &proxy.namespace,
            &proxy.id,
            cb_target_key.as_deref(),
            cb_config,
        );

        cb.record_failure(500, false, false);
        assert_eq!(cb.state_name(), "open");

        let (final_cb_target_key, admitted, probe_ticket, _admission_open_epoch) =
            check_circuit_breaker(proxy, &state, None).expect("timeout=0 admits a probe");
        let cb_probe = crate::proxy::HalfOpenProbeGuard::new(admitted.as_ref(), probe_ticket);
        assert!(
            probe_ticket.is_probe(),
            "the request must own a HALF_OPEN probe slot"
        );
        assert_eq!(cb.state_name(), "half_open");
        assert_eq!(cb.half_open_in_flight(), 1);

        record_backend_outcome_no_conn_end(
            &state,
            proxy,
            &epoch.load_balancer,
            None,
            None,
            final_cb_target_key.as_deref(),
            413,
            false,
            Some(ErrorClass::RequestBodyTooLarge),
            cb_probe.settle(),
            false,
            std::time::Duration::ZERO,
        );

        assert_eq!(
            cb.state_name(),
            "half_open",
            "synthetic oversized-request 413 must not close the breaker as a successful backend probe"
        );
        assert_eq!(
            cb.success_count(),
            0,
            "request-body-limit rejects carry no backend recovery signal"
        );
        assert_eq!(
            cb.half_open_in_flight(),
            0,
            "neutral recording must release the reserved probe slot"
        );
    }

    #[tokio::test]
    async fn breaker_key_is_built_only_for_a_proxy_with_a_breaker() {
        // Issue #7166: every reader of the admitted key is breaker-gated, so a
        // proxy without a breaker gets no key and pays no per-request format.
        let mut config: crate::config::types::GatewayConfig =
            serde_json::from_value(serde_json::json!({
                "version": "1",
                "consumers": [],
                "plugin_configs": [],
                "proxies": [
                    {
                        "id": "no-breaker",
                        "listen_path": "/plain",
                        "backend_scheme": "http",
                        "backend_host": "backend.local",
                        "backend_port": 8080
                    },
                    {
                        "id": "with-breaker",
                        "listen_path": "/guarded",
                        "backend_scheme": "http",
                        "backend_host": "backend.local",
                        "backend_port": 8080,
                        "circuit_breaker": {"failure_threshold": 5}
                    }
                ],
                "upstreams": []
            }))
            .expect("test config should deserialize");
        config.normalize_fields();
        let dns_cache = crate::dns::DnsCache::new(crate::dns::DnsConfig::default());
        let env_config = crate::config::env_config::EnvConfig::default();
        let (state, _) = crate::proxy::ProxyState::new(config, dns_cache, env_config, None, None)
            .expect("test proxy state should build");
        let epoch = state.request_epoch.load();
        let proxy = |id: &str| {
            epoch
                .config
                .proxies
                .iter()
                .find(|proxy| proxy.id == id)
                .expect("proxy fixture")
        };

        let (key, breaker, _, _) =
            check_circuit_breaker(proxy("no-breaker"), &state, None).expect("admitted");
        assert_eq!(key, None);
        assert!(breaker.is_none());

        let (key, breaker, _, _) =
            check_circuit_breaker(proxy("with-breaker"), &state, None).expect("admitted");
        assert_eq!(key.as_deref(), Some("backend.local:8080"));
        assert!(breaker.is_some());
    }

    #[tokio::test]
    async fn client_disconnect_outcome_does_not_record_passive_health() {
        // A client-caused disconnect carries no signal about backend health, so
        // record_backend_outcome_inner must skip the passive-health report even
        // when the (synthetic) status we emit sits in unhealthy_status_codes.
        // Otherwise the sibling H3 oversized-413 / client-abort-502 paths would
        // poison passive health for the selected target. The contrast call with
        // error_class=None proves both that the harness genuinely observes
        // passive state and that the skip is ClientDisconnect-specific.
        let passive = PassiveHealthCheck {
            unhealthy_status_codes: vec![502],
            unhealthy_threshold: 1,
            ..PassiveHealthCheck::default()
        };
        let mut config: crate::config::types::GatewayConfig =
            serde_json::from_value(serde_json::json!({
                "version": "1",
                "consumers": [],
                "plugin_configs": [],
                "proxies": [{
                    "id": "ph-proxy",
                    "listen_path": "/",
                    "backend_scheme": "http",
                    "backend_host": "unused.local",
                    "backend_port": 0,
                    "upstream_id": "ph-upstream"
                }],
                "upstreams": [{
                    "id": "ph-upstream",
                    "targets": [{"host": "10.0.0.1", "port": 8080}],
                    "algorithm": "round_robin"
                }]
            }))
            .expect("test config should deserialize");
        config.upstreams[0].health_checks = Some(crate::config::types::HealthCheckConfig {
            active: None,
            passive: Some(passive),
        });
        config.normalize_fields();
        let dns_cache = crate::dns::DnsCache::new(crate::dns::DnsConfig::default());
        let env_config = crate::config::env_config::EnvConfig::default();
        let (state, _) = crate::proxy::ProxyState::new(config, dns_cache, env_config, None, None)
            .expect("test proxy state should build");
        let epoch = state.request_epoch.load();
        let proxy = &epoch.config.proxies[0];
        let target = UpstreamTarget {
            host: "10.0.0.1".to_string(),
            port: 8080,
            service_port_policy_key: None,
            weight: 1,
            tags: HashMap::new(),
            locality: None,
            path: None,
        };

        let is_unhealthy = || {
            state
                .health_checker
                .passive_health
                .get(&crate::config::db_backend::namespaced_runtime_key(
                    &proxy.namespace,
                    &proxy.id,
                ))
                .is_some_and(|ph| ph.unhealthy.contains_key("10.0.0.1:8080"))
        };

        // ClientDisconnect 502 must NOT mark the target unhealthy even though
        // 502 is in unhealthy_status_codes and the threshold is 1.
        record_backend_outcome_no_conn_end(
            &state,
            proxy,
            &epoch.load_balancer,
            None,
            Some(&target),
            None,
            502,
            false,
            Some(ErrorClass::ClientDisconnect),
            crate::proxy::BreakerSettlement::none(),
            true,
            std::time::Duration::ZERO,
        );
        assert!(
            !is_unhealthy(),
            "ClientDisconnect outcome must not poison passive health (no failure recorded for the backend target)"
        );

        // A genuine backend 502 (error_class=None) MUST mark it unhealthy,
        // proving the skip above is specific to ClientDisconnect and that the
        // harness actually observes passive-health state.
        record_backend_outcome_no_conn_end(
            &state,
            proxy,
            &epoch.load_balancer,
            None,
            Some(&target),
            None,
            502,
            false,
            None,
            crate::proxy::BreakerSettlement::none(),
            true,
            std::time::Duration::ZERO,
        );
        assert!(
            is_unhealthy(),
            "a real backend 502 in unhealthy_status_codes must mark the target unhealthy"
        );
    }

    #[tokio::test]
    async fn sd_only_active_health_check_still_records_passive_latency_until_probes_run() {
        let mut config: crate::config::types::GatewayConfig =
            serde_json::from_value(serde_json::json!({
                "version": "1",
                "consumers": [],
                "plugin_configs": [],
                "proxies": [{
                    "id": "sd-ll-proxy",
                    "listen_path": "/",
                    "backend_scheme": "http",
                    "backend_host": "unused.local",
                    "backend_port": 0,
                    "upstream_id": "sd-ll-upstream"
                }],
                "upstreams": [{
                    "id": "sd-ll-upstream",
                    "targets": [],
                    "algorithm": "least_latency",
                    "health_checks": {
                        "active": {
                            "probe_type": "tcp",
                            "interval_seconds": 60,
                            "timeout_ms": 100
                        }
                    },
                    "service_discovery": {
                        "provider": "dns_sd",
                        "dns_sd": {
                            "service_name": "_http._tcp.svc.local"
                        }
                    }
                }]
            }))
            .expect("test config should deserialize");
        config.normalize_fields();
        let dns_cache = crate::dns::DnsCache::new(crate::dns::DnsConfig::default());
        let env_config = crate::config::env_config::EnvConfig::default();
        let (state, _) = crate::proxy::ProxyState::new(config, dns_cache, env_config, None, None)
            .expect("SD-only upstream with active health checks should build");
        let epoch = state.request_epoch.load();
        let proxy = &epoch.config.proxies[0];

        assert!(
            !state
                .health_checker
                .has_running_active_probes(&proxy.namespace, "sd-ll-upstream"),
            "empty static targets must not spawn active probes"
        );

        let target = UpstreamTarget {
            host: "10.0.0.1".to_string(),
            port: 8080,
            service_port_policy_key: None,
            weight: 1,
            tags: HashMap::new(),
            locality: None,
            path: None,
        };
        let balancer = Arc::new(LoadBalancer::new(
            "sd-ll-upstream",
            LoadBalancerAlgorithm::LeastLatency,
            std::slice::from_ref(&target),
            None,
        ));

        record_backend_outcome_no_conn_end(
            &state,
            proxy,
            &epoch.load_balancer,
            Some(&balancer),
            Some(&target),
            None,
            200,
            false,
            None,
            crate::proxy::BreakerSettlement::none(),
            true,
            Duration::from_micros(2500),
        );

        let samples = balancer
            .target_runtime_state(&target)
            .map_or(0, |state| state.latency_sample_count());
        assert!(
            samples >= 1,
            "passive TTFB must sample until active probes are actually running, got {samples}"
        );

        let upstream = &epoch.config.upstreams[0];
        let active = upstream
            .health_checks
            .as_ref()
            .and_then(|hc| hc.active.clone())
            .expect("active health check");
        state.health_checker.restart_upstream_probes(
            &proxy.namespace,
            "sd-ll-upstream",
            std::slice::from_ref(&target),
            active,
            crate::config::types::BackendTlsConfig::from_upstream(upstream),
        );
        assert!(
            state
                .health_checker
                .has_running_active_probes(&proxy.namespace, "sd-ll-upstream")
        );

        record_backend_outcome_no_conn_end(
            &state,
            proxy,
            &epoch.load_balancer,
            Some(&balancer),
            Some(&target),
            None,
            200,
            false,
            None,
            crate::proxy::BreakerSettlement::none(),
            true,
            Duration::from_micros(2500),
        );
        let samples_after = balancer
            .target_runtime_state(&target)
            .map_or(0, |state| state.latency_sample_count());
        assert_eq!(
            samples_after, samples,
            "running active probes must suppress passive TTFB sampling"
        );
    }
}
