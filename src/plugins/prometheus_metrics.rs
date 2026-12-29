//! Prometheus Metrics Plugin
//!
//! Records request metrics in Prometheus format. The actual `/metrics`
//! endpoint is served by the authenticated admin observability API.
//! This plugin uses the `log()` hook to record metrics from TransactionSummary.

use arc_swap::ArcSwap;
use async_trait::async_trait;
use crossbeam_utils::CachePadded;
use dashmap::DashMap;
use serde_json::Value;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use super::mesh::prometheus_helpers::{self, MeshRequestKey};
use super::{
    AI_COST_SUBMICRO_SCALE, AiCost, Direction, Plugin, PluginResult, RequestContext,
    StreamConnectionContext, StreamTransactionSummary, TransactionSummary, WsDisconnectContext,
};
use crate::ebpf::NodeAgentMetrics;
use crate::k8s_controller::metrics::ControllerMetrics;
use crate::retry::ErrorClass;
use crate::util::unknown_keys::reject_unknown_keys;

/// Authoritative closed set of top-level `prometheus_metrics` configuration keys.
const PROMETHEUS_METRICS_CONFIG_KEYS: &[&str] = &[
    "cache_invalidation_min_age_ms",
    "mesh_series_budget_per_family",
    "render_cache_ttl_seconds",
    "request_duration_buckets_ms",
    "schema",
    "schema_ref",
    "session_duration_buckets_ms",
    "stale_entry_ttl_seconds",
];

/// Global metrics registry (singleton per process).
static METRICS_REGISTRY: OnceLock<Arc<MetricsRegistry>> = OnceLock::new();

pub fn global_registry() -> Arc<MetricsRegistry> {
    METRICS_REGISTRY
        .get_or_init(|| Arc::new(MetricsRegistry::new()))
        .clone()
}

pub(crate) fn escape_label_value(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

/// Composite key for request counter: (proxy_id, method, status_code,
/// grpc_status, error_class).
///
/// `method`, `grpc_status`, and `error_class` are normalized to bounded
/// static label sets before insertion. Request-controlled extension methods,
/// malformed gRPC status values, and error messages can therefore never
/// create unbounded registry keys. `error_class` is omitted (`None`) on
/// 2xx/3xx/4xx so the common success series is not multiplied.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CounterKey {
    pub proxy_id: Arc<str>,
    pub method: &'static str,
    pub status_code: u16,
    pub grpc_status: Option<&'static str>,
    /// Closed HTTP metrics token: [`ErrorClass::as_str`] or a
    /// gateway-authored token (`circuit_breaker_open` / `overload` /
    /// `config_stale` / `concurrency_limit`). `None` on 2xx/3xx/4xx.
    pub error_class: Option<&'static str>,
}

/// Bounded AI usage key. Provider is normalized to one of the compiled-in
/// provider labels; raw model names and arbitrary metadata never become labels.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AiUsageKey {
    pub proxy_id: Arc<str>,
    pub provider: &'static str,
}

fn ai_provider_label(value: &str) -> Option<&'static str> {
    match value {
        "openai" | "azure_openai" | "xai" | "deepseek" | "meta_llama" | "hugging_face" => {
            Some("openai")
        }
        "anthropic" => Some("anthropic"),
        "google" | "google_gemini" | "google_vertex" => Some("google"),
        "cohere" => Some("cohere"),
        "mistral" => Some("mistral"),
        "bedrock" | "aws_bedrock" => Some("bedrock"),
        "tgi" => Some("tgi"),
        "ollama" => Some("ollama"),
        _ => None,
    }
}

/// Composite key for stream connection counter: (proxy_id, protocol).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StreamCounterKey {
    pub proxy_id: Arc<str>,
    pub protocol: Arc<str>,
}

/// Bounded WebSocket terminal-series key.
///
/// Every non-proxy label is derived from a compiled-in enum; no error message,
/// close reason, URL, or other peer-controlled string is retained.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WsSessionKey {
    pub proxy_id: Arc<str>,
    pub result: &'static str,
    pub direction: &'static str,
    pub io_side: &'static str,
    pub error_class: &'static str,
    pub termination_reason: &'static str,
}

/// Bounded directional WebSocket traffic key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WsTrafficKey {
    pub proxy_id: Arc<str>,
    pub direction: &'static str,
}

/// Key for `ferrum_unmatched_requests_total`: a closed pre-routing rejection
/// reason and the gateway-authored response status. Neither label is ever
/// derived from request input (paths, hosts, and methods are never labels).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UnmatchedRequestKey {
    /// `route_not_found`, `mesh_registry_only`, or `other`.
    pub reason: &'static str,
    /// Response status the gateway answered with; `0` if outside `100..=599`.
    pub status_code: u16,
}

fn unmatched_request_reason(phase: &str) -> &'static str {
    match phase {
        crate::diagnostic_ref::ROUTE_NOT_FOUND_PHASE => "route_not_found",
        crate::diagnostic_ref::MESH_REGISTRY_ONLY_PHASE => "mesh_registry_only",
        _ => "other",
    }
}

/// Composite key for the HTTP-family client-disconnect counter.
///
/// Populated whenever a `TransactionSummary` is logged with
/// `client_disconnected == true`. That flag is live on every HTTP-family
/// streaming path:
///
/// * HTTP/1.1, HTTP/2, and gRPC hand the response body back to hyper, so the
///   terminal state is classified by [`crate::proxy::body::ProxyBody`] — body
///   drained, body error, or dropped mid-stream — and written into the summary
///   by [`crate::proxy::deferred_log::DeferredTransactionLogger`] at fire time.
/// * HTTP/3 drives its QUIC send stream to completion synchronously inside
///   `stream_h3_open_response_to_client`, so its summary sites read the flag off
///   `H3StreamResult` without a deferred logger.
///
/// Only downstream aborts are counted: a backend-side close mid-body maps to a
/// transport `ErrorClass` with `client_disconnected == false` (see
/// [`crate::retry::classify_body_error`]), so backend resets never inflate this
/// series. Buffered responses log before the body reaches the wire, so their
/// summary carries `response_delivery: not_observed` and `false` here means
/// "no disconnect seen before the hand-off", not "delivered": a disconnect
/// while hyper writes an already materialized body is not observable at that
/// log site.
///
/// An H1/H2 client that resets or closes before any response head is counted
/// once through the client-abort `499` summary
/// ([`crate::proxy::client_abort_scope`]), which carries `client_disconnected ==
/// true`.
///
/// WebSocket sessions are not counted here; their terminal classification has a
/// dedicated bounded family, `ferrum_websocket_sessions_total`, keyed by
/// [`WsSessionKey`].
///
/// `proxy_id` is the only label, so cardinality is bounded by the configured
/// proxy count regardless of request volume, method, or path.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ClientDisconnectKey {
    pub proxy_id: Arc<str>,
}

/// Composite key for the stream (TCP/UDP) disconnect counter.
///
/// `cause` is the snake_case `DisconnectCause` variant (or `"unknown"` when
/// `None`). `direction` is the snake_case `Direction` variant (or
/// `"unknown"` when `None`). `error_class` is [`ErrorClass::as_str`] when
/// the stream summary carries a class, and omitted otherwise. All three are
/// bounded-cardinality enums so they are safe as Prometheus labels.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StreamDisconnectKey {
    pub proxy_id: Arc<str>,
    pub protocol: Arc<str>,
    pub cause: &'static str,
    pub direction: &'static str,
    pub error_class: Option<&'static str>,
}

/// Composite key for HBONE tunnel relay failures.
///
/// HBONE CONNECT responds with `200 OK` before the tunneled TCP relay runs,
/// so post-upgrade copy failures need a side-channel metric instead of an
/// HTTP status code.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HboneRelayFailureKey {
    pub proxy_id: Arc<str>,
    pub direction: &'static str,
    pub error_class: &'static str,
}

/// Composite key for live HBONE tunnels revoked by the receiver-side
/// admission fence (issue #5042 step 1). `reason` is a compiled-in
/// [`crate::proxy::hbone_admission_fence::HboneRevocationReason`] label.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HboneTunnelRevocationKey {
    pub proxy_id: Arc<str>,
    pub reason: &'static str,
}

/// Wire protocol of an inner application connection pooled inside a fenced
/// HBONE tunnel (issue #5042 step 2). A compiled-in label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HboneInnerPoolProtocol {
    /// The plain-HTTP dispatch's inner HTTP/1.1 sender.
    Http1,
    /// The native-gRPC dispatch's shared nested HTTP/2 sender.
    H2,
}

impl HboneInnerPoolProtocol {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http1 => "http1",
            Self::H2 => "h2",
        }
    }
}

/// What happened to an inner application connection (issue #5042 step 2). A
/// compiled-in label; fixed cardinality.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HboneInnerPoolEvent {
    /// A dispatch reused a pooled inner connection: no CONNECT, no inner
    /// handshake, and no `accept(2)` at the destination application.
    Hit,
    /// Nothing reusable existed, so the dispatch opened a fresh CONNECT and a
    /// fresh inner connection — the pre-#5042 per-request cost.
    Miss,
    /// A pooled connection was removed because it was closed, idle-expired, or
    /// its source credential deadline elapsed, or because a source trust drain
    /// retired it.
    Eviction,
    /// A connection finished its exchange healthy but was NOT pooled: the peer
    /// does not advertise the admission fence, keep-alive is off, the source
    /// credential deadline had elapsed, or a bound was reached.
    Discard,
    /// A check-in or publication a RETIREMENT refused: a trust drain, an SVID
    /// rotation, or a publication that withdrew the route ran while the lease
    /// was outstanding, so the connection was dropped rather than filed back
    /// under its old key.
    ///
    /// Deliberately its own label value rather than part of [`Self::Discard`]
    /// (issue #5042 step 2 re-review): a discard says the destination did not
    /// offer reuse or a bound was reached, while this is the security-relevant
    /// event — revocation reached a live lease. An operator cannot act on the
    /// second without being able to see it apart from the first.
    Fenced,
}

impl HboneInnerPoolEvent {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hit => "hit",
            Self::Miss => "miss",
            Self::Eviction => "eviction",
            Self::Discard => "discard",
            Self::Fenced => "fenced",
        }
    }
}

/// Composite key for inner-application-connection pool events inside fenced
/// HBONE tunnels (issue #5042 step 2).
///
/// Deliberately NOT keyed by proxy or namespace: the pool is process-wide and
/// bounded globally, so the useful operator question is "is reuse working on
/// this gateway", not "on this route". Both labels are compiled-in constants,
/// so the family is ten series at most — two inner wire protocols times the
/// five [`HboneInnerPoolEvent`] values.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HboneInnerPoolEventKey {
    pub protocol: &'static str,
    pub event: &'static str,
}

/// Composite key for raw-TCP mesh egress relay connections, labelled by the
/// transport that carried them (`hbone` for Ambient, `mtls` for Sidecar) and
/// the relay outcome. Bounded cardinality: both labels are compiled-in
/// constants, never attacker-controllable.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MeshTcpEgressConnKey {
    pub transport: &'static str,
    pub result: &'static str,
}

/// TLS certificate inventory gauge key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TlsCertGaugeKey {
    pub cert_id: Arc<str>,
    pub surface: Arc<str>,
    pub source_kind: Arc<str>,
}

/// TLS revocation-material inventory gauge key (issue #4505).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TlsRevocationGaugeKey {
    pub material_id: Arc<str>,
    /// `crl` or `ocsp` — the inventory's own material kind, a closed set.
    pub kind: Arc<str>,
    pub source_kind: Arc<str>,
}

/// TLS source refresh counter key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TlsSourceRefreshKey {
    pub scheme: Arc<str>,
    pub kind: Arc<str>,
    pub surface: Arc<str>,
    pub outcome: Arc<str>,
}

/// TLS source fetch duration key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TlsSourceFetchKey {
    pub scheme: Arc<str>,
    pub kind: Arc<str>,
}

/// TLS source fetch failure counter key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TlsSourceFetchFailureKey {
    pub scheme: Arc<str>,
    pub kind: Arc<str>,
    pub reason: Arc<str>,
}

/// TLS certificate rotation counter key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TlsCertRotationKey {
    pub cert_id: Arc<str>,
    pub reason: Arc<str>,
    pub outcome: Arc<str>,
}

/// Scrape-time certificate inventory gauge values.
pub struct TlsCertGaugeValues {
    pub not_after_unix_seconds: CachePadded<AtomicI64>,
    pub not_before_unix_seconds: CachePadded<AtomicI64>,
}

impl TlsCertGaugeValues {
    fn new(not_after_unix_seconds: i64, not_before_unix_seconds: i64) -> Self {
        Self {
            not_after_unix_seconds: CachePadded::new(AtomicI64::new(not_after_unix_seconds)),
            not_before_unix_seconds: CachePadded::new(AtomicI64::new(not_before_unix_seconds)),
        }
    }

    /// Update absolute certificate timestamps and report whether the inventory
    /// materially changed. Relative expiry is derived only during an uncached
    /// render so the passage of one wall-clock second cannot defeat the render
    /// cache on every scrape.
    fn update(&self, not_after_unix_seconds: i64, not_before_unix_seconds: i64) -> bool {
        let old_not_after = self
            .not_after_unix_seconds
            .swap(not_after_unix_seconds, Ordering::Relaxed);
        let old_not_before = self
            .not_before_unix_seconds
            .swap(not_before_unix_seconds, Ordering::Relaxed);
        old_not_after != not_after_unix_seconds || old_not_before != not_before_unix_seconds
    }
}

/// Scrape-time revocation-material inventory gauge value (issue #4505).
pub struct TlsRevocationGaugeValues {
    pub next_update_unix_seconds: CachePadded<AtomicI64>,
}

impl TlsRevocationGaugeValues {
    fn new(next_update_unix_seconds: i64) -> Self {
        Self {
            next_update_unix_seconds: CachePadded::new(AtomicI64::new(next_update_unix_seconds)),
        }
    }

    /// Update the absolute `nextUpdate` timestamp and report whether the
    /// inventory materially changed. Relative seconds are derived only during
    /// an uncached render, exactly as the certificate gauges do, so one
    /// wall-clock second cannot defeat the render cache.
    fn update(&self, next_update_unix_seconds: i64) -> bool {
        self.next_update_unix_seconds
            .swap(next_update_unix_seconds, Ordering::Relaxed)
            != next_update_unix_seconds
    }
}

/// Mesh outbound registry admit/deny counters for one namespace/host pair.
pub struct MeshOutboundRegistryDecisionCounters {
    pub admit: TimestampedCounter,
    pub deny: TimestampedCounter,
}

impl MeshOutboundRegistryDecisionCounters {
    fn new(epoch: Instant) -> Self {
        Self {
            admit: TimestampedCounter::new(epoch),
            deny: TimestampedCounter::new(epoch),
        }
    }

    fn increment(&self, decision: &'static str, epoch: Instant) {
        match decision {
            "admit" => self.admit.increment(epoch),
            "deny" => self.deny.increment(epoch),
            _ => {}
        }
    }
}

/// Map a `DisconnectCause` variant to its snake_case label, reusing static
/// strings so hot-path label values cost nothing to copy.
fn disconnect_cause_label(cause: Option<super::DisconnectCause>) -> &'static str {
    match cause {
        Some(super::DisconnectCause::IdleTimeout) => "idle_timeout",
        Some(super::DisconnectCause::RecvError) => "recv_error",
        Some(super::DisconnectCause::BackendError) => "backend_error",
        Some(super::DisconnectCause::GracefulShutdown) => "graceful_shutdown",
        Some(super::DisconnectCause::GatewayPolicy) => "gateway_policy",
        None => "unknown",
    }
}

/// Map a `Direction` variant to its snake_case label (static strings).
fn direction_label(direction: Option<super::Direction>) -> &'static str {
    match direction {
        Some(super::Direction::ClientToBackend) => "client_to_backend",
        Some(super::Direction::BackendToClient) => "backend_to_client",
        Some(super::Direction::Unknown) => "unknown",
        None => "unknown",
    }
}

fn ws_io_side_label(side: Option<crate::proxy::tcp_proxy::StreamIoSide>) -> &'static str {
    match side {
        Some(crate::proxy::tcp_proxy::StreamIoSide::Read) => "read",
        Some(crate::proxy::tcp_proxy::StreamIoSide::Write) => "write",
        None => "unknown",
    }
}

fn websocket_termination_reason_label(ctx: &WsDisconnectContext) -> &'static str {
    match ctx
        .metadata
        .get(crate::proxy::WS_TERMINATION_METADATA_KEY)
        .map(String::as_str)
        .and_then(ws_termination_reason_from_label)
    {
        Some(reason) => reason.as_str(),
        None if ctx.error_class.is_some() => crate::proxy::WsTerminationReason::RelayError.as_str(),
        None => crate::proxy::WsTerminationReason::NormalPeerClose.as_str(),
    }
}

/// Map the relay's closed `websocket.termination_reason` token onto
/// [`crate::proxy::WsTerminationReason`]. Unknown values fall through so a
/// missing class cannot mint an unbounded label.
fn ws_termination_reason_from_label(label: &str) -> Option<crate::proxy::WsTerminationReason> {
    use crate::proxy::WsTerminationReason::*;
    [
        CredentialExpired,
        TrustWithdrawn,
        MaxLifetime,
        IdleTimeout,
        Drain,
        NormalPeerClose,
        RelayError,
    ]
    .into_iter()
    .find(|reason| reason.as_str() == label)
}

/// Normalize request-controlled HTTP methods to a finite label set. HTTP
/// extension methods remain routable, but all share the `OTHER` metrics bucket.
fn method_label(method: &str) -> &'static str {
    match method {
        "GET" => "GET",
        "HEAD" => "HEAD",
        "POST" => "POST",
        "PUT" => "PUT",
        "DELETE" => "DELETE",
        "CONNECT" => "CONNECT",
        "OPTIONS" => "OPTIONS",
        "TRACE" => "TRACE",
        "PATCH" => "PATCH",
        _ => "OTHER",
    }
}

/// Convert the internal gRPC terminal-status metadata to a bounded Prometheus
/// label. Standard codes retain their numeric representation; malformed or
/// future non-standard codes share one `OTHER` bucket.
fn grpc_status_label<MS: std::hash::BuildHasher>(
    metadata: &std::collections::HashMap<String, String, MS>,
) -> Option<&'static str> {
    let status = match metadata.get("grpc_status")?.trim().parse::<u32>() {
        Ok(status) => status,
        Err(_) => return Some("OTHER"),
    };
    Some(match status {
        0 => "0",
        1 => "1",
        2 => "2",
        3 => "3",
        4 => "4",
        5 => "5",
        6 => "6",
        7 => "7",
        8 => "8",
        9 => "9",
        10 => "10",
        11 => "11",
        12 => "12",
        13 => "13",
        14 => "14",
        15 => "15",
        16 => "16",
        _ => "OTHER",
    })
}

/// Atomic counter paired with a last-updated timestamp for stale entry eviction.
pub struct TimestampedCounter {
    pub value: CachePadded<AtomicU64>,
    pub last_updated: CachePadded<AtomicU64>, // Instant encoded as nanos since registry creation
}

impl TimestampedCounter {
    fn new(epoch: Instant) -> Self {
        Self {
            value: CachePadded::new(AtomicU64::new(0)),
            last_updated: CachePadded::new(AtomicU64::new(epoch.elapsed().as_nanos() as u64)),
        }
    }

    fn increment(&self, epoch: Instant) {
        self.add_at(1, epoch.elapsed().as_nanos() as u64);
    }

    fn increment_at(&self, now_nanos: u64) {
        self.add_at(1, now_nanos);
    }

    fn add(&self, value: u64, epoch: Instant) {
        self.add_at(value, epoch.elapsed().as_nanos() as u64);
    }

    fn add_at(&self, value: u64, now_nanos: u64) {
        self.value.fetch_add(value, Ordering::Relaxed);
        self.last_updated.fetch_max(now_nanos, Ordering::Relaxed);
    }

    fn saturating_add(&self, value: u64, epoch: Instant) {
        let _ = self
            .value
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                Some(current.saturating_add(value))
            });
        self.last_updated
            .fetch_max(epoch.elapsed().as_nanos() as u64, Ordering::Relaxed);
    }

    fn nanos_since_update(&self, epoch: Instant) -> u64 {
        let now = epoch.elapsed().as_nanos() as u64;
        let last = self.last_updated.load(Ordering::Relaxed);
        now.saturating_sub(last)
    }
}

/// Fixed-point cost counter that retains sub-micro remainders without reducing
/// the supported whole-cost range. Both fields remain bounded atomics on the
/// logging hot path; fractional carry is applied with a lock-free update.
pub struct TimestampedCostCounter {
    pub microunits: CachePadded<AtomicU64>,
    pub submicrounits: CachePadded<AtomicU64>,
    published_microunits: CachePadded<AtomicU64>,
    pub last_updated: CachePadded<AtomicU64>,
}

impl TimestampedCostCounter {
    fn new(epoch: Instant) -> Self {
        Self {
            microunits: CachePadded::new(AtomicU64::new(0)),
            submicrounits: CachePadded::new(AtomicU64::new(0)),
            published_microunits: CachePadded::new(AtomicU64::new(0)),
            last_updated: CachePadded::new(AtomicU64::new(epoch.elapsed().as_nanos() as u64)),
        }
    }

    fn add_microunits(&self, value: u64) {
        let _ = self
            .microunits
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                Some(current.saturating_add(value))
            });
    }

    fn add(&self, value: &AiCost, epoch: Instant) {
        self.add_microunits(
            value
                .microunits
                .saturating_add(value.submicrounits / AI_COST_SUBMICRO_SCALE),
        );
        let submicrounits = value.submicrounits % AI_COST_SUBMICRO_SCALE;
        if submicrounits != 0 {
            let mut carried = false;
            let _ =
                self.submicrounits
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                        let sum = current + submicrounits;
                        carried = sum >= AI_COST_SUBMICRO_SCALE;
                        Some(sum % AI_COST_SUBMICRO_SCALE)
                    });
            if carried {
                self.add_microunits(1);
            }
        }
        // Whole and fractional updates are deliberately split so the full
        // supported whole-cost range remains available. Publish only after
        // both parts have settled, and advance the scrape-facing value with
        // one monotonic atomic so a concurrent carry gap can only delay an
        // increase, never expose a counter decrease.
        let whole = self.microunits.load(Ordering::Relaxed);
        let remainder = self.submicrounits.load(Ordering::Relaxed);
        let rounded = whole.saturating_add(u64::from(remainder >= AI_COST_SUBMICRO_SCALE / 2));
        self.published_microunits
            .fetch_max(rounded, Ordering::Release);
        self.last_updated
            .store(epoch.elapsed().as_nanos() as u64, Ordering::Relaxed);
    }

    fn nanos_since_update(&self, epoch: Instant) -> u64 {
        let now = epoch.elapsed().as_nanos() as u64;
        let last = self.last_updated.load(Ordering::Relaxed);
        now.saturating_sub(last)
    }

    fn rounded_microunits(&self) -> u64 {
        self.published_microunits.load(Ordering::Acquire)
    }
}

/// Default finite upper bounds (milliseconds) for request-scoped duration
/// histograms: `ferrum_request_duration_ms`, `ferrum_backend_duration_ms`,
/// `ferrum_edge_overhead_ms`, and `ferrum_mesh_request_duration_ms`.
///
/// The range extends to five minutes so long AI/SSE generations and long-poll
/// requests resolve to a finite bucket instead of saturating `histogram_quantile`
/// at the former 10 s ceiling. Overridable with `request_duration_buckets_ms`.
pub const DEFAULT_REQUEST_DURATION_BUCKETS_MS: &[f64] = &[
    5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0, 10000.0, 30000.0, 60000.0,
    120000.0, 300000.0,
];

/// Default finite upper bounds (milliseconds) for session-scoped duration
/// histograms: `ferrum_stream_duration_ms` (TCP/UDP) and
/// `ferrum_websocket_session_duration_ms`.
///
/// Sessions routinely last minutes to hours, so the range extends to one hour.
/// Overridable with `session_duration_buckets_ms`.
pub const DEFAULT_SESSION_DURATION_BUCKETS_MS: &[f64] = &[
    5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0, 10000.0, 30000.0, 60000.0,
    300000.0, 900000.0, 1800000.0, 3600000.0,
];

/// Inclusive upper bound on the number of finite buckets an operator may
/// configure for one duration layout. Every bucket is one exposition line per
/// series, so the bound keeps `/metrics` size proportional to series count.
pub const MAX_DURATION_BUCKETS: usize = 64;

/// The configured layouts for millisecond duration histograms.
///
/// Every histogram created for a duration family shares its layout's `Arc`, so
/// the record path detects a superseded layout by pointer identity alone.
struct DurationBucketLayouts {
    request: Arc<[f64]>,
    session: Arc<[f64]>,
}

impl DurationBucketLayouts {
    fn defaults() -> Self {
        Self {
            request: Arc::from(DEFAULT_REQUEST_DURATION_BUCKETS_MS),
            session: Arc::from(DEFAULT_SESSION_DURATION_BUCKETS_MS),
        }
    }

    fn layout(&self, kind: DurationLayoutKind) -> &Arc<[f64]> {
        match kind {
            DurationLayoutKind::Request => &self.request,
            DurationLayoutKind::Session => &self.session,
        }
    }
}

/// Which configured duration layout a histogram family uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DurationLayoutKind {
    /// `request_duration_buckets_ms` families.
    Request,
    /// `session_duration_buckets_ms` families.
    Session,
}

/// A captured duration-layout snapshot, standing in for a recorder that loaded
/// the layouts before a reload published new ones. Test-only handle; the
/// production record paths load the snapshot themselves.
#[doc(hidden)]
pub struct DurationLayoutSnapshotForTest(Arc<DurationBucketLayouts>);

/// Histogram with predefined buckets and a last-updated timestamp.
pub struct HistogramBuckets {
    /// Strictly increasing finite bucket upper bounds in the metric's native
    /// unit. Duration histograms share the registry's configured layout `Arc`.
    pub boundaries: Arc<[f64]>,
    /// Non-cumulative per-bucket counts: `counts[i]` holds the observations in
    /// `(boundaries[i - 1], boundaries[i]]`. One observation touches one slot;
    /// the cumulative `le` series is the prefix sum taken at render time
    /// ([`Self::cumulative_buckets`]). Values above the last bound are counted
    /// only by `count` (the `+Inf` bucket).
    counts: Vec<CachePadded<AtomicU64>>,
    /// Sum of all observations
    pub sum: CachePadded<AtomicU64>, // stored as bits of f64
    /// Total count
    pub count: CachePadded<AtomicU64>,
    /// Last-updated timestamp (nanos since registry epoch)
    last_updated: CachePadded<AtomicU64>,
}

impl HistogramBuckets {
    fn with_layout(boundaries: Arc<[f64]>, epoch: Instant) -> Self {
        let counts = boundaries
            .iter()
            .map(|_| CachePadded::new(AtomicU64::new(0)))
            .collect();
        Self {
            boundaries,
            counts,
            sum: CachePadded::new(AtomicU64::new(0)),
            count: CachePadded::new(AtomicU64::new(0)),
            last_updated: CachePadded::new(AtomicU64::new(epoch.elapsed().as_nanos() as u64)),
        }
    }

    /// `(upper_bound, cumulative_count)` for every finite bucket in ascending
    /// bound order — the Prometheus `le` series. The running total is
    /// monotonic by construction even while observations race the scrape.
    pub fn cumulative_buckets(&self) -> impl Iterator<Item = (f64, u64)> + '_ {
        let mut running = 0u64;
        self.boundaries
            .iter()
            .zip(self.counts.iter())
            .map(move |(bound, slot)| {
                running = running.saturating_add(slot.load(Ordering::Relaxed));
                (*bound, running)
            })
    }

    /// Cumulative count of observations `<= boundaries[index]` (the value of
    /// the `le` bucket at `index`). An index past the last bound returns the
    /// total over every finite bucket.
    pub fn cumulative_count(&self, index: usize) -> u64 {
        self.counts
            .iter()
            .take(index.saturating_add(1))
            .fold(0u64, |total, slot| {
                total.saturating_add(slot.load(Ordering::Relaxed))
            })
    }

    /// `_count` / `le="+Inf"` value for rendering: never below the last finite
    /// cumulative bucket, so a scrape racing `observe` cannot expose a
    /// non-monotonic bucket series.
    fn rendered_total(&self, finite_total: u64) -> u64 {
        self.count.load(Ordering::Relaxed).max(finite_total)
    }

    fn new_seconds(epoch: Instant) -> Self {
        Self::new_with_boundaries(
            vec![
                0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
            ],
            epoch,
        )
    }

    /// Istio-aligned byte histogram buckets for REQUEST_SIZE / RESPONSE_SIZE.
    fn new_bytes(epoch: Instant) -> Self {
        Self::with_layout(
            Arc::from(vec![
                1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 64.0, 128.0, 256.0, 512.0, 1024.0, 2048.0, 4096.0,
                8192.0, 16384.0, 32768.0, 65536.0, 131072.0, 262144.0, 524288.0, 1048576.0,
                2097152.0, 4194304.0, 8388608.0,
            ]),
            epoch,
        )
    }

    fn new_with_boundaries(boundaries: Vec<f64>, epoch: Instant) -> Self {
        Self::with_layout(Arc::from(boundaries), epoch)
    }

    fn observe(&self, value: f64, epoch: Instant) {
        self.observe_at(value, epoch.elapsed().as_nanos() as u64);
    }

    fn observe_at(&self, value: f64, now_nanos: u64) {
        self.count.fetch_add(1, Ordering::Relaxed);
        self.last_updated.fetch_max(now_nanos, Ordering::Relaxed);
        // Add to sum (using u64 bit representation of f64)
        loop {
            let old = self.sum.load(Ordering::Relaxed);
            let old_f = f64::from_bits(old);
            let new_f = old_f + value;
            match self.sum.compare_exchange_weak(
                old,
                new_f.to_bits(),
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(_) => continue,
            }
        }
        // Non-cumulative storage: exactly one bucket slot per observation —
        // the first bound `>= value`. Boundaries are strictly increasing, so
        // `partition_point` finds it without touching every bucket. NaN and
        // values above the last bound land only in `+Inf` (via `count`), as
        // they did when every matching cumulative bucket was incremented.
        let index = self.boundaries.partition_point(|bound| *bound < value);
        if let Some(bound) = self.boundaries.get(index)
            && value <= *bound
            && let Some(slot) = self.counts.get(index)
        {
            slot.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn nanos_since_update(&self, epoch: Instant) -> u64 {
        let now = epoch.elapsed().as_nanos() as u64;
        let last = self.last_updated.load(Ordering::Relaxed);
        now.saturating_sub(last)
    }
}

/// Default stale entry TTL: 1 hour in nanoseconds.
const DEFAULT_STALE_TTL_NANOS: u64 = 3_600_000_000_000;

/// Default render cache TTL: 5 seconds.
const DEFAULT_RENDER_CACHE_TTL_SECS: u64 = 5;

/// Headroom reserved past the cached body for the live (uncached) families
/// `render()` appends, so appending them does not reallocate the whole body.
/// Sized for the externally sourced process families (about 12 KiB with the
/// node agent registered) on top of the mesh and trust tails.
const RENDER_LIVE_TAIL_RESERVE_BYTES: usize = 32 * 1024;

/// Default minimum cache age (in nanoseconds) before record() will invalidate.
/// At high RPS this prevents an Arc allocation on every single request.
const DEFAULT_CACHE_INVALIDATION_MIN_AGE_NANOS: u64 = 500_000_000; // 500ms

const OAUTH2_INTROSPECTION_CACHE_CLASSES: [&str; 2] = ["active", "negative"];
const OAUTH2_INTROSPECTION_CACHE_ADMISSION_SKIP_REASONS: [&str; 7] = [
    "contention",
    "entry_bytes",
    "entry_count",
    "eviction_index",
    "expiry",
    "superseded",
    "total_bytes",
];
const OAUTH2_INTROSPECTION_CACHE_EVICTION_REASONS: [&str; 2] = ["capacity", "expired"];

/// `response_caching` lookup outcomes, as `(X-Cache-Status value, metric label)`.
/// A fixed, compiled-in set: the label is the outcome class only and never a
/// cache key, path, host, caller, or plugin-instance identifier.
const RESPONSE_CACHE_LOOKUP_STATUSES: [(&str, &str); 5] = [
    ("HIT", "hit"),
    ("MISS", "miss"),
    ("BYPASS", "bypass"),
    ("REVALIDATED", "revalidated"),
    ("PREDICTED-BYPASS", "predicted_bypass"),
];

/// `direction` label values of `ferrum_ws_message_size_limit_rejected_total`,
/// indexed by [`ws_message_size_limit_direction_index`].
const WS_MESSAGE_SIZE_LIMIT_DIRECTIONS: [&str; 2] = ["client_to_backend", "backend_to_client"];

fn ws_message_size_limit_direction_index(direction: super::WebSocketFrameDirection) -> usize {
    match direction {
        super::WebSocketFrameDirection::ClientToBackend => 0,
        super::WebSocketFrameDirection::BackendToClient => 1,
    }
}

/// `adaptive_concurrency` admission decisions exported as
/// `ferrum_adaptive_concurrency_decisions_total{proxy_id, decision}`.
///
/// A fixed, compiled-in label set. Ordinary within-limit admissions are not
/// counted, so the request path records nothing unless a request is shed,
/// would have been shed in `shadow_mode`, or bypassed adaptive limiting at the
/// `max_tracked_keys` cap. The backend target is never a label.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdaptiveConcurrencyDecision {
    /// Admission refused with a 503: the target was at its adaptive limit, or
    /// the request crossed a policy/load-balancer generation handoff.
    Rejected,
    /// `shadow_mode` admitted a request the adaptive limit would have refused.
    WouldReject,
    /// The target is beyond `max_tracked_keys` and was admitted without
    /// adaptive limiting.
    UntrackedBypass,
}

impl AdaptiveConcurrencyDecision {
    pub const ALL: [Self; 3] = [Self::Rejected, Self::WouldReject, Self::UntrackedBypass];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Rejected => "rejected",
            Self::WouldReject => "would_reject",
            Self::UntrackedBypass => "untracked_bypass",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Rejected => 0,
            Self::WouldReject => 1,
            Self::UntrackedBypass => 2,
        }
    }
}

fn response_cache_lookup_status_index(status: &str) -> Option<usize> {
    RESPONSE_CACHE_LOOKUP_STATUSES
        .iter()
        .position(|(candidate, _)| *candidate == status)
}

fn oauth2_introspection_cache_class_index(class: &str) -> Option<usize> {
    OAUTH2_INTROSPECTION_CACHE_CLASSES
        .iter()
        .position(|candidate| *candidate == class)
}

fn oauth2_introspection_cache_admission_reason_index(reason: &str) -> Option<usize> {
    OAUTH2_INTROSPECTION_CACHE_ADMISSION_SKIP_REASONS
        .iter()
        .position(|candidate| *candidate == reason)
}

fn oauth2_introspection_cache_eviction_reason_index(reason: &str) -> Option<usize> {
    OAUTH2_INTROSPECTION_CACHE_EVICTION_REASONS
        .iter()
        .position(|candidate| *candidate == reason)
}

fn adjust_nonnegative_metric(counter: &AtomicI64, delta: i64) {
    let _ = counter.try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
        Some(current.saturating_add(delta).max(0))
    });
}

/// Default live-series budget per mesh metric family (`MeshRequestKey` entries
/// retained in that family's DashMap). Shared by ordinary mesh identity
/// dimensions and CEL-derived dimensions: newly observed keys are admitted
/// until this live count; further distinct keys are dropped and counted on the
/// fixed-cardinality overflow series. Stale TTL eviction releases capacity.
/// Sized for large meshes while bounding attacker-controlled CEL cardinality
/// (`request.host` / custom methods rewritten into labels).
pub const DEFAULT_MESH_SERIES_BUDGET_PER_FAMILY: usize = 10_000;

/// Inclusive lower bound for [`DEFAULT_MESH_SERIES_BUDGET_PER_FAMILY`] /
/// `mesh_series_budget_per_family`. `0` is rejected — there is no unlimited mode.
pub const MIN_MESH_SERIES_BUDGET_PER_FAMILY: usize = 1;

/// Inclusive upper bound for `mesh_series_budget_per_family`. Keeps the
/// process-wide DashMap footprint finite even if every family is filled.
pub const MAX_MESH_SERIES_BUDGET_PER_FAMILY: usize = 1_000_000;

/// Exact per-family live-series accounting for mesh RED/TCP/gRPC maps.
///
/// Admission uses atomic reservation (never `DashMap::len()`). The overflow
/// counter is fixed-cardinality (`family` is a closed set of ten names).
struct MeshFamilySeriesBudget {
    live: AtomicUsize,
    overflow_total: AtomicU64,
}

impl MeshFamilySeriesBudget {
    fn new() -> Self {
        Self {
            live: AtomicUsize::new(0),
            overflow_total: AtomicU64::new(0),
        }
    }
}

/// Metrics registry holding all Prometheus-compatible counters and histograms.
pub struct MetricsRegistry {
    /// Monotonic epoch for all timestamp calculations (avoids system clock issues).
    epoch: Instant,
    /// Total requests by (proxy_id, method, status_code)
    pub request_counter: DashMap<CounterKey, TimestampedCounter>,
    /// Request duration histogram buckets by proxy_id
    pub request_duration_buckets: DashMap<Arc<str>, HistogramBuckets>,
    /// Backend duration histogram buckets by proxy_id
    pub backend_duration_buckets: DashMap<Arc<str>, HistogramBuckets>,
    /// Gateway overhead histogram buckets by proxy_id
    pub gateway_overhead_buckets: DashMap<Arc<str>, HistogramBuckets>,
    /// HTTP-family request body bytes relayed client → backend, by proxy_id
    /// (`TransactionSummary::bytes_sent`).
    pub request_body_bytes_counter: DashMap<Arc<str>, TimestampedCounter>,
    /// HTTP-family response body bytes relayed backend → client, by proxy_id
    /// (`TransactionSummary::bytes_received`).
    pub response_body_bytes_counter: DashMap<Arc<str>, TimestampedCounter>,
    /// Requests refused before routing (no proxy matched, or the mesh
    /// `REGISTRY_ONLY` policy refused an outbound route miss). These never
    /// reach any plugin, so they are counted directly by the shared route-miss
    /// funnel. Keys are a closed reason set × gateway-authored status codes.
    pub unmatched_request_counter: DashMap<UnmatchedRequestKey, CachePadded<AtomicU64>>,
    /// Prompt tokens from one selected ai_token_metrics instance per request.
    pub ai_prompt_tokens_counter: DashMap<AiUsageKey, TimestampedCounter>,
    /// Completion tokens from one selected ai_token_metrics instance per request.
    pub ai_completion_tokens_counter: DashMap<AiUsageKey, TimestampedCounter>,
    /// Total tokens from one selected ai_token_metrics instance per request.
    pub ai_total_tokens_counter: DashMap<AiUsageKey, TimestampedCounter>,
    /// Estimated configured-currency cost with a retained sub-micro remainder.
    pub ai_estimated_cost_counter: DashMap<AiUsageKey, TimestampedCostCounter>,
    /// Mesh request count by Istio/GAMMA RED label set.
    pub mesh_request_counter: DashMap<MeshRequestKey, TimestampedCounter>,
    /// Mesh request duration histogram by the same bounded RED label set.
    pub mesh_request_duration_buckets: DashMap<MeshRequestKey, HistogramBuckets>,
    /// Mesh HTTP request body size histogram (REQUEST_SIZE).
    pub mesh_request_bytes_buckets: DashMap<MeshRequestKey, HistogramBuckets>,
    /// Mesh HTTP response body size histogram (RESPONSE_SIZE).
    pub mesh_response_bytes_buckets: DashMap<MeshRequestKey, HistogramBuckets>,
    /// Mesh TCP connections opened (TCP_OPENED_CONNECTIONS).
    pub mesh_tcp_opened_counter: DashMap<MeshRequestKey, TimestampedCounter>,
    /// Mesh TCP connections closed (TCP_CLOSED_CONNECTIONS).
    pub mesh_tcp_closed_counter: DashMap<MeshRequestKey, TimestampedCounter>,
    /// Mesh TCP response bytes sent (Istio TCP_SENT_BYTES semantics).
    pub mesh_tcp_sent_bytes_counter: DashMap<MeshRequestKey, TimestampedCounter>,
    /// Mesh TCP request bytes received (Istio TCP_RECEIVED_BYTES semantics).
    pub mesh_tcp_received_bytes_counter: DashMap<MeshRequestKey, TimestampedCounter>,
    /// Mesh gRPC request messages (GRPC_REQUEST_MESSAGES).
    pub mesh_grpc_request_messages_counter: DashMap<MeshRequestKey, TimestampedCounter>,
    /// Mesh gRPC response messages (GRPC_RESPONSE_MESSAGES).
    pub mesh_grpc_response_messages_counter: DashMap<MeshRequestKey, TimestampedCounter>,
    /// Rate limit exceeded counter
    pub rate_limit_exceeded: AtomicU64,
    /// `rate_limiting` decisions served from the per-process fallback budget
    /// while centralized (Redis) enforcement was unavailable.
    ///
    /// The default `redis_failure_policy` for that plugin is `local_fallback`,
    /// so degraded enforcement is the silent common case rather than an opt-in:
    /// this is the alertable signal that the configured quota is currently
    /// being enforced once per gateway process instead of once per fleet.
    pub rate_limit_fallback_decisions: AtomicU64,
    /// Requests refused, WebSocket sessions closed, and UDP datagrams dropped by
    /// rate-limit plugins because centralized enforcement was unavailable and
    /// `redis_failure_policy` is `fail_closed`.
    pub rate_limit_unavailable_denials: AtomicU64,
    pub ai_rate_limit_local_accounting_tokens: AtomicU64,
    pub ai_rate_limit_unaccounted_tokens: AtomicU64,
    /// Live OAuth2 introspection cache entries, partitioned into the fixed
    /// active/negative classes. No provider or credential label is retained.
    oauth2_introspection_cache_entries: [AtomicI64; 2],
    /// Logical retained bytes, including each cache generation's fixed
    /// eviction index and every published entry reservation.
    oauth2_introspection_cache_retained_bytes: [AtomicI64; 2],
    /// Cache admissions skipped by fixed class/reason buckets.
    oauth2_introspection_cache_admission_skips: [[AtomicU64; 7]; 2],
    /// Cache evictions by fixed class/reason buckets.
    oauth2_introspection_cache_evictions: [[AtomicU64; 2]; 2],
    /// Bounded eviction/cleanup tickets examined.
    oauth2_introspection_cache_cleanup_work: AtomicU64,
    /// `response_caching` lookup outcomes by the fixed
    /// [`RESPONSE_CACHE_LOOKUP_STATUSES`] classes. Each slot is padded onto its
    /// own cache line because every cache-eligible request increments one.
    response_cache_lookups: [CachePadded<AtomicU64>; 5],
    /// WebSocket sessions closed with 1009 because a `ws_message_size_limiting`
    /// ceiling was exceeded, by the fixed [`WS_MESSAGE_SIZE_LIMIT_DIRECTIONS`]
    /// of the rejected input. Incremented once per terminal policy Close, never
    /// per frame.
    ws_message_size_limit_rejections: [AtomicU64; 2],
    /// `adaptive_concurrency` decisions by proxy_id, one map per
    /// [`AdaptiveConcurrencyDecision`] (indexed by `AdaptiveConcurrencyDecision::index`).
    /// Keyed by the configured proxy id only, so cardinality is bounded by the
    /// proxy inventory; stale series age out with the other per-proxy counters.
    adaptive_concurrency_decisions: [DashMap<Arc<str>, TimestampedCounter>; 3],
    /// Admin configuration mutations refused because the Admin API is in
    /// read-only mode. Counted only on real admission attempts, not on
    /// observe-only health probes.
    admin_read_only_rejected_mutations: AtomicU64,
    /// Process-local mTLS DNS admission fences currently retained by config
    /// stores after an uncertain protected mutation outcome (issue #7031).
    mtls_dns_admission_fences_retained: AtomicU64,
    /// `request_mirror` detached tasks admitted past concurrency + byte budgets.
    request_mirror_dispatched: AtomicU64,
    /// `request_mirror` tasks that fully drained a response (any status) within bounds.
    request_mirror_completed: AtomicU64,
    /// `request_mirror` request-phase deadline expiries.
    request_mirror_request_timeouts: AtomicU64,
    /// `request_mirror` non-timeout failures before a response, including local
    /// client/request construction failures.
    request_mirror_request_failures: AtomicU64,
    /// `request_mirror` response-body drain deadline expiries.
    request_mirror_drain_timeouts: AtomicU64,
    /// `request_mirror` response-body drain transport failures.
    request_mirror_drain_failures: AtomicU64,
    /// `request_mirror` responses truncated at `max_response_body_bytes`.
    request_mirror_drain_truncations: AtomicU64,
    /// `request_mirror` tasks dropped before a terminal outcome.
    request_mirror_cancellations: AtomicU64,
    /// `request_mirror` attempts dropped because `max_in_flight` was full.
    request_mirror_concurrency_drops: AtomicU64,
    /// `request_mirror` attempts dropped because the retained-body budget was full.
    request_mirror_budget_drops: AtomicU64,
    /// Service-discovery snapshots rejected because every provider catalog entry
    /// failed provider normalization (fixed reason; no upstream/index labels).
    service_discovery_provider_normalization_rejected: AtomicU64,
    /// Service-discovery snapshots rejected by shared host/egress admission
    /// (fixed reason; no upstream/index labels).
    service_discovery_shared_admission_rejected: AtomicU64,
    /// Blocking-query cursor rollbacks after an admitted lower-index snapshot.
    service_discovery_cursor_rollback: AtomicU64,
    /// Blocking-query cursor advances after an admitted higher-index snapshot.
    service_discovery_cursor_advance: AtomicU64,
    /// Discovery HTTP responses rejected for oversized / ambiguous body bounds.
    service_discovery_response_oversized: AtomicU64,
    /// Discovery HTTP responses rejected because the concurrent body budget
    /// could not admit the next byte range.
    service_discovery_body_budget_rejected: AtomicU64,
    /// Kubernetes EndpointSliceList envelopes rejected as malformed (missing /
    /// null / non-array `items`, invalid JSON, incompatible top-level shape).
    service_discovery_malformed_envelope: AtomicU64,
    /// Supervised discovery pollers that exited unexpectedly (panic or abort).
    service_discovery_task_panics: AtomicU64,
    /// Supervised discovery pollers restarted after an unexpected exit.
    service_discovery_task_restarts: AtomicU64,
    /// Discovery tasks whose last admitted snapshot crossed the staleness bound.
    service_discovery_stale_expiries: AtomicU64,
    /// Stale episodes whose expiry policy withdrew discovered targets.
    service_discovery_stale_withdrawals: AtomicU64,
    /// Stale episodes cleared by a freshly admitted and published snapshot.
    service_discovery_stale_recoveries: AtomicU64,
    /// Reconciles that kept an unchanged discovery task running.
    service_discovery_tasks_kept: AtomicU64,
    /// Discovery tasks started for newly configured upstreams.
    service_discovery_tasks_started: AtomicU64,
    /// Discovery tasks replaced because their effective specification changed
    /// or their previous task had already finished.
    service_discovery_tasks_replaced: AtomicU64,
    /// Discovery tasks stopped because their upstream was removed.
    service_discovery_tasks_stopped: AtomicU64,
    /// Current ai_federation circuits in an open/half-open recovery state.
    ai_federation_circuits_open: AtomicI64,
    /// ai_federation closed-to-open transitions.
    ai_federation_circuits_opened: AtomicU64,
    /// ai_federation half-open-to-closed recoveries.
    ai_federation_circuits_closed: AtomicU64,
    /// ai_federation half-open probes admitted.
    ai_federation_circuit_half_open_probes: AtomicU64,
    /// Provider attempts skipped because an ai_federation circuit was open.
    ai_federation_circuit_open_skips: AtomicU64,
    /// Open/half-open ai_federation circuits by configured provider name.
    /// Live state, not TTL-evicted: an entry is removed when its count returns
    /// to zero (circuit closed or the circuit dropped on reload), so the key
    /// set is bounded by the provider names of currently configured
    /// federation instances.
    ai_federation_provider_circuits_open: DashMap<Arc<str>, i64>,
    /// Closed-to-open transitions by configured provider name (TTL-evicted).
    ai_federation_provider_circuits_opened: DashMap<Arc<str>, TimestampedCounter>,
    /// Half-open-to-closed recoveries by configured provider name (TTL-evicted).
    ai_federation_provider_circuits_closed: DashMap<Arc<str>, TimestampedCounter>,
    /// Stream connections by (proxy_id, protocol)
    pub stream_connection_counter: DashMap<StreamCounterKey, TimestampedCounter>,
    /// Stream connection duration histogram by proxy_id
    pub stream_duration_buckets: DashMap<Arc<str>, HistogramBuckets>,
    /// `tcp_connection_throttle` refusals by proxy_id. Written only on the
    /// refusal path; admission never touches it.
    tcp_connection_throttle_rejections: DashMap<Arc<str>, TimestampedCounter>,
    /// Completed WebSocket sessions by bounded terminal classification.
    pub ws_session_counter: DashMap<WsSessionKey, TimestampedCounter>,
    /// WebSocket session duration by the same bounded terminal classification.
    pub ws_session_duration_buckets: DashMap<WsSessionKey, HistogramBuckets>,
    /// WebSocket payload bytes by proxy and direction.
    pub ws_bytes_counter: DashMap<WsTrafficKey, TimestampedCounter>,
    /// WebSocket frames by proxy and direction.
    pub ws_frames_counter: DashMap<WsTrafficKey, TimestampedCounter>,
    /// HTTP-family client disconnect counter keyed by proxy_id. Incremented
    /// on every `record()` where `client_disconnected == true`.
    pub client_disconnect_counter: DashMap<ClientDisconnectKey, TimestampedCounter>,
    /// Stream disconnect counter keyed by (proxy_id, protocol, cause, direction).
    /// Incremented on every `record_stream()` so operators can distinguish
    /// idle timeouts from genuine errors and see which side initiated the
    /// disconnect.
    pub stream_disconnect_counter: DashMap<StreamDisconnectKey, TimestampedCounter>,
    /// Mesh DNS upstream transaction-ID exhaustion events. This is process-wide
    /// because the transparent mesh DNS proxy shares one 16-bit upstream ID
    /// space across in-flight forwarded queries.
    pub mesh_dns_upstream_id_exhaustions: AtomicU64,
    /// HBONE tunnel relay failures keyed by (proxy_id, direction, error_class).
    /// Incremented when the background CONNECT relay observes a copy failure
    /// after the client already received `200 OK`.
    pub hbone_relay_failure_counter: DashMap<HboneRelayFailureKey, TimestampedCounter>,
    /// Live HBONE tunnels revoked by the admission fence, keyed by
    /// (proxy_id, reason). Incremented once per revoked tunnel when a later
    /// policy generation would no longer admit its CONNECT (issue #5042).
    pub hbone_tunnel_revocation_counter: DashMap<HboneTunnelRevocationKey, TimestampedCounter>,
    /// Inner application connections reused inside fenced HBONE tunnels, keyed
    /// by (protocol, event) (issue #5042 step 2). A `hit` is one CONNECT and
    /// one destination `accept(2)` the gateway did not have to pay for.
    pub hbone_inner_pool_event_counter: DashMap<HboneInnerPoolEventKey, TimestampedCounter>,
    /// Raw-TCP mesh egress relay connections keyed by (transport, result).
    /// Incremented once per captured raw-TCP connection that established a
    /// tunnel, labelled by the transport (`hbone`/`mtls`) and relay outcome
    /// (`success`/`failure`). Unlike `hbone_relay_failure_counter` this also
    /// counts successes and covers BOTH transports, giving operators a
    /// per-transport view of raw-TCP egress volume + health.
    pub mesh_tcp_egress_connection_counter: DashMap<MeshTcpEgressConnKey, TimestampedCounter>,
    /// Mesh outbound registry decisions keyed by mesh namespace and host.
    ///
    /// Cardinality contract: caller must never pass attacker-controllable
    /// values as `host`. Callers must pass only the fixed `<admit_explicit>`,
    /// `<admit_wildcard>`, or `<denied>` buckets so /metrics stays bounded
    /// under hostile traffic.
    pub mesh_outbound_registry_decisions:
        DashMap<Arc<str>, DashMap<Arc<str>, MeshOutboundRegistryDecisionCounters>>,
    /// Mesh outbound registry decisions for stream-family egress, keyed by
    /// mesh namespace and protocol (`tcp` / `tcp_tls` / `udp` / `udp_dtls`).
    ///
    /// Sibling to `mesh_outbound_registry_decisions` rather than an extra
    /// label on it, because the Wave-1 Grafana dashboards already consume
    /// the HTTP-only counter without a `protocol` dimension — adding one
    /// would split the existing time series in incompatible ways. Stream
    /// rejects always bucket under a small fixed set of protocol labels,
    /// so the cardinality stays bounded without the attacker-supplied-host
    /// concern that the HTTP counter has.
    pub mesh_outbound_registry_stream_decisions:
        DashMap<Arc<str>, DashMap<&'static str, MeshOutboundRegistryDecisionCounters>>,
    /// TLS certificate expiry and validity-window gauges, refreshed on scrape
    /// from the cached, non-secret TLS inventory snapshot
    /// (`crate::tls::inventory_cache`) — never by loading TLS material on the
    /// scrape path (issue #2410). Labels are derived from configured resources,
    /// never from request input.
    pub tls_cert_gauges: DashMap<TlsCertGaugeKey, TlsCertGaugeValues>,
    /// TLS revocation-material (`crl` / `ocsp`) `nextUpdate` gauges, refreshed
    /// from the same non-secret inventory snapshot as `tls_cert_gauges`
    /// (issue #4505). Expired revocation material is refused at reload AND at
    /// startup, so this is the recurring lead-time signal an alert reads.
    pub tls_revocation_gauges: DashMap<TlsRevocationGaugeKey, TlsRevocationGaugeValues>,
    /// Freshness of the cached TLS inventory snapshot backing `tls_cert_gauges`:
    /// `(collected_at unix seconds, configured max age seconds)`. `None` until
    /// the first background collection publishes a snapshot.
    tls_inventory_freshness: ArcSwap<Option<(i64, u64)>>,
    /// TLS material source refresh outcomes from background source watchers.
    pub tls_source_refresh_counter: DashMap<TlsSourceRefreshKey, TimestampedCounter>,
    /// TLS material source fetch durations from background source watchers.
    pub tls_source_fetch_duration_buckets: DashMap<TlsSourceFetchKey, HistogramBuckets>,
    /// TLS material source fetch failures from background source watchers.
    pub tls_source_fetch_failure_counter: DashMap<TlsSourceFetchFailureKey, TimestampedCounter>,
    /// TLS certificate rotation outcomes from source watchers.
    pub tls_cert_rotation_counter: DashMap<TlsCertRotationKey, TimestampedCounter>,
    /// Current serialized byte length of each persistent TLS store document.
    /// Fixed cardinality: one gauge per [`crate::tls::shared_store::TlsPersistentStoreKind`].
    tls_store_document_bytes:
        [AtomicU64; crate::tls::shared_store::TlsPersistentStoreKind::ALL.len()],
    /// Current logical record count for each persistent TLS store.
    tls_store_record_count:
        [AtomicU64; crate::tls::shared_store::TlsPersistentStoreKind::ALL.len()],
    /// Oversized read/write refusals by store kind and I/O direction.
    tls_store_oversized_total:
        [[AtomicU64; 2]; crate::tls::shared_store::TlsPersistentStoreKind::ALL.len()],
    /// Logical admission refusals by store kind and fixed reason.
    tls_store_admission_rejected_total:
        [[AtomicU64; 2]; crate::tls::shared_store::TlsPersistentStoreKind::ALL.len()],
    /// Terminal ACME order history entries pruned under the exclusive mutation lock.
    tls_store_pruned_total: AtomicU64,
    /// Node-agent metrics registered by `FERRUM_MODE=node_agent`.
    node_agent_metrics: ArcSwap<Option<Arc<NodeAgentMetrics>>>,
    /// Kubernetes controller metrics registered while the CRD controller runs.
    /// Shared `Arc` so `/metrics` keeps the counters after `K8sControllerHandle`
    /// is dropped.
    k8s_controller_metrics: ArcSwap<Option<Arc<ControllerMetrics>>>,
    /// Admin/management-plane connection limiter, registered when an admin
    /// listener starts. Rendered as gauge/counter so operators can observe
    /// management-plane connection pressure and rejections.
    admin_conn_metrics: ArcSwap<Option<Arc<crate::admin::AdminConnLimiter>>>,
    /// CP gRPC pre-authentication connection limiter, registered when the CP
    /// gRPC listener starts (advisory GHSA-2xqr-7j7p-77qp). Rendered as
    /// gauge/counters so operators can observe pre-auth connection pressure and
    /// limit hits. Fixed cardinality — no source-IP labels.
    cp_grpc_conn_metrics: ArcSwap<Option<Arc<crate::util::conn_limit::ConnLimiter>>>,
    /// Database-mode incremental polling rejection/backoff metrics.
    database_delta_poll_metrics:
        ArcSwap<Option<Arc<crate::modes::database::DatabaseDeltaPollMetrics>>>,
    /// DP ConfigSync delta-rejection divergence metrics (issue #2394).
    configsync_divergence_metrics:
        ArcSwap<Option<Arc<crate::grpc::configsync_lifecycle::ConfigSyncDivergenceMetrics>>>,
    /// Cached render output with the instant its rebuild started. The body is
    /// shared (`Arc<str>`) by every cache hit.
    render_cache: ArcSwap<Option<(Instant, Arc<str>)>>,
    /// Scrape-path single-flight for cache rebuilds. Only a cache MISS takes
    /// it; hits stay lock-free. Serializing rebuild + publication means a
    /// slower renderer can never replace a newer snapshot with older counter
    /// values, and concurrent misses reuse one rebuild instead of each walking
    /// every map. Never taken on the request-recording path.
    render_rebuild_lock: std::sync::Mutex<()>,
    /// Configured bucket layouts for millisecond duration histograms.
    duration_bucket_layouts: ArcSwap<DurationBucketLayouts>,
    /// Configurable render cache TTL in seconds
    render_cache_ttl_secs: AtomicU64,
    /// Configurable stale entry TTL in nanoseconds
    stale_entry_ttl_nanos: AtomicU64,
    /// Minimum cache age (nanos) before record() bothers to invalidate.
    /// Prevents an Arc allocation on every request under high load.
    cache_invalidation_min_age_nanos: AtomicU64,
    /// Extra label fragment for namespace isolation. Injected into every
    /// metric's label set during render so that multiple gateway instances with
    /// different namespaces produce distinct time series.
    namespace_label: std::sync::RwLock<String>,
    /// Per-family live `MeshRequestKey` series budget (exact atomic accounting).
    mesh_series_budget_per_family: AtomicUsize,
    /// Live count + overflow totals for each [`prometheus_helpers::MeshMetricFamily`].
    /// Length is tied to [`prometheus_helpers::MeshMetricFamily::ALL`] so a new
    /// family cannot silently leave the budget array short.
    mesh_series_budgets:
        [CachePadded<MeshFamilySeriesBudget>; prometheus_helpers::MeshMetricFamily::ALL.len()],
}

impl Default for MetricsRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricsRegistry {
    pub fn new() -> Self {
        // Every per-request counter map is hot-path state. The registry is
        // process-global and built before `EnvConfig` is consulted, so it uses
        // the same auto-sized shard formula as `FERRUM_POOL_SHARD_AMOUNT=0`.
        let shards = crate::util::sharding::pool_shard_amount(0);
        Self {
            epoch: Instant::now(),
            request_counter: DashMap::with_shard_amount(shards),
            request_duration_buckets: DashMap::with_shard_amount(shards),
            backend_duration_buckets: DashMap::with_shard_amount(shards),
            gateway_overhead_buckets: DashMap::with_shard_amount(shards),
            request_body_bytes_counter: DashMap::with_shard_amount(shards),
            response_body_bytes_counter: DashMap::with_shard_amount(shards),
            unmatched_request_counter: DashMap::with_shard_amount(shards),
            ai_prompt_tokens_counter: DashMap::with_shard_amount(shards),
            ai_completion_tokens_counter: DashMap::with_shard_amount(shards),
            ai_total_tokens_counter: DashMap::with_shard_amount(shards),
            ai_estimated_cost_counter: DashMap::with_shard_amount(shards),
            mesh_request_counter: DashMap::with_shard_amount(shards),
            mesh_request_duration_buckets: DashMap::with_shard_amount(shards),
            mesh_request_bytes_buckets: DashMap::with_shard_amount(shards),
            mesh_response_bytes_buckets: DashMap::with_shard_amount(shards),
            mesh_tcp_opened_counter: DashMap::with_shard_amount(shards),
            mesh_tcp_closed_counter: DashMap::with_shard_amount(shards),
            mesh_tcp_sent_bytes_counter: DashMap::with_shard_amount(shards),
            mesh_tcp_received_bytes_counter: DashMap::with_shard_amount(shards),
            mesh_grpc_request_messages_counter: DashMap::with_shard_amount(shards),
            mesh_grpc_response_messages_counter: DashMap::with_shard_amount(shards),
            rate_limit_exceeded: AtomicU64::new(0),
            rate_limit_fallback_decisions: AtomicU64::new(0),
            rate_limit_unavailable_denials: AtomicU64::new(0),
            ai_rate_limit_local_accounting_tokens: AtomicU64::new(0),
            ai_rate_limit_unaccounted_tokens: AtomicU64::new(0),
            oauth2_introspection_cache_entries: std::array::from_fn(|_| AtomicI64::new(0)),
            oauth2_introspection_cache_retained_bytes: std::array::from_fn(|_| AtomicI64::new(0)),
            oauth2_introspection_cache_admission_skips: std::array::from_fn(|_| {
                std::array::from_fn(|_| AtomicU64::new(0))
            }),
            oauth2_introspection_cache_evictions: std::array::from_fn(|_| {
                std::array::from_fn(|_| AtomicU64::new(0))
            }),
            oauth2_introspection_cache_cleanup_work: AtomicU64::new(0),
            response_cache_lookups: std::array::from_fn(|_| CachePadded::new(AtomicU64::new(0))),
            ws_message_size_limit_rejections: std::array::from_fn(|_| AtomicU64::new(0)),
            adaptive_concurrency_decisions: std::array::from_fn(|_| {
                DashMap::with_shard_amount(shards)
            }),
            admin_read_only_rejected_mutations: AtomicU64::new(0),
            mtls_dns_admission_fences_retained: AtomicU64::new(0),
            request_mirror_dispatched: AtomicU64::new(0),
            request_mirror_completed: AtomicU64::new(0),
            request_mirror_request_timeouts: AtomicU64::new(0),
            request_mirror_request_failures: AtomicU64::new(0),
            request_mirror_drain_timeouts: AtomicU64::new(0),
            request_mirror_drain_failures: AtomicU64::new(0),
            request_mirror_drain_truncations: AtomicU64::new(0),
            request_mirror_cancellations: AtomicU64::new(0),
            request_mirror_concurrency_drops: AtomicU64::new(0),
            request_mirror_budget_drops: AtomicU64::new(0),
            service_discovery_provider_normalization_rejected: AtomicU64::new(0),
            service_discovery_shared_admission_rejected: AtomicU64::new(0),
            service_discovery_cursor_rollback: AtomicU64::new(0),
            service_discovery_cursor_advance: AtomicU64::new(0),
            service_discovery_response_oversized: AtomicU64::new(0),
            service_discovery_body_budget_rejected: AtomicU64::new(0),
            service_discovery_malformed_envelope: AtomicU64::new(0),
            service_discovery_task_panics: AtomicU64::new(0),
            service_discovery_task_restarts: AtomicU64::new(0),
            service_discovery_stale_expiries: AtomicU64::new(0),
            service_discovery_stale_withdrawals: AtomicU64::new(0),
            service_discovery_stale_recoveries: AtomicU64::new(0),
            service_discovery_tasks_kept: AtomicU64::new(0),
            service_discovery_tasks_started: AtomicU64::new(0),
            service_discovery_tasks_replaced: AtomicU64::new(0),
            service_discovery_tasks_stopped: AtomicU64::new(0),
            ai_federation_circuits_open: AtomicI64::new(0),
            ai_federation_circuits_opened: AtomicU64::new(0),
            ai_federation_circuits_closed: AtomicU64::new(0),
            ai_federation_circuit_half_open_probes: AtomicU64::new(0),
            ai_federation_circuit_open_skips: AtomicU64::new(0),
            ai_federation_provider_circuits_open: DashMap::with_shard_amount(shards),
            ai_federation_provider_circuits_opened: DashMap::with_shard_amount(shards),
            ai_federation_provider_circuits_closed: DashMap::with_shard_amount(shards),
            stream_connection_counter: DashMap::with_shard_amount(shards),
            stream_duration_buckets: DashMap::with_shard_amount(shards),
            tcp_connection_throttle_rejections: DashMap::with_shard_amount(shards),
            ws_session_counter: DashMap::with_shard_amount(shards),
            ws_session_duration_buckets: DashMap::with_shard_amount(shards),
            ws_bytes_counter: DashMap::with_shard_amount(shards),
            ws_frames_counter: DashMap::with_shard_amount(shards),
            client_disconnect_counter: DashMap::with_shard_amount(shards),
            stream_disconnect_counter: DashMap::with_shard_amount(shards),
            mesh_dns_upstream_id_exhaustions: AtomicU64::new(0),
            hbone_relay_failure_counter: DashMap::with_shard_amount(shards),
            hbone_tunnel_revocation_counter: DashMap::with_shard_amount(shards),
            hbone_inner_pool_event_counter: DashMap::with_shard_amount(shards),
            mesh_tcp_egress_connection_counter: DashMap::with_shard_amount(shards),
            mesh_outbound_registry_decisions: DashMap::with_shard_amount(shards),
            mesh_outbound_registry_stream_decisions: DashMap::with_shard_amount(shards),
            tls_cert_gauges: DashMap::with_shard_amount(shards),
            tls_revocation_gauges: DashMap::with_shard_amount(shards),
            tls_inventory_freshness: ArcSwap::from_pointee(None),
            tls_source_refresh_counter: DashMap::with_shard_amount(shards),
            tls_source_fetch_duration_buckets: DashMap::with_shard_amount(shards),
            tls_source_fetch_failure_counter: DashMap::with_shard_amount(shards),
            tls_cert_rotation_counter: DashMap::with_shard_amount(shards),
            tls_store_document_bytes: std::array::from_fn(|_| AtomicU64::new(0)),
            tls_store_record_count: std::array::from_fn(|_| AtomicU64::new(0)),
            tls_store_oversized_total: std::array::from_fn(|_| {
                std::array::from_fn(|_| AtomicU64::new(0))
            }),
            tls_store_admission_rejected_total: std::array::from_fn(|_| {
                std::array::from_fn(|_| AtomicU64::new(0))
            }),
            tls_store_pruned_total: AtomicU64::new(0),
            node_agent_metrics: ArcSwap::from_pointee(None),
            k8s_controller_metrics: ArcSwap::from_pointee(None),
            admin_conn_metrics: ArcSwap::from_pointee(None),
            cp_grpc_conn_metrics: ArcSwap::from_pointee(None),
            database_delta_poll_metrics: ArcSwap::from_pointee(None),
            configsync_divergence_metrics: ArcSwap::from_pointee(None),
            render_cache: ArcSwap::from_pointee(None),
            render_rebuild_lock: std::sync::Mutex::new(()),
            duration_bucket_layouts: ArcSwap::from_pointee(DurationBucketLayouts::defaults()),
            render_cache_ttl_secs: AtomicU64::new(DEFAULT_RENDER_CACHE_TTL_SECS),
            stale_entry_ttl_nanos: AtomicU64::new(DEFAULT_STALE_TTL_NANOS),
            cache_invalidation_min_age_nanos: AtomicU64::new(
                DEFAULT_CACHE_INVALIDATION_MIN_AGE_NANOS,
            ),
            namespace_label: std::sync::RwLock::new(String::new()),
            mesh_series_budget_per_family: AtomicUsize::new(DEFAULT_MESH_SERIES_BUDGET_PER_FAMILY),
            mesh_series_budgets: std::array::from_fn(|_| {
                CachePadded::new(MeshFamilySeriesBudget::new())
            }),
        }
    }

    /// Update process-wide tunable parameters from the single enabled global
    /// plugin instance. Config validation rejects scoped or duplicate enabled
    /// instances before plugin construction.
    pub fn configure(
        &self,
        render_cache_ttl_secs: u64,
        stale_entry_ttl_secs: u64,
        cache_invalidation_min_age_ms: u64,
        mesh_series_budget_per_family: usize,
        namespace: &str,
    ) {
        self.render_cache_ttl_secs
            .store(render_cache_ttl_secs, Ordering::Relaxed);
        self.stale_entry_ttl_nanos.store(
            stale_entry_ttl_secs.saturating_mul(1_000_000_000),
            Ordering::Relaxed,
        );
        self.cache_invalidation_min_age_nanos.store(
            cache_invalidation_min_age_ms.saturating_mul(1_000_000),
            Ordering::Relaxed,
        );
        self.mesh_series_budget_per_family.store(
            mesh_series_budget_per_family.clamp(
                MIN_MESH_SERIES_BUDGET_PER_FAMILY,
                MAX_MESH_SERIES_BUDGET_PER_FAMILY,
            ),
            Ordering::Release,
        );
        // Fence against an in-flight cache rebuild: a body rendered under the
        // previous namespace label must not be published after this
        // invalidation (see `configure_duration_buckets`).
        let _rebuild = self.lock_render_rebuild();
        // Set namespace label fragment for every namespace.
        if let Ok(mut ns_label) = self.namespace_label.write() {
            *ns_label = format!(",namespace=\"{}\"", escape_label_value(namespace));
        }
        self.render_cache.store(Arc::new(None));
    }

    /// Acquire the scrape-path rebuild lock. The guarded data is `()`, so a
    /// guard poisoned by a panicking renderer is always safe to recover.
    fn lock_render_rebuild(&self) -> std::sync::MutexGuard<'_, ()> {
        self.render_rebuild_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Publish the millisecond duration-histogram bucket layouts.
    ///
    /// `request_bounds` governs `ferrum_request_duration_ms`,
    /// `ferrum_backend_duration_ms`, `ferrum_edge_overhead_ms`, and
    /// `ferrum_mesh_request_duration_ms`; `session_bounds` governs
    /// `ferrum_stream_duration_ms` and `ferrum_websocket_session_duration_ms`.
    /// Callers pass layouts already validated as non-empty, finite, positive,
    /// and strictly increasing (the plugin constructor does).
    ///
    /// Re-publishing an identical layout is a no-op, so an unchanged reload
    /// keeps every series. When a layout changes, every retained series of the
    /// affected families is dropped so a family never exposes two `le`
    /// layouts at once (cross-series `sum by (le)` would otherwise mix them);
    /// those series restart from zero under the new layout, which Prometheus
    /// treats as an ordinary counter reset.
    ///
    /// Reload safety: a recorder that captured the previous layout before this
    /// publication only uses that capture for its shared-guard fast path.
    /// Every insert or replacement re-reads the CURRENTLY published layout
    /// while holding the entry's shard write lock, and the retirement sweep
    /// below takes the same shard locks after publishing, so a late recorder
    /// can neither resurrect a retired layout nor replace a current-layout
    /// series with a retired one. The whole publication runs under the
    /// scrape rebuild lock, so a body rendered before the change cannot be
    /// published after its cache invalidation.
    pub fn configure_duration_buckets(&self, request_bounds: &[f64], session_bounds: &[f64]) {
        let _rebuild = self.lock_render_rebuild();
        let current = self.duration_bucket_layouts.load_full();
        let request_changed = current.request.as_ref() != request_bounds;
        let session_changed = current.session.as_ref() != session_bounds;
        if !request_changed && !session_changed {
            return;
        }
        let next = Arc::new(DurationBucketLayouts {
            request: if request_changed {
                Arc::from(request_bounds)
            } else {
                Arc::clone(&current.request)
            },
            session: if session_changed {
                Arc::from(session_bounds)
            } else {
                Arc::clone(&current.session)
            },
        });
        self.duration_bucket_layouts.store(Arc::clone(&next));

        if request_changed {
            let layout = &next.request;
            for map in [
                &self.request_duration_buckets,
                &self.backend_duration_buckets,
                &self.gateway_overhead_buckets,
            ] {
                map.retain(|_, histogram| Arc::ptr_eq(&histogram.boundaries, layout));
            }
            self.mesh_request_duration_buckets.retain(|_, histogram| {
                let keep = Arc::ptr_eq(&histogram.boundaries, layout);
                if !keep {
                    self.release_mesh_series(prometheus_helpers::MeshMetricFamily::RequestDuration);
                }
                keep
            });
        }
        if session_changed {
            let layout = &next.session;
            self.stream_duration_buckets
                .retain(|_, histogram| Arc::ptr_eq(&histogram.boundaries, layout));
            self.ws_session_duration_buckets
                .retain(|_, histogram| Arc::ptr_eq(&histogram.boundaries, layout));
        }
        self.render_cache.store(Arc::new(None));
    }

    /// Live request-scoped duration bucket layout (milliseconds).
    #[doc(hidden)]
    pub fn request_duration_buckets_ms_for_test(&self) -> Vec<f64> {
        self.duration_bucket_layouts.load().request.to_vec()
    }

    /// Live session-scoped duration bucket layout (milliseconds).
    #[doc(hidden)]
    pub fn session_duration_buckets_ms_for_test(&self) -> Vec<f64> {
        self.duration_bucket_layouts.load().session.to_vec()
    }

    /// Capture the currently published duration layouts, as a recorder does
    /// at the start of `record`.
    #[doc(hidden)]
    pub fn duration_layout_snapshot_for_test(&self) -> DurationLayoutSnapshotForTest {
        DurationLayoutSnapshotForTest(self.duration_bucket_layouts.load_full())
    }

    /// Record an HTTP-family summary as a recorder that captured `snapshot`
    /// before a later reload (the late-recorder interleaving).
    #[doc(hidden)]
    pub fn record_with_layout_snapshot_for_test(
        &self,
        summary: &TransactionSummary,
        snapshot: &DurationLayoutSnapshotForTest,
    ) {
        let mesh_key = prometheus_helpers::mesh_request_key(summary);
        self.record_with_layouts(summary, mesh_key.as_ref(), &snapshot.0);
    }

    /// Stream-summary counterpart of [`Self::record_with_layout_snapshot_for_test`].
    #[doc(hidden)]
    pub fn record_stream_with_layout_snapshot_for_test(
        &self,
        summary: &StreamTransactionSummary,
        snapshot: &DurationLayoutSnapshotForTest,
    ) {
        self.record_stream_with_layouts(summary, &snapshot.0);
    }

    /// WebSocket counterpart of [`Self::record_with_layout_snapshot_for_test`].
    #[doc(hidden)]
    pub fn record_ws_session_with_layout_snapshot_for_test(
        &self,
        ctx: &WsDisconnectContext,
        snapshot: &DurationLayoutSnapshotForTest,
    ) {
        self.record_ws_session_with_layouts(ctx, &snapshot.0);
    }

    /// Count one request refused before routing.
    ///
    /// Called from the shared route-miss funnel
    /// (`crate::diagnostic_ref::record_route_miss`) that every HTTP-family
    /// listener (H1/H2 and H3) passes through, so unmatched-route `404`s and
    /// mesh `REGISTRY_ONLY` refusals appear on `/metrics` even though they
    /// never reach a plugin (and so never reach `ferrum_requests_total`).
    /// `phase` maps to a closed reason set and `status` is gateway-authored, so
    /// request paths, hosts, and methods never become labels.
    pub fn record_unmatched_request(&self, phase: &str, status: u16) {
        let key = UnmatchedRequestKey {
            reason: unmatched_request_reason(phase),
            status_code: if (100..=599).contains(&status) {
                status
            } else {
                0
            },
        };
        Self::update_series(
            &self.unmatched_request_counter,
            key,
            || CachePadded::new(AtomicU64::new(0)),
            |counter| {
                counter.fetch_add(1, Ordering::Relaxed);
            },
        );
        self.maybe_invalidate_cache();
    }

    /// Current `,namespace="…"` label fragment, empty until [`Self::configure`]
    /// publishes the gateway namespace.
    ///
    /// Exposed so renderers outside this registry (the data-path families in
    /// [`crate::data_path_metrics`]) label their series identically instead of
    /// re-deriving the namespace from environment config.
    pub fn namespace_label_fragment(&self) -> String {
        self.namespace_label
            .read()
            .map(|label| label.clone())
            .unwrap_or_default()
    }

    /// [`Self::namespace_label_fragment`] under the `gateway_namespace` name the
    /// mesh families use, because `namespace` there can mean a mesh namespace.
    pub fn gateway_namespace_label_fragment(&self) -> String {
        gateway_namespace_label(&self.namespace_label_fragment())
    }

    pub fn record_stream(&self, summary: &StreamTransactionSummary) {
        let layouts = self.duration_bucket_layouts.load();
        self.record_stream_with_layouts(summary, &layouts);
    }

    fn record_stream_with_layouts(
        &self,
        summary: &StreamTransactionSummary,
        layouts: &DurationBucketLayouts,
    ) {
        let epoch = self.epoch;
        let proxy_id = self.observe_proxy_duration(
            &self.stream_duration_buckets,
            summary.proxy_id.as_str(),
            DurationLayoutKind::Session,
            &layouts.session,
            summary.duration_ms,
        );
        let protocol: Arc<str> = Arc::from(summary.protocol.as_str());

        let counter_key = StreamCounterKey {
            proxy_id: Arc::clone(&proxy_id),
            protocol: Arc::clone(&protocol),
        };
        Self::update_series(
            &self.stream_connection_counter,
            counter_key,
            || TimestampedCounter::new(epoch),
            |counter| counter.increment(epoch),
        );

        // Always record disconnect cause+direction, even on clean shutdowns,
        // so operators can compare ratios (e.g., graceful vs. error) without
        // having to subtract from the connections-total counter.
        let disconnect_key = StreamDisconnectKey {
            proxy_id,
            protocol,
            cause: disconnect_cause_label(summary.disconnect_cause),
            direction: direction_label(summary.disconnect_direction),
            error_class: summary.error_class.as_ref().map(ErrorClass::as_str),
        };
        Self::update_series(
            &self.stream_disconnect_counter,
            disconnect_key,
            || TimestampedCounter::new(epoch),
            |counter| counter.increment(epoch),
        );

        self.record_mesh_tcp_closed_and_bytes(summary);

        self.maybe_invalidate_cache();
    }

    /// Finalize mesh `TCP_OPENED_CONNECTIONS` exactly once for a stream under
    /// the metadata that path will also use for closed/byte series.
    ///
    /// The caller is the stream path after the last `on_stream_connect` hook
    /// that actually ran (or, for captured mesh egress TCP, after selected
    /// target metadata is stamped) — never an individual plugin hook. Ferrum
    /// allows several effective `workload_metrics` instances per proxy and each
    /// one runs the hook, so emitting from the hook counted one connection once
    /// per instance under intermediate tag/disable metadata. Stamping first and
    /// returning early on an already-stamped map keeps the counter at one
    /// increment per connection even if a path calls this twice.
    ///
    /// This is a connection lifecycle finalizer, not an authorization-success
    /// counter: rejection and client-disconnect-during-admission paths that
    /// reached both the Prometheus and workload-metrics hooks finalize here too
    /// so opened/closed stay balanced. The stamp gates
    /// `record_mesh_tcp_closed_and_bytes`.
    pub fn finalize_mesh_tcp_opened<MS: std::hash::BuildHasher>(
        &self,
        metadata: &mut std::collections::HashMap<String, String, MS>,
        proxy_id: &str,
        proxy_name: Option<&str>,
    ) {
        if !prometheus_helpers::metadata_is_mesh_tcp_stream(metadata) {
            return;
        }
        let marker = prometheus_helpers::MESH_TCP_OPENED_FINALIZED_METADATA.to_string();
        if metadata.insert(marker, "1".to_string()).is_some() {
            return;
        }
        self.record_mesh_tcp_opened(metadata, proxy_id, proxy_name);
    }

    /// Record TCP_OPENED_CONNECTIONS under the finalized mesh metadata of a
    /// stream. Reached only through `finalize_mesh_tcp_opened`.
    fn record_mesh_tcp_opened<MS: std::hash::BuildHasher>(
        &self,
        metadata: &std::collections::HashMap<String, String, MS>,
        proxy_id: &str,
        proxy_name: Option<&str>,
    ) {
        let Some(base) =
            prometheus_helpers::mesh_stream_key_from_metadata(metadata, proxy_id, proxy_name)
        else {
            return;
        };
        if !prometheus_helpers::is_mesh_tcp_protocol(base.request_protocol.as_ref()) {
            return;
        }
        if prometheus_helpers::mesh_metric_disabled_metadata(
            metadata,
            prometheus_helpers::MeshMetricFamily::TcpOpenedConnections,
        ) {
            return;
        }
        let key = prometheus_helpers::mesh_request_key_for_family_from_metadata_cow(
            metadata,
            &base,
            prometheus_helpers::MeshMetricFamily::TcpOpenedConnections,
        );
        let now_nanos = self.epoch.elapsed().as_nanos() as u64;
        self.update_mesh_series(
            prometheus_helpers::MeshMetricFamily::TcpOpenedConnections,
            &self.mesh_tcp_opened_counter,
            key,
            || TimestampedCounter::new(self.epoch),
            |counter| counter.increment_at(now_nanos),
        );
        self.maybe_invalidate_cache();
    }

    fn record_mesh_tcp_closed_and_bytes(&self, summary: &StreamTransactionSummary) {
        // The closed/byte families are the disconnect half of a FINALIZED
        // connection lifecycle. Finalize before emitting the disconnect summary
        // so opened and closed share the same effective metadata labels.
        if !prometheus_helpers::mesh_tcp_opened_finalized(&summary.metadata) {
            return;
        }
        let Some(base) = prometheus_helpers::mesh_stream_key_from_metadata(
            &summary.metadata,
            summary.proxy_id.as_str(),
            summary.proxy_name.as_deref(),
        ) else {
            return;
        };
        if !prometheus_helpers::is_mesh_tcp_protocol(base.request_protocol.as_ref()) {
            return;
        }
        let now_nanos = self.epoch.elapsed().as_nanos() as u64;
        if !prometheus_helpers::mesh_metric_disabled_metadata(
            &summary.metadata,
            prometheus_helpers::MeshMetricFamily::TcpClosedConnections,
        ) {
            let key = prometheus_helpers::mesh_request_key_for_family_from_metadata_cow(
                &summary.metadata,
                &base,
                prometheus_helpers::MeshMetricFamily::TcpClosedConnections,
            );
            self.update_mesh_series(
                prometheus_helpers::MeshMetricFamily::TcpClosedConnections,
                &self.mesh_tcp_closed_counter,
                key,
                || TimestampedCounter::new(self.epoch),
                |counter| counter.increment_at(now_nanos),
            );
        }
        if !prometheus_helpers::mesh_metric_disabled_metadata(
            &summary.metadata,
            prometheus_helpers::MeshMetricFamily::TcpSentBytes,
        ) {
            let key = prometheus_helpers::mesh_request_key_for_family_from_metadata_cow(
                &summary.metadata,
                &base,
                prometheus_helpers::MeshMetricFamily::TcpSentBytes,
            );
            // Istio Telemetry defines TCP_SENT_BYTES as response bytes.
            // StreamTransactionSummary uses Ferrum's gateway-perspective
            // names, where bytes_received is backend->client.
            let bytes = summary.bytes_received;
            self.update_mesh_series(
                prometheus_helpers::MeshMetricFamily::TcpSentBytes,
                &self.mesh_tcp_sent_bytes_counter,
                key,
                || TimestampedCounter::new(self.epoch),
                |counter| counter.add_at(bytes, now_nanos),
            );
        }
        if !prometheus_helpers::mesh_metric_disabled_metadata(
            &summary.metadata,
            prometheus_helpers::MeshMetricFamily::TcpReceivedBytes,
        ) {
            let key = prometheus_helpers::mesh_request_key_for_family_from_metadata_cow(
                &summary.metadata,
                &base,
                prometheus_helpers::MeshMetricFamily::TcpReceivedBytes,
            );
            // Istio Telemetry defines TCP_RECEIVED_BYTES as request bytes.
            // StreamTransactionSummary.bytes_sent is client->backend.
            let bytes = summary.bytes_sent;
            self.update_mesh_series(
                prometheus_helpers::MeshMetricFamily::TcpReceivedBytes,
                &self.mesh_tcp_received_bytes_counter,
                key,
                || TimestampedCounter::new(self.epoch),
                |counter| counter.add_at(bytes, now_nanos),
            );
        }
    }

    pub fn record_ws_session(&self, ctx: &WsDisconnectContext) {
        let layouts = self.duration_bucket_layouts.load();
        self.record_ws_session_with_layouts(ctx, &layouts);
    }

    fn record_ws_session_with_layouts(
        &self,
        ctx: &WsDisconnectContext,
        layouts: &DurationBucketLayouts,
    ) {
        let proxy_id: Arc<str> = Arc::from(ctx.proxy_id.as_str());
        let session_key = WsSessionKey {
            proxy_id: Arc::clone(&proxy_id),
            result: if ctx.error_class.is_some() {
                "error"
            } else {
                "success"
            },
            direction: direction_label(ctx.direction),
            io_side: ws_io_side_label(ctx.io_side),
            error_class: ctx
                .error_class
                .as_ref()
                .map(ErrorClass::as_str)
                .unwrap_or("none"),
            termination_reason: websocket_termination_reason_label(ctx),
        };
        let epoch = self.epoch;
        self.observe_duration(
            &self.ws_session_duration_buckets,
            &session_key,
            || session_key.clone(),
            DurationLayoutKind::Session,
            &layouts.session,
            ctx.duration_ms.max(0.0),
        );
        Self::update_series(
            &self.ws_session_counter,
            session_key,
            || TimestampedCounter::new(epoch),
            |counter| counter.increment(epoch),
        );

        for (direction, bytes, frames) in [
            (
                "client_to_backend",
                ctx.bytes_client_to_backend,
                ctx.frames_client_to_backend,
            ),
            (
                "backend_to_client",
                ctx.bytes_backend_to_client,
                ctx.frames_backend_to_client,
            ),
        ] {
            let key = WsTrafficKey {
                proxy_id: Arc::clone(&proxy_id),
                direction,
            };
            Self::update_series(
                &self.ws_bytes_counter,
                key.clone(),
                || TimestampedCounter::new(epoch),
                |counter| counter.add(bytes, epoch),
            );
            Self::update_series(
                &self.ws_frames_counter,
                key,
                || TimestampedCounter::new(epoch),
                |counter| counter.add(frames, epoch),
            );
        }

        self.maybe_invalidate_cache();
    }

    /// Record one rejection/drop/connection-close produced by any built-in
    /// rate-limiter plugin.
    pub fn record_rate_limit_exceeded(&self) {
        self.rate_limit_exceeded.fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    /// Record one TCP connection refused by `tcp_connection_throttle` on
    /// `proxy_id`. The key is allocated only for a proxy's first refusal.
    pub fn record_tcp_connection_throttle_rejection(&self, proxy_id: &str) {
        let recorded = match self.tcp_connection_throttle_rejections.get(proxy_id) {
            Some(existing) => {
                existing.increment(self.epoch);
                true
            }
            None => false,
        };
        // The shared read guard above is released before the insert below
        // takes the shard write lock.
        if !recorded {
            self.tcp_connection_throttle_rejections
                .entry(Arc::from(proxy_id))
                .or_insert_with(|| TimestampedCounter::new(self.epoch))
                .increment(self.epoch);
        }
        self.maybe_invalidate_cache();
    }

    /// Current `tcp_connection_throttle` refusal count for `proxy_id` (0 when
    /// none was recorded or the series was evicted as stale).
    pub fn tcp_connection_throttle_rejections_for_proxy(&self, proxy_id: &str) -> u64 {
        self.tcp_connection_throttle_rejections
            .get(proxy_id)
            .map_or(0, |counter| counter.value.load(Ordering::Relaxed))
    }

    /// Record one rate-limit decision taken on the per-process fallback budget
    /// because the centralized store could not be consulted.
    ///
    /// Counts admissions, quota refusals, and capacity refusals alike: the
    /// alertable fact is that enforcement was degraded for this decision, not
    /// which way it went.
    pub fn record_rate_limit_local_fallback_decision(&self) {
        self.rate_limit_fallback_decisions
            .fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    /// Record one request refused (or WebSocket session closed) because
    /// centralized rate-limit enforcement was unavailable under
    /// `redis_failure_policy: fail_closed`.
    pub fn record_rate_limit_enforcement_unavailable(&self) {
        self.rate_limit_unavailable_denials
            .fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    pub(crate) fn adjust_oauth2_introspection_cache_retention(
        &self,
        class: &'static str,
        entries_delta: i64,
        bytes_delta: i64,
    ) {
        let Some(class_idx) = oauth2_introspection_cache_class_index(class) else {
            return;
        };
        adjust_nonnegative_metric(
            &self.oauth2_introspection_cache_entries[class_idx],
            entries_delta,
        );
        adjust_nonnegative_metric(
            &self.oauth2_introspection_cache_retained_bytes[class_idx],
            bytes_delta,
        );
        self.maybe_invalidate_cache();
    }

    pub(crate) fn record_oauth2_introspection_cache_admission_skip(
        &self,
        class: &'static str,
        reason: &'static str,
    ) {
        let Some(class_idx) = oauth2_introspection_cache_class_index(class) else {
            return;
        };
        let Some(reason_idx) = oauth2_introspection_cache_admission_reason_index(reason) else {
            return;
        };
        self.oauth2_introspection_cache_admission_skips[class_idx][reason_idx]
            .fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    pub(crate) fn record_oauth2_introspection_cache_eviction(
        &self,
        class: &'static str,
        reason: &'static str,
    ) {
        let Some(class_idx) = oauth2_introspection_cache_class_index(class) else {
            return;
        };
        let Some(reason_idx) = oauth2_introspection_cache_eviction_reason_index(reason) else {
            return;
        };
        self.oauth2_introspection_cache_evictions[class_idx][reason_idx]
            .fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    pub(crate) fn record_oauth2_introspection_cache_cleanup_work(&self) {
        self.oauth2_introspection_cache_cleanup_work
            .fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    /// Record one `response_caching` lookup outcome by its `X-Cache-Status`
    /// value (`HIT`, `MISS`, `BYPASS`, `REVALIDATED`, `PREDICTED-BYPASS`).
    /// Any other value is ignored, so the exported label set stays fixed.
    pub fn record_response_cache_lookup(&self, status: &str) {
        let Some(index) = response_cache_lookup_status_index(status) else {
            return;
        };
        self.response_cache_lookups[index].fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    /// Record one WebSocket session closed by a `ws_message_size_limiting`
    /// ceiling, by the direction of the rejected input.
    pub fn record_ws_message_size_limit_rejection(
        &self,
        direction: super::WebSocketFrameDirection,
    ) {
        self.ws_message_size_limit_rejections[ws_message_size_limit_direction_index(direction)]
            .fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    /// Current `ferrum_ws_message_size_limit_rejected_total` value for one
    /// direction (test-crate reader).
    pub fn ws_message_size_limit_rejections_total(
        &self,
        direction: super::WebSocketFrameDirection,
    ) -> u64 {
        self.ws_message_size_limit_rejections[ws_message_size_limit_direction_index(direction)]
            .load(Ordering::Relaxed)
    }

    /// Record one `adaptive_concurrency` decision for `proxy_id`. Allocates the
    /// series key only the first time a proxy reports that decision.
    pub fn record_adaptive_concurrency_decision(
        &self,
        proxy_id: &str,
        decision: AdaptiveConcurrencyDecision,
    ) {
        let counters = &self.adaptive_concurrency_decisions[decision.index()];
        if let Some(existing) = counters.get(proxy_id) {
            existing.increment(self.epoch);
        } else {
            counters
                .entry(Arc::from(proxy_id))
                .or_insert_with(|| TimestampedCounter::new(self.epoch))
                .increment(self.epoch);
        }
        self.maybe_invalidate_cache();
    }

    /// Current `adaptive_concurrency` decision count for one proxy.
    pub fn adaptive_concurrency_decision_total(
        &self,
        proxy_id: &str,
        decision: AdaptiveConcurrencyDecision,
    ) -> u64 {
        self.adaptive_concurrency_decisions[decision.index()]
            .get(proxy_id)
            .map_or(0, |counter| counter.value.load(Ordering::Relaxed))
    }

    /// Record one admin configuration mutation refused by read-only mode.
    /// Returns the counter value before this increment.
    pub fn record_admin_read_only_rejection(&self) -> u64 {
        let previous = self
            .admin_read_only_rejected_mutations
            .fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
        previous
    }

    #[doc(hidden)]
    pub fn reset_admin_read_only_rejection_metrics_for_test(&self) {
        self.admin_read_only_rejected_mutations
            .store(0, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    /// One mTLS DNS admission fence became retained (issue #7031). State
    /// transitions are rare, so the cached body is invalidated immediately.
    pub fn record_mtls_dns_admission_fence_retained(&self) {
        self.mtls_dns_admission_fences_retained
            .fetch_add(1, Ordering::Relaxed);
        self.render_cache.store(Arc::new(None));
    }

    /// One retained mTLS DNS admission fence was cleared (saturating).
    pub fn record_mtls_dns_admission_fence_cleared(&self) {
        let _ = self.mtls_dns_admission_fences_retained.try_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |current| Some(current.saturating_sub(1)),
        );
        self.render_cache.store(Arc::new(None));
    }

    /// Current retained mTLS DNS admission fence count.
    pub fn mtls_dns_admission_fences_retained(&self) -> u64 {
        self.mtls_dns_admission_fences_retained
            .load(Ordering::Relaxed)
    }

    pub fn admin_read_only_rejected_mutations_total(&self) -> u64 {
        self.admin_read_only_rejected_mutations
            .load(Ordering::Relaxed)
    }

    /// Process-wide `request_mirror` lifecycle counters. Labels are never used:
    /// outcomes are fixed aggregate tallies with no URLs, header names, plugin
    /// IDs, or attacker-controlled dimensions.
    pub fn record_request_mirror_dispatched(&self) {
        self.request_mirror_dispatched
            .fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    pub fn record_request_mirror_completed(&self) {
        self.request_mirror_completed
            .fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    pub fn record_request_mirror_request_timeout(&self) {
        self.request_mirror_request_timeouts
            .fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    pub fn record_request_mirror_request_failure(&self) {
        self.request_mirror_request_failures
            .fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    pub fn record_request_mirror_drain_timeout(&self) {
        self.request_mirror_drain_timeouts
            .fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    pub fn record_request_mirror_drain_failure(&self) {
        self.request_mirror_drain_failures
            .fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    pub fn record_request_mirror_drain_truncation(&self) {
        self.request_mirror_drain_truncations
            .fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    pub fn record_request_mirror_cancellation(&self) {
        self.request_mirror_cancellations
            .fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    pub fn record_request_mirror_concurrency_drop(&self) {
        self.request_mirror_concurrency_drops
            .fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    pub fn record_request_mirror_budget_drop(&self) {
        self.request_mirror_budget_drops
            .fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    /// Process-wide service-discovery admission / cursor counters. Labels are
    /// never used: outcomes are fixed aggregate tallies with no upstream names,
    /// URLs, indexes, or raw rejection strings as dimensions.
    pub fn record_service_discovery_provider_normalization_rejected(&self) {
        self.service_discovery_provider_normalization_rejected
            .fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    pub fn record_service_discovery_shared_admission_rejected(&self) {
        self.service_discovery_shared_admission_rejected
            .fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    pub fn record_service_discovery_cursor_rollback(&self) {
        self.service_discovery_cursor_rollback
            .fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    pub fn record_service_discovery_cursor_advance(&self) {
        self.service_discovery_cursor_advance
            .fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    pub fn record_service_discovery_response_oversized(&self) {
        self.service_discovery_response_oversized
            .fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    pub fn record_service_discovery_body_budget_rejected(&self) {
        self.service_discovery_body_budget_rejected
            .fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    pub fn record_service_discovery_malformed_envelope(&self) {
        self.service_discovery_malformed_envelope
            .fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    // Discovery task lifecycle / staleness (issues #3717 / #3721 / #3722).
    // Fixed-cardinality process counters only: namespaced upstream identity is
    // operator-supplied and never becomes a Prometheus label. Per-upstream
    // detail lives on the authenticated `/health` and `/status` surfaces.
    pub fn record_service_discovery_task_panic(&self) {
        self.service_discovery_task_panics
            .fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    pub fn record_service_discovery_task_restart(&self) {
        self.service_discovery_task_restarts
            .fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    pub fn record_service_discovery_stale_expiry(&self) {
        self.service_discovery_stale_expiries
            .fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    pub fn record_service_discovery_stale_withdrawal(&self) {
        self.service_discovery_stale_withdrawals
            .fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    pub fn record_service_discovery_stale_recovery(&self) {
        self.service_discovery_stale_recoveries
            .fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    pub fn record_service_discovery_tasks_kept(&self, count: u64) {
        if count == 0 {
            return;
        }
        self.service_discovery_tasks_kept
            .fetch_add(count, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    pub fn record_service_discovery_tasks_started(&self, count: u64) {
        if count == 0 {
            return;
        }
        self.service_discovery_tasks_started
            .fetch_add(count, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    pub fn record_service_discovery_tasks_replaced(&self, count: u64) {
        if count == 0 {
            return;
        }
        self.service_discovery_tasks_replaced
            .fetch_add(count, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    pub fn record_service_discovery_tasks_stopped(&self, count: u64) {
        if count == 0 {
            return;
        }
        self.service_discovery_tasks_stopped
            .fetch_add(count, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    pub fn service_discovery_task_panics_total(&self) -> u64 {
        self.service_discovery_task_panics.load(Ordering::Relaxed)
    }

    pub fn service_discovery_task_restarts_total(&self) -> u64 {
        self.service_discovery_task_restarts.load(Ordering::Relaxed)
    }

    pub fn service_discovery_stale_expiries_total(&self) -> u64 {
        self.service_discovery_stale_expiries
            .load(Ordering::Relaxed)
    }

    pub fn service_discovery_stale_withdrawals_total(&self) -> u64 {
        self.service_discovery_stale_withdrawals
            .load(Ordering::Relaxed)
    }

    pub fn service_discovery_stale_recoveries_total(&self) -> u64 {
        self.service_discovery_stale_recoveries
            .load(Ordering::Relaxed)
    }

    // Test-crate observation seams for issue #3719 / #3718 / #3720 counters.
    pub fn service_discovery_provider_normalization_rejected_total(&self) -> u64 {
        self.service_discovery_provider_normalization_rejected
            .load(Ordering::Relaxed)
    }

    pub fn service_discovery_shared_admission_rejected_total(&self) -> u64 {
        self.service_discovery_shared_admission_rejected
            .load(Ordering::Relaxed)
    }

    pub fn service_discovery_cursor_rollback_total(&self) -> u64 {
        self.service_discovery_cursor_rollback
            .load(Ordering::Relaxed)
    }

    pub fn service_discovery_cursor_advance_total(&self) -> u64 {
        self.service_discovery_cursor_advance
            .load(Ordering::Relaxed)
    }

    pub fn service_discovery_response_oversized_total(&self) -> u64 {
        self.service_discovery_response_oversized
            .load(Ordering::Relaxed)
    }

    pub fn service_discovery_malformed_envelope_total(&self) -> u64 {
        self.service_discovery_malformed_envelope
            .load(Ordering::Relaxed)
    }

    pub fn record_ai_federation_circuit_opened(&self) {
        self.ai_federation_circuits_open
            .fetch_add(1, Ordering::Relaxed);
        self.ai_federation_circuits_opened
            .fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    pub fn record_ai_federation_circuit_closed(&self) {
        let _ = self.ai_federation_circuits_open.try_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |current| Some(current.saturating_sub(1)),
        );
        self.ai_federation_circuits_closed
            .fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    pub fn release_ai_federation_open_circuit(&self) {
        let _ = self.ai_federation_circuits_open.try_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |current| Some(current.saturating_sub(1)),
        );
        self.maybe_invalidate_cache();
    }

    /// Per-provider companion of [`Self::record_ai_federation_circuit_opened`].
    /// `provider` is the operator-configured provider name (bounded charset and
    /// length, at most 128 per instance), never a model or request value.
    pub fn record_ai_federation_provider_circuit_opened(&self, provider: &str) {
        let key: Arc<str> = Arc::from(provider);
        *self
            .ai_federation_provider_circuits_open
            .entry(Arc::clone(&key))
            .or_insert(0) += 1;
        self.ai_federation_provider_circuits_opened
            .entry(key)
            .or_insert_with(|| TimestampedCounter::new(self.epoch))
            .increment(self.epoch);
        self.maybe_invalidate_cache();
    }

    /// Per-provider companion of [`Self::record_ai_federation_circuit_closed`].
    pub fn record_ai_federation_provider_circuit_closed(&self, provider: &str) {
        self.decrement_ai_federation_provider_open(provider);
        self.ai_federation_provider_circuits_closed
            .entry(Arc::from(provider))
            .or_insert_with(|| TimestampedCounter::new(self.epoch))
            .increment(self.epoch);
        self.maybe_invalidate_cache();
    }

    /// Per-provider companion of [`Self::release_ai_federation_open_circuit`]
    /// (an open circuit dropped on reload).
    pub fn release_ai_federation_provider_open_circuit(&self, provider: &str) {
        self.decrement_ai_federation_provider_open(provider);
        self.maybe_invalidate_cache();
    }

    fn decrement_ai_federation_provider_open(&self, provider: &str) {
        if let dashmap::mapref::entry::Entry::Occupied(mut entry) = self
            .ai_federation_provider_circuits_open
            .entry(Arc::from(provider))
        {
            *entry.get_mut() -= 1;
            if *entry.get() <= 0 {
                entry.remove();
            }
        }
    }

    pub fn record_ai_federation_half_open_probe(&self) {
        self.ai_federation_circuit_half_open_probes
            .fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    pub fn record_ai_federation_open_skip(&self) {
        self.ai_federation_circuit_open_skips
            .fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    pub fn record_mesh_dns_upstream_id_exhaustion(&self) {
        self.mesh_dns_upstream_id_exhaustions
            .fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    pub fn record_hbone_relay_failure(
        &self,
        proxy_id: &str,
        direction: Direction,
        error_class: ErrorClass,
    ) {
        let key = HboneRelayFailureKey {
            proxy_id: Arc::from(proxy_id),
            direction: direction_label(Some(direction)),
            error_class: error_class.as_str(),
        };
        self.hbone_relay_failure_counter
            .entry(key)
            .or_insert_with(|| TimestampedCounter::new(self.epoch))
            .increment(self.epoch);

        self.maybe_invalidate_cache();
    }

    /// Record one live HBONE tunnel revoked by the admission fence.
    pub fn record_hbone_tunnel_revocation(
        &self,
        proxy_id: &str,
        reason: crate::proxy::hbone_admission_fence::HboneRevocationReason,
    ) {
        let key = HboneTunnelRevocationKey {
            proxy_id: Arc::from(proxy_id),
            reason: reason.as_str(),
        };
        self.hbone_tunnel_revocation_counter
            .entry(key)
            .or_insert_with(|| TimestampedCounter::new(self.epoch))
            .increment(self.epoch);
    }

    /// Record one inner-application-connection pool event inside a fenced
    /// HBONE tunnel (issue #5042 step 2).
    ///
    /// Both labels are compiled-in constants, so this family is bounded at ten
    /// series regardless of traffic, principals, or destinations.
    pub fn record_hbone_inner_pool_event(
        &self,
        protocol: HboneInnerPoolProtocol,
        event: HboneInnerPoolEvent,
    ) {
        let key = HboneInnerPoolEventKey {
            protocol: protocol.as_str(),
            event: event.as_str(),
        };
        let epoch = self.epoch;
        Self::update_series(
            &self.hbone_inner_pool_event_counter,
            key,
            || TimestampedCounter::new(epoch),
            |counter| counter.increment(epoch),
        );

        self.maybe_invalidate_cache();
    }

    /// Record one completed raw-TCP mesh egress relay connection. `transport`
    /// is the static transport label (`"hbone"` / `"mtls"`); `success` is the
    /// relay outcome (no copy failure observed). Both labels are compiled-in
    /// constants, so cardinality stays bounded.
    pub fn record_mesh_tcp_egress_connection(&self, transport: &'static str, success: bool) {
        let key = MeshTcpEgressConnKey {
            transport,
            result: if success { "success" } else { "failure" },
        };
        let epoch = self.epoch;
        Self::update_series(
            &self.mesh_tcp_egress_connection_counter,
            key,
            || TimestampedCounter::new(epoch),
            |counter| counter.increment(epoch),
        );

        self.maybe_invalidate_cache();
    }

    pub fn set_node_agent_metrics(&self, metrics: Arc<NodeAgentMetrics>) {
        self.node_agent_metrics.store(Arc::new(Some(metrics)));
        self.render_cache.store(Arc::new(None));
    }

    /// Register the Kubernetes controller counters so `/metrics` exports the
    /// unlabeled Istio status CAS outcomes. The registry retains the `Arc`, so
    /// handle shutdown does not withdraw the families.
    pub fn set_k8s_controller_metrics(&self, metrics: Arc<ControllerMetrics>) {
        self.k8s_controller_metrics.store(Arc::new(Some(metrics)));
        self.render_cache.store(Arc::new(None));
    }

    /// Register the admin connection limiter so `/metrics` exposes its
    /// gauge/counters. Idempotent: an admin mode that starts both a plaintext
    /// and a TLS listener registers the same shared limiter `Arc` twice.
    pub fn set_admin_conn_metrics(&self, limiter: Arc<crate::admin::AdminConnLimiter>) {
        self.admin_conn_metrics.store(Arc::new(Some(limiter)));
        self.render_cache.store(Arc::new(None));
    }

    /// Register the CP gRPC pre-authentication connection limiter so
    /// `/metrics` exposes its gauge/counters (advisory GHSA-2xqr-7j7p-77qp).
    pub fn set_cp_grpc_conn_metrics(&self, limiter: Arc<crate::util::conn_limit::ConnLimiter>) {
        self.cp_grpc_conn_metrics.store(Arc::new(Some(limiter)));
        self.render_cache.store(Arc::new(None));
    }

    pub fn set_database_delta_poll_metrics(
        &self,
        metrics: Arc<crate::modes::database::DatabaseDeltaPollMetrics>,
    ) {
        self.database_delta_poll_metrics
            .store(Arc::new(Some(metrics)));
        self.render_cache.store(Arc::new(None));
    }

    pub fn invalidate_database_delta_poll_metrics_cache(&self) {
        self.render_cache.store(Arc::new(None));
    }

    pub fn database_delta_poll_metrics_snapshot(
        &self,
    ) -> Option<crate::modes::database::DatabaseDeltaPollMetricsSnapshot> {
        let metrics = self.database_delta_poll_metrics.load_full();
        metrics.as_ref().as_ref().map(|metrics| metrics.snapshot())
    }

    pub fn set_configsync_divergence_metrics(
        &self,
        metrics: Arc<crate::grpc::configsync_lifecycle::ConfigSyncDivergenceMetrics>,
    ) {
        self.configsync_divergence_metrics
            .store(Arc::new(Some(metrics)));
        self.render_cache.store(Arc::new(None));
    }

    pub fn invalidate_configsync_divergence_metrics_cache(&self) {
        self.render_cache.store(Arc::new(None));
    }

    pub fn configsync_divergence_metrics_snapshot(
        &self,
    ) -> Option<crate::grpc::configsync_lifecycle::ConfigSyncDivergenceMetricsSnapshot> {
        let metrics = self.configsync_divergence_metrics.load_full();
        metrics.as_ref().as_ref().map(|metrics| metrics.snapshot())
    }

    /// Publish the freshness of the cached TLS inventory snapshot that backs the
    /// certificate gauges: `Some((collected_at unix seconds, configured max age
    /// seconds))`, or `None` while no snapshot has been collected yet.
    ///
    /// The render cache is invalidated only on an actual change, so repeated
    /// scrapes inside the render TTL keep hitting the cache (issue #2240).
    pub fn set_tls_inventory_freshness(&self, freshness: Option<(i64, u64)>) {
        if **self.tls_inventory_freshness.load() == freshness {
            return;
        }
        self.tls_inventory_freshness.store(Arc::new(freshness));
        self.render_cache.store(Arc::new(None));
    }

    pub fn refresh_tls_certificate_inventory(
        &self,
        inventory: &crate::tls::inventory::TlsInventory,
    ) {
        let mut seen = std::collections::HashSet::new();
        let mut changed = false;

        for entry in &inventory.entries {
            let Some(not_after) = entry.not_after else {
                continue;
            };
            let not_after_ts = not_after.unix_timestamp();
            let not_before_ts = entry
                .not_before
                .map(|not_before| not_before.unix_timestamp())
                .unwrap_or(0);
            let mut surfaces = entry
                .used_by
                .iter()
                .map(|usage| usage.surface.as_str())
                .collect::<std::collections::BTreeSet<_>>();
            if surfaces.is_empty() {
                surfaces.insert("unknown");
            }
            for surface in surfaces {
                let key = TlsCertGaugeKey {
                    cert_id: Arc::from(entry.id.as_str()),
                    surface: Arc::from(surface),
                    source_kind: Arc::from(entry.source.kind.as_str()),
                };
                seen.insert(key.clone());
                match self.tls_cert_gauges.entry(key) {
                    dashmap::mapref::entry::Entry::Occupied(existing) => {
                        changed |= existing.get().update(not_after_ts, not_before_ts);
                    }
                    dashmap::mapref::entry::Entry::Vacant(vacant) => {
                        vacant.insert(TlsCertGaugeValues::new(not_after_ts, not_before_ts));
                        changed = true;
                    }
                }
            }
        }

        let old_len = self.tls_cert_gauges.len();
        self.tls_cert_gauges.retain(|key, _| seen.contains(key));
        changed |= self.tls_cert_gauges.len() != old_len;

        // Revocation material (issue #4505). A separate pass rather than a
        // branch inside the loop above: a CRL or OCSP entry carries no
        // `not_after`, so it never reaches that loop's body, and its label set
        // is the material identity rather than the certificate's serving
        // surfaces.
        let mut seen_revocation = std::collections::HashSet::new();
        for entry in &inventory.entries {
            let Some(next_update) = entry.next_update else {
                continue;
            };
            if !matches!(entry.material_kind.as_str(), "crl" | "ocsp") {
                continue;
            }
            let key = TlsRevocationGaugeKey {
                material_id: Arc::from(entry.id.as_str()),
                kind: Arc::from(entry.material_kind.as_str()),
                source_kind: Arc::from(entry.source.kind.as_str()),
            };
            seen_revocation.insert(key.clone());
            match self.tls_revocation_gauges.entry(key) {
                dashmap::mapref::entry::Entry::Occupied(existing) => {
                    changed |= existing.get().update(next_update.unix_timestamp());
                }
                dashmap::mapref::entry::Entry::Vacant(vacant) => {
                    vacant.insert(TlsRevocationGaugeValues::new(next_update.unix_timestamp()));
                    changed = true;
                }
            }
        }
        let old_revocation_len = self.tls_revocation_gauges.len();
        self.tls_revocation_gauges
            .retain(|key, _| seen_revocation.contains(key));
        changed |= self.tls_revocation_gauges.len() != old_revocation_len;

        if changed {
            self.render_cache.store(Arc::new(None));
        }
    }

    pub fn record_tls_source_refresh(
        &self,
        scheme: &str,
        kind: &str,
        surface: &str,
        outcome: &str,
    ) {
        let key = TlsSourceRefreshKey {
            scheme: Arc::from(scheme),
            kind: Arc::from(kind),
            surface: Arc::from(surface),
            outcome: Arc::from(outcome),
        };
        self.tls_source_refresh_counter
            .entry(key)
            .or_insert_with(|| TimestampedCounter::new(self.epoch))
            .increment(self.epoch);
        self.maybe_invalidate_cache();
    }

    pub fn record_tls_source_fetch_duration(&self, scheme: &str, kind: &str, duration_secs: f64) {
        let key = TlsSourceFetchKey {
            scheme: Arc::from(scheme),
            kind: Arc::from(kind),
        };
        self.tls_source_fetch_duration_buckets
            .entry(key)
            .or_insert_with(|| HistogramBuckets::new_seconds(self.epoch))
            .observe(duration_secs.max(0.0), self.epoch);
        self.maybe_invalidate_cache();
    }

    pub fn record_tls_source_fetch_failure(&self, scheme: &str, kind: &str, reason: &str) {
        let key = TlsSourceFetchFailureKey {
            scheme: Arc::from(scheme),
            kind: Arc::from(kind),
            reason: Arc::from(reason),
        };
        self.tls_source_fetch_failure_counter
            .entry(key)
            .or_insert_with(|| TimestampedCounter::new(self.epoch))
            .increment(self.epoch);
        self.maybe_invalidate_cache();
    }

    pub fn record_tls_cert_rotation(&self, cert_id: &str, reason: &str, outcome: &str) {
        let key = TlsCertRotationKey {
            cert_id: Arc::from(cert_id),
            reason: Arc::from(reason),
            outcome: Arc::from(outcome),
        };
        self.tls_cert_rotation_counter
            .entry(key)
            .or_insert_with(|| TimestampedCounter::new(self.epoch))
            .increment(self.epoch);
        self.maybe_invalidate_cache();
    }

    pub fn set_tls_store_document_bytes(
        &self,
        kind: crate::tls::shared_store::TlsPersistentStoreKind,
        bytes: u64,
    ) {
        self.tls_store_document_bytes[kind.index()].store(bytes, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    pub fn set_tls_store_record_count(
        &self,
        kind: crate::tls::shared_store::TlsPersistentStoreKind,
        count: u64,
    ) {
        self.tls_store_record_count[kind.index()].store(count, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    /// Fixed-cardinality test/operator seam for the current logical record
    /// count gauge of one persistent TLS store.
    pub fn current_tls_store_record_count(
        &self,
        kind: crate::tls::shared_store::TlsPersistentStoreKind,
    ) -> u64 {
        self.tls_store_record_count[kind.index()].load(Ordering::Relaxed)
    }

    pub fn record_tls_store_oversized(
        &self,
        kind: crate::tls::shared_store::TlsPersistentStoreKind,
        direction: crate::tls::shared_store::TlsStoreIoDirection,
    ) {
        self.tls_store_oversized_total[kind.index()][direction as usize]
            .fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    pub fn record_tls_store_admission_rejected(
        &self,
        kind: crate::tls::shared_store::TlsPersistentStoreKind,
        reason: crate::tls::shared_store::TlsStoreAdmissionReason,
    ) {
        self.tls_store_admission_rejected_total[kind.index()][reason as usize]
            .fetch_add(1, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    pub fn record_tls_store_pruned(&self, count: u64) {
        self.tls_store_pruned_total
            .fetch_add(count, Ordering::Relaxed);
        self.maybe_invalidate_cache();
    }

    pub fn record_mesh_outbound_registry_decision(
        &self,
        mesh_namespace: &str,
        host: &str,
        decision: &'static str,
    ) {
        if let Some(hosts) = self.mesh_outbound_registry_decisions.get(mesh_namespace)
            && let Some(counters) = hosts.get(host)
        {
            counters.increment(decision, self.epoch);
            self.maybe_invalidate_cache();
            return;
        }

        let hosts = self
            .mesh_outbound_registry_decisions
            .entry(Arc::from(mesh_namespace))
            .or_default();
        hosts
            .entry(Arc::from(host))
            .or_insert_with(|| MeshOutboundRegistryDecisionCounters::new(self.epoch))
            .increment(decision, self.epoch);

        self.maybe_invalidate_cache();
    }

    /// Record an outbound enforcement decision for stream-family egress
    /// (TCP / TCP+TLS / UDP / UDP+DTLS). Sibling to
    /// [`Self::record_mesh_outbound_registry_decision`] — see the field
    /// doc on `mesh_outbound_registry_stream_decisions` for why this is
    /// a separate counter rather than an extra label on the HTTP one.
    ///
    /// `protocol` must be one of the pre-interned `'static` strings
    /// from [`crate::modes::mesh::outbound_enforcement`] so the metric
    /// label set stays bounded under hostile traffic. Unlike the HTTP
    /// counter, there is no per-host label here — stream rejects drop
    /// the inbound TCP / UDP datagram before SNI / Host material is
    /// observed in a structured way, so the protocol label is the only
    /// dimension that matters for dashboards.
    pub fn record_mesh_outbound_registry_stream_decision(
        &self,
        mesh_namespace: &str,
        protocol: &'static str,
        decision: &'static str,
    ) {
        if let Some(protocols) = self
            .mesh_outbound_registry_stream_decisions
            .get(mesh_namespace)
            && let Some(counters) = protocols.get(protocol)
        {
            counters.increment(decision, self.epoch);
            self.maybe_invalidate_cache();
            return;
        }

        let protocols = self
            .mesh_outbound_registry_stream_decisions
            .entry(Arc::from(mesh_namespace))
            .or_default();
        protocols
            .entry(protocol)
            .or_insert_with(|| MeshOutboundRegistryDecisionCounters::new(self.epoch))
            .increment(decision, self.epoch);

        self.maybe_invalidate_cache();
    }

    pub fn record(&self, summary: &TransactionSummary) {
        let mesh_key = prometheus_helpers::mesh_request_key(summary);
        self.record_with_mesh_key(summary, mesh_key.as_ref());
    }

    pub fn record_with_mesh_key(
        &self,
        summary: &TransactionSummary,
        mesh_key: Option<&MeshRequestKey>,
    ) {
        // Mirror/shadow summaries represent internal backend probes rather
        // than client-facing proxy results. They must not affect the normal
        // request counters/histograms exposed on the gated `/metrics` scrape.
        if summary.mirror {
            return;
        }
        let layouts = self.duration_bucket_layouts.load();
        self.record_with_layouts(summary, mesh_key, &layouts);
    }

    /// `record_with_mesh_key` against an explicit duration-layout snapshot.
    /// `layouts` only seeds the shared-guard fast paths; inserts re-read the
    /// published layout (see `configure_duration_buckets`).
    fn record_with_layouts(
        &self,
        summary: &TransactionSummary,
        mesh_key: Option<&MeshRequestKey>,
        layouts: &DurationBucketLayouts,
    ) {
        if summary.mirror {
            return;
        }
        let epoch = self.epoch;
        // Sample the monotonic clock ONCE for every counter/histogram series
        // touched by this transaction instead of calling `Instant::now()` 6–12
        // times per request.
        let now_nanos = epoch.elapsed().as_nanos() as u64;
        let proxy_key: &str = summary.proxy_id.as_deref().unwrap_or("unknown");

        // The request-duration histogram is recorded for every transaction, so
        // its map key is the shared `proxy_id` for every other per-proxy family
        // below (no per-transaction `Arc<str>` allocation once established).
        let proxy_id = self.observe_proxy_duration_at(
            &self.request_duration_buckets,
            proxy_key,
            DurationLayoutKind::Request,
            &layouts.request,
            summary.latency_total_ms,
            now_nanos,
        );

        // Increment request counter (composite key — no format!() allocation)
        let counter_key = CounterKey {
            proxy_id: Arc::clone(&proxy_id),
            method: method_label(summary.http_method.as_str()),
            status_code: summary.response_status_code,
            grpc_status: grpc_status_label(&summary.metadata),
            error_class: summary.metrics_error_class_label(),
        };
        Self::update_series(
            &self.request_counter,
            counter_key,
            || TimestampedCounter::new(self.epoch),
            |counter| counter.increment_at(now_nanos),
        );

        // Guard against sentinel value (-1.0) used for streaming responses
        // where total backend latency is unknown at log time.
        if summary.latency_backend_total_ms >= 0.0 {
            self.observe_duration_at(
                &self.backend_duration_buckets,
                proxy_key,
                || Arc::clone(&proxy_id),
                DurationLayoutKind::Request,
                &layouts.request,
                summary.latency_backend_total_ms,
                now_nanos,
            );
        }

        // Same sentinel guard for gateway overhead: streamed responses with an
        // unknown backend total emit LATENCY_UNKNOWN_MS rather than inventing
        // overhead from TTFB (issue #2532).
        if summary.latency_gateway_overhead_ms >= 0.0 {
            self.observe_duration_at(
                &self.gateway_overhead_buckets,
                proxy_key,
                || Arc::clone(&proxy_id),
                DurationLayoutKind::Request,
                &layouts.request,
                summary.latency_gateway_overhead_ms,
                now_nanos,
            );
        }

        // Per-proxy HTTP-family body bandwidth. Recorded for mesh and non-mesh
        // traffic alike; the mesh size histograms below are a separate,
        // identity-labelled view of the same bytes.
        self.add_proxy_counter_at(
            &self.request_body_bytes_counter,
            proxy_key,
            &proxy_id,
            summary.bytes_sent,
            now_nanos,
        );
        self.add_proxy_counter_at(
            &self.response_body_bytes_counter,
            proxy_key,
            &proxy_id,
            summary.bytes_received,
            now_nanos,
        );

        if let Some(usage) = summary.ai_usage_export.as_ref()
            && let Some(provider) = ai_provider_label(usage.provider)
        {
            let key = AiUsageKey {
                proxy_id: Arc::clone(&proxy_id),
                provider,
            };
            if let Some(value) = usage.prompt_tokens {
                Self::update_series(
                    &self.ai_prompt_tokens_counter,
                    key.clone(),
                    || TimestampedCounter::new(epoch),
                    |counter| counter.saturating_add(value, epoch),
                );
            }
            if let Some(value) = usage.completion_tokens {
                Self::update_series(
                    &self.ai_completion_tokens_counter,
                    key.clone(),
                    || TimestampedCounter::new(epoch),
                    |counter| counter.saturating_add(value, epoch),
                );
            }
            if let Some(value) = usage.total_tokens {
                Self::update_series(
                    &self.ai_total_tokens_counter,
                    key.clone(),
                    || TimestampedCounter::new(epoch),
                    |counter| counter.saturating_add(value, epoch),
                );
            }
            if let Some(value) = usage.cost.as_ref() {
                Self::update_series(
                    &self.ai_estimated_cost_counter,
                    key,
                    || TimestampedCostCounter::new(epoch),
                    |counter| counter.add(value, epoch),
                );
            }
        }

        if let Some(mesh_key) = mesh_key {
            if !prometheus_helpers::mesh_metric_disabled(
                summary,
                prometheus_helpers::MeshMetricFamily::RequestCount,
            ) {
                let count_key = prometheus_helpers::mesh_request_key_for_family_cow(
                    summary,
                    mesh_key,
                    prometheus_helpers::MeshMetricFamily::RequestCount,
                );
                self.update_mesh_series(
                    prometheus_helpers::MeshMetricFamily::RequestCount,
                    &self.mesh_request_counter,
                    count_key,
                    || TimestampedCounter::new(self.epoch),
                    |counter| counter.increment_at(now_nanos),
                );
            }
            if !prometheus_helpers::mesh_metric_disabled(
                summary,
                prometheus_helpers::MeshMetricFamily::RequestDuration,
            ) {
                let duration_key = prometheus_helpers::mesh_request_key_for_family_cow(
                    summary,
                    mesh_key,
                    prometheus_helpers::MeshMetricFamily::RequestDuration,
                );
                self.observe_mesh_duration_series_at(
                    prometheus_helpers::MeshMetricFamily::RequestDuration,
                    &self.mesh_request_duration_buckets,
                    duration_key,
                    &layouts.request,
                    summary.latency_total_ms,
                    now_nanos,
                );
            }
            if !prometheus_helpers::mesh_metric_disabled(
                summary,
                prometheus_helpers::MeshMetricFamily::RequestSize,
            ) {
                let size_key = prometheus_helpers::mesh_request_key_for_family_cow(
                    summary,
                    mesh_key,
                    prometheus_helpers::MeshMetricFamily::RequestSize,
                );
                let bytes = summary.bytes_sent as f64;
                self.update_mesh_series(
                    prometheus_helpers::MeshMetricFamily::RequestSize,
                    &self.mesh_request_bytes_buckets,
                    size_key,
                    || HistogramBuckets::new_bytes(self.epoch),
                    |buckets| buckets.observe_at(bytes, now_nanos),
                );
            }
            if !prometheus_helpers::mesh_metric_disabled(
                summary,
                prometheus_helpers::MeshMetricFamily::ResponseSize,
            ) {
                // Record observed response bytes even when the body did not
                // complete; deferred logging already finalizes the transferred
                // count. Incomplete streams still contribute authoritative size.
                let size_key = prometheus_helpers::mesh_request_key_for_family_cow(
                    summary,
                    mesh_key,
                    prometheus_helpers::MeshMetricFamily::ResponseSize,
                );
                let bytes = summary.bytes_received as f64;
                self.update_mesh_series(
                    prometheus_helpers::MeshMetricFamily::ResponseSize,
                    &self.mesh_response_bytes_buckets,
                    size_key,
                    || HistogramBuckets::new_bytes(self.epoch),
                    |buckets| buckets.observe_at(bytes, now_nanos),
                );
            }
            if prometheus_helpers::is_mesh_grpc_protocol(mesh_key.request_protocol.as_ref()) {
                if summary.grpc_request_messages > 0
                    && !prometheus_helpers::mesh_metric_disabled(
                        summary,
                        prometheus_helpers::MeshMetricFamily::GrpcRequestMessages,
                    )
                {
                    let key = prometheus_helpers::mesh_request_key_for_family_cow(
                        summary,
                        mesh_key,
                        prometheus_helpers::MeshMetricFamily::GrpcRequestMessages,
                    );
                    let messages = summary.grpc_request_messages;
                    self.update_mesh_series(
                        prometheus_helpers::MeshMetricFamily::GrpcRequestMessages,
                        &self.mesh_grpc_request_messages_counter,
                        key,
                        || TimestampedCounter::new(self.epoch),
                        |counter| counter.add_at(messages, now_nanos),
                    );
                }
                if summary.grpc_response_messages > 0
                    && !prometheus_helpers::mesh_metric_disabled(
                        summary,
                        prometheus_helpers::MeshMetricFamily::GrpcResponseMessages,
                    )
                {
                    let key = prometheus_helpers::mesh_request_key_for_family_cow(
                        summary,
                        mesh_key,
                        prometheus_helpers::MeshMetricFamily::GrpcResponseMessages,
                    );
                    let messages = summary.grpc_response_messages;
                    self.update_mesh_series(
                        prometheus_helpers::MeshMetricFamily::GrpcResponseMessages,
                        &self.mesh_grpc_response_messages_counter,
                        key,
                        || TimestampedCounter::new(self.epoch),
                        |counter| counter.add_at(messages, now_nanos),
                    );
                }
            }
        }

        // Increment the client-disconnect counter whenever the summary flags
        // the client as having aborted before receiving the full response.
        // `ClientDisconnectKey` documents which paths set that flag and why a
        // backend-side reset keeps it false, so this series stays a downstream
        // abort signal rather than a generic body-failure counter.
        if summary.client_disconnected {
            let key = ClientDisconnectKey { proxy_id };
            Self::update_series(
                &self.client_disconnect_counter,
                key,
                || TimestampedCounter::new(self.epoch),
                |counter| counter.increment_at(now_nanos),
            );
        }

        self.maybe_invalidate_cache();
    }

    /// Lower the per-family mesh series budget for focused cardinality tests.
    /// Clamps into the same nonzero bounded range as production config.
    #[doc(hidden)]
    pub fn set_mesh_series_budget_per_family_for_test(&self, budget: usize) {
        self.mesh_series_budget_per_family.store(
            budget.clamp(
                MIN_MESH_SERIES_BUDGET_PER_FAMILY,
                MAX_MESH_SERIES_BUDGET_PER_FAMILY,
            ),
            Ordering::Release,
        );
    }

    /// Current per-family mesh series budget (exact admission ceiling).
    #[doc(hidden)]
    pub fn mesh_series_budget_per_family_for_test(&self) -> usize {
        self.mesh_series_budget_per_family.load(Ordering::Acquire)
    }

    /// Live render-cache TTL in seconds (process-wide tunable).
    #[doc(hidden)]
    pub fn render_cache_ttl_secs_for_test(&self) -> u64 {
        self.render_cache_ttl_secs.load(Ordering::Relaxed)
    }

    /// Live stale-entry TTL in seconds (process-wide tunable).
    #[doc(hidden)]
    pub fn stale_entry_ttl_secs_for_test(&self) -> u64 {
        self.stale_entry_ttl_nanos.load(Ordering::Relaxed) / 1_000_000_000
    }

    /// Live cache-invalidation minimum age in milliseconds.
    #[doc(hidden)]
    pub fn cache_invalidation_min_age_ms_for_test(&self) -> u64 {
        self.cache_invalidation_min_age_nanos
            .load(Ordering::Relaxed)
            / 1_000_000
    }

    /// Live admitted series for one mesh family (exact reservation count).
    #[doc(hidden)]
    pub fn mesh_series_live_for_test(&self, family: &str) -> Option<usize> {
        prometheus_helpers::MeshMetricFamily::from_config_name(family).map(|family| {
            self.mesh_series_budgets[family.index()]
                .live
                .load(Ordering::Acquire)
        })
    }

    /// Overflow drops for one mesh family.
    #[doc(hidden)]
    pub fn mesh_series_overflow_for_test(&self, family: &str) -> Option<u64> {
        prometheus_helpers::MeshMetricFamily::from_config_name(family).map(|family| {
            self.mesh_series_budgets[family.index()]
                .overflow_total
                .load(Ordering::Relaxed)
        })
    }

    fn try_reserve_mesh_series(&self, family: prometheus_helpers::MeshMetricFamily) -> bool {
        let limit = self.mesh_series_budget_per_family.load(Ordering::Acquire);
        self.mesh_series_budgets[family.index()]
            .live
            .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < limit).then_some(count + 1)
            })
            .is_ok()
    }

    fn release_mesh_series(&self, family: prometheus_helpers::MeshMetricFamily) {
        // Removal and admission use the same DashMap shard lock, so a zero
        // count would indicate an invariant violation. Refuse to wrap the
        // live count to `usize::MAX` even under that defensive case.
        let _ = self.mesh_series_budgets[family.index()].live.try_update(
            Ordering::AcqRel,
            Ordering::Acquire,
            |count| count.checked_sub(1),
        );
    }

    fn record_mesh_series_overflow(&self, family: prometheus_helpers::MeshMetricFamily) {
        self.mesh_series_budgets[family.index()]
            .overflow_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Admit or update one mesh family series under the exact live-series budget.
    ///
    /// Existing keys always update. A vacant key reserves one slot atomically
    /// before insert; when the budget is exhausted the update is dropped and
    /// the fixed-cardinality overflow counter increments.
    fn update_mesh_series<V, R>(
        &self,
        family: prometheus_helpers::MeshMetricFamily,
        map: &DashMap<MeshRequestKey, V>,
        key: std::borrow::Cow<'_, MeshRequestKey>,
        create: impl FnOnce() -> V,
        update: impl FnOnce(&V) -> R,
    ) -> Option<R> {
        use dashmap::mapref::entry::Entry;
        // Established series update under a shared read guard so concurrent
        // recorders of one hot series do not serialize on the shard write
        // lock. Borrowing `&MeshRequestKey` avoids cloning its 14 `Arc<str>`
        // labels on every warm hit. Only a miss takes the exclusive `entry()`
        // path, which re-checks occupancy before reserving budget.
        if let Some(existing) = map.get(key.as_ref()) {
            return Some(update(existing.value()));
        }
        match map.entry(key.into_owned()) {
            Entry::Occupied(entry) => Some(update(entry.get())),
            Entry::Vacant(entry) => {
                if !self.try_reserve_mesh_series(family) {
                    self.record_mesh_series_overflow(family);
                    return None;
                }
                let value = create();
                let result = update(&value);
                entry.insert(value);
                Some(result)
            }
        }
    }

    /// The duration layout published right now (not a recorder's capture).
    ///
    /// Read under an entry's shard write lock by every insert/replace path, so
    /// a recorder that captured a since-retired layout can never write it back.
    fn current_duration_layout(&self, kind: DurationLayoutKind) -> Arc<[f64]> {
        Arc::clone(self.duration_bucket_layouts.load().layout(kind))
    }

    /// Mesh duration-histogram variant of [`Self::update_mesh_series`] that
    /// also enforces the published request bucket layout.
    ///
    /// `captured` (the recorder's snapshot) only qualifies the shared-guard
    /// fast path. Under the entry write lock the CURRENT layout decides: a
    /// retained key whose histogram predates it is reset in place (keeping its
    /// reserved budget slot), and a current-layout histogram is never replaced
    /// by a stale capture.
    fn observe_mesh_duration_series_at(
        &self,
        family: prometheus_helpers::MeshMetricFamily,
        map: &DashMap<MeshRequestKey, HistogramBuckets>,
        key: std::borrow::Cow<'_, MeshRequestKey>,
        captured: &Arc<[f64]>,
        value: f64,
        now_nanos: u64,
    ) {
        use dashmap::mapref::entry::Entry;
        if let Some(existing) = map.get(key.as_ref())
            && Arc::ptr_eq(&existing.boundaries, captured)
        {
            existing.observe_at(value, now_nanos);
            return;
        }
        match map.entry(key.into_owned()) {
            Entry::Occupied(mut entry) => {
                let current = self.current_duration_layout(DurationLayoutKind::Request);
                if !Arc::ptr_eq(&entry.get().boundaries, &current) {
                    let _superseded =
                        entry.insert(HistogramBuckets::with_layout(current, self.epoch));
                }
                entry.get().observe_at(value, now_nanos);
            }
            Entry::Vacant(entry) => {
                if !self.try_reserve_mesh_series(family) {
                    self.record_mesh_series_overflow(family);
                    return;
                }
                let current = self.current_duration_layout(DurationLayoutKind::Request);
                let histogram = HistogramBuckets::with_layout(current, self.epoch);
                histogram.observe_at(value, now_nanos);
                entry.insert(histogram);
            }
        }
    }

    /// Update one non-mesh series: shared read guard for an established key,
    /// exclusive `entry()` only to insert a missing one.
    ///
    /// The read guard is held across `update`, so stale eviction (`retain`
    /// takes the shard write lock) cannot remove the entry mid-update, while
    /// concurrent recorders of the same series proceed in parallel on the
    /// value's atomics.
    fn update_series<K, V, R>(
        map: &DashMap<K, V>,
        key: K,
        create: impl FnOnce() -> V,
        update: impl FnOnce(&V) -> R,
    ) -> R
    where
        K: Eq + std::hash::Hash,
    {
        if let Some(existing) = map.get(&key) {
            return update(existing.value());
        }
        let entry = map.entry(key).or_insert_with(create);
        update(entry.value())
    }

    /// Observe `value` on a duration histogram keyed by `lookup`.
    ///
    /// `captured` (the recorder's layout snapshot) only qualifies the
    /// shared-read-guard fast path. Every insert or replacement happens under
    /// the entry's shard write lock against the CURRENTLY published `kind`
    /// layout: a series carrying a superseded layout is reset to the current
    /// one, and a recorder whose capture predates a reload can neither
    /// resurrect the retired layout nor replace a current-layout series.
    fn observe_duration<K, Q>(
        &self,
        map: &DashMap<K, HistogramBuckets>,
        lookup: &Q,
        owned_key: impl FnOnce() -> K,
        kind: DurationLayoutKind,
        captured: &Arc<[f64]>,
        value: f64,
    ) where
        K: Eq + std::hash::Hash + std::borrow::Borrow<Q>,
        Q: Eq + std::hash::Hash + ?Sized,
    {
        self.observe_duration_at(
            map,
            lookup,
            owned_key,
            kind,
            captured,
            value,
            self.epoch.elapsed().as_nanos() as u64,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn observe_duration_at<K, Q>(
        &self,
        map: &DashMap<K, HistogramBuckets>,
        lookup: &Q,
        owned_key: impl FnOnce() -> K,
        kind: DurationLayoutKind,
        captured: &Arc<[f64]>,
        value: f64,
        now_nanos: u64,
    ) where
        K: Eq + std::hash::Hash + std::borrow::Borrow<Q>,
        Q: Eq + std::hash::Hash + ?Sized,
    {
        use dashmap::mapref::entry::Entry;
        if let Some(existing) = map.get(lookup)
            && Arc::ptr_eq(&existing.boundaries, captured)
        {
            existing.observe_at(value, now_nanos);
            return;
        }
        match map.entry(owned_key()) {
            Entry::Occupied(mut entry) => {
                let current = self.current_duration_layout(kind);
                if !Arc::ptr_eq(&entry.get().boundaries, &current) {
                    let _superseded =
                        entry.insert(HistogramBuckets::with_layout(current, self.epoch));
                }
                entry.get().observe_at(value, now_nanos);
            }
            Entry::Vacant(entry) => {
                let histogram =
                    HistogramBuckets::with_layout(self.current_duration_layout(kind), self.epoch);
                histogram.observe_at(value, now_nanos);
                entry.insert(histogram);
            }
        }
    }

    /// Observe a per-proxy duration and return that map's `proxy_id` key.
    ///
    /// A per-proxy duration histogram exists for every recorded transaction,
    /// so its key doubles as the shared `Arc<str>` for the caller's remaining
    /// per-proxy families: the established-series path clones a refcount
    /// instead of allocating a fresh `Arc<str>` per transaction.
    fn observe_proxy_duration(
        &self,
        map: &DashMap<Arc<str>, HistogramBuckets>,
        proxy_key: &str,
        kind: DurationLayoutKind,
        captured: &Arc<[f64]>,
        value: f64,
    ) -> Arc<str> {
        self.observe_proxy_duration_at(
            map,
            proxy_key,
            kind,
            captured,
            value,
            self.epoch.elapsed().as_nanos() as u64,
        )
    }

    fn observe_proxy_duration_at(
        &self,
        map: &DashMap<Arc<str>, HistogramBuckets>,
        proxy_key: &str,
        kind: DurationLayoutKind,
        captured: &Arc<[f64]>,
        value: f64,
        now_nanos: u64,
    ) -> Arc<str> {
        let proxy_id = match map.get(proxy_key) {
            Some(existing) => {
                let proxy_id = Arc::clone(existing.key());
                if Arc::ptr_eq(&existing.boundaries, captured) {
                    existing.observe_at(value, now_nanos);
                    return proxy_id;
                }
                proxy_id
            }
            None => Arc::from(proxy_key),
        };
        self.observe_duration_at(
            map,
            proxy_key,
            || Arc::clone(&proxy_id),
            kind,
            captured,
            value,
            now_nanos,
        );
        proxy_id
    }

    /// Add `value` to a per-proxy counter, allocating the key only on a miss.
    fn add_proxy_counter_at(
        &self,
        map: &DashMap<Arc<str>, TimestampedCounter>,
        proxy_key: &str,
        proxy_id: &Arc<str>,
        value: u64,
        now_nanos: u64,
    ) {
        if let Some(existing) = map.get(proxy_key) {
            existing.add_at(value, now_nanos);
            return;
        }
        map.entry(Arc::clone(proxy_id))
            .or_insert_with(|| TimestampedCounter::new(self.epoch))
            .add_at(value, now_nanos);
    }

    /// Invalidate the render cache only if it's older than the configured
    /// minimum age. Under extreme load this avoids an Arc allocation on
    /// every single request — the TTL in render() is the real freshness
    /// guarantee, this just ensures it gets rebuilt promptly at low RPS.
    fn maybe_invalidate_cache(&self) {
        let min_age_nanos = self
            .cache_invalidation_min_age_nanos
            .load(Ordering::Relaxed);
        let cached = self.render_cache.load();
        let Some((generated_at, _)) = &**cached else {
            return; // Already invalid: avoid another Arc allocation + atomic store.
        };
        let age_nanos = generated_at.elapsed().as_nanos() as u64;
        if age_nanos < min_age_nanos {
            return; // Cache is young enough, skip invalidation
        }
        self.render_cache.store(Arc::new(None));
    }

    /// Evict entries that haven't been updated within `ttl_nanos`.
    /// Returns the number of entries evicted across all maps.
    pub fn evict_stale(&self, ttl_nanos: u64) -> usize {
        let mut evicted = 0;

        self.request_counter.retain(|_, v| {
            let keep = v.nanos_since_update(self.epoch) < ttl_nanos;
            if !keep {
                evicted += 1;
            }
            keep
        });

        self.request_duration_buckets.retain(|_, v| {
            let keep = v.nanos_since_update(self.epoch) < ttl_nanos;
            if !keep {
                evicted += 1;
            }
            keep
        });

        self.backend_duration_buckets.retain(|_, v| {
            let keep = v.nanos_since_update(self.epoch) < ttl_nanos;
            if !keep {
                evicted += 1;
            }
            keep
        });

        self.gateway_overhead_buckets.retain(|_, v| {
            let keep = v.nanos_since_update(self.epoch) < ttl_nanos;
            if !keep {
                evicted += 1;
            }
            keep
        });

        for counters in [
            &self.request_body_bytes_counter,
            &self.response_body_bytes_counter,
            &self.tcp_connection_throttle_rejections,
        ]
        .into_iter()
        .chain(self.adaptive_concurrency_decisions.iter())
        {
            counters.retain(|_, value| {
                let keep = value.nanos_since_update(self.epoch) < ttl_nanos;
                if !keep {
                    evicted += 1;
                }
                keep
            });
        }

        for counters in [
            &self.ai_prompt_tokens_counter,
            &self.ai_completion_tokens_counter,
            &self.ai_total_tokens_counter,
        ] {
            counters.retain(|_, value| {
                let keep = value.nanos_since_update(self.epoch) < ttl_nanos;
                if !keep {
                    evicted += 1;
                }
                keep
            });
        }
        self.ai_estimated_cost_counter.retain(|_, value| {
            let keep = value.nanos_since_update(self.epoch) < ttl_nanos;
            if !keep {
                evicted += 1;
            }
            keep
        });

        self.mesh_request_counter.retain(|_, v| {
            let keep = v.nanos_since_update(self.epoch) < ttl_nanos;
            if !keep {
                self.release_mesh_series(prometheus_helpers::MeshMetricFamily::RequestCount);
                evicted += 1;
            }
            keep
        });

        self.mesh_request_duration_buckets.retain(|_, v| {
            let keep = v.nanos_since_update(self.epoch) < ttl_nanos;
            if !keep {
                self.release_mesh_series(prometheus_helpers::MeshMetricFamily::RequestDuration);
                evicted += 1;
            }
            keep
        });

        self.mesh_request_bytes_buckets.retain(|_, v| {
            let keep = v.nanos_since_update(self.epoch) < ttl_nanos;
            if !keep {
                self.release_mesh_series(prometheus_helpers::MeshMetricFamily::RequestSize);
                evicted += 1;
            }
            keep
        });
        self.mesh_response_bytes_buckets.retain(|_, v| {
            let keep = v.nanos_since_update(self.epoch) < ttl_nanos;
            if !keep {
                self.release_mesh_series(prometheus_helpers::MeshMetricFamily::ResponseSize);
                evicted += 1;
            }
            keep
        });

        for (family, map) in [
            (
                prometheus_helpers::MeshMetricFamily::TcpOpenedConnections,
                &self.mesh_tcp_opened_counter,
            ),
            (
                prometheus_helpers::MeshMetricFamily::TcpClosedConnections,
                &self.mesh_tcp_closed_counter,
            ),
            (
                prometheus_helpers::MeshMetricFamily::TcpSentBytes,
                &self.mesh_tcp_sent_bytes_counter,
            ),
            (
                prometheus_helpers::MeshMetricFamily::TcpReceivedBytes,
                &self.mesh_tcp_received_bytes_counter,
            ),
            (
                prometheus_helpers::MeshMetricFamily::GrpcRequestMessages,
                &self.mesh_grpc_request_messages_counter,
            ),
            (
                prometheus_helpers::MeshMetricFamily::GrpcResponseMessages,
                &self.mesh_grpc_response_messages_counter,
            ),
        ] {
            map.retain(|_, v| {
                let keep = v.nanos_since_update(self.epoch) < ttl_nanos;
                if !keep {
                    self.release_mesh_series(family);
                    evicted += 1;
                }
                keep
            });
        }

        self.stream_connection_counter.retain(|_, v| {
            let keep = v.nanos_since_update(self.epoch) < ttl_nanos;
            if !keep {
                evicted += 1;
            }
            keep
        });

        self.stream_duration_buckets.retain(|_, v| {
            let keep = v.nanos_since_update(self.epoch) < ttl_nanos;
            if !keep {
                evicted += 1;
            }
            keep
        });

        self.ws_session_counter.retain(|_, v| {
            let keep = v.nanos_since_update(self.epoch) < ttl_nanos;
            if !keep {
                evicted += 1;
            }
            keep
        });

        self.ws_session_duration_buckets.retain(|_, v| {
            let keep = v.nanos_since_update(self.epoch) < ttl_nanos;
            if !keep {
                evicted += 1;
            }
            keep
        });

        self.ws_bytes_counter.retain(|_, v| {
            let keep = v.nanos_since_update(self.epoch) < ttl_nanos;
            if !keep {
                evicted += 1;
            }
            keep
        });

        self.ws_frames_counter.retain(|_, v| {
            let keep = v.nanos_since_update(self.epoch) < ttl_nanos;
            if !keep {
                evicted += 1;
            }
            keep
        });

        self.client_disconnect_counter.retain(|_, v| {
            let keep = v.nanos_since_update(self.epoch) < ttl_nanos;
            if !keep {
                evicted += 1;
            }
            keep
        });

        self.stream_disconnect_counter.retain(|_, v| {
            let keep = v.nanos_since_update(self.epoch) < ttl_nanos;
            if !keep {
                evicted += 1;
            }
            keep
        });

        self.hbone_relay_failure_counter.retain(|_, v| {
            let keep = v.nanos_since_update(self.epoch) < ttl_nanos;
            if !keep {
                evicted += 1;
            }
            keep
        });

        self.ai_federation_provider_circuits_opened.retain(|_, v| {
            let keep = v.nanos_since_update(self.epoch) < ttl_nanos;
            if !keep {
                evicted += 1;
            }
            keep
        });

        self.ai_federation_provider_circuits_closed.retain(|_, v| {
            let keep = v.nanos_since_update(self.epoch) < ttl_nanos;
            if !keep {
                evicted += 1;
            }
            keep
        });

        self.hbone_tunnel_revocation_counter.retain(|_, v| {
            let keep = v.nanos_since_update(self.epoch) < ttl_nanos;
            if !keep {
                evicted += 1;
            }
            keep
        });

        self.hbone_inner_pool_event_counter.retain(|_, v| {
            let keep = v.nanos_since_update(self.epoch) < ttl_nanos;
            if !keep {
                evicted += 1;
            }
            keep
        });

        self.mesh_tcp_egress_connection_counter.retain(|_, v| {
            let keep = v.nanos_since_update(self.epoch) < ttl_nanos;
            if !keep {
                evicted += 1;
            }
            keep
        });

        self.mesh_outbound_registry_decisions.retain(|_, hosts| {
            hosts.retain(|_, counters| {
                let keep = counters.admit.nanos_since_update(self.epoch) < ttl_nanos
                    || counters.deny.nanos_since_update(self.epoch) < ttl_nanos;
                if !keep {
                    evicted += 1;
                }
                keep
            });
            let keep = !hosts.is_empty();
            if !keep {
                evicted += 1;
            }
            keep
        });

        self.mesh_outbound_registry_stream_decisions
            .retain(|_, protocols| {
                protocols.retain(|_, counters| {
                    let keep = counters.admit.nanos_since_update(self.epoch) < ttl_nanos
                        || counters.deny.nanos_since_update(self.epoch) < ttl_nanos;
                    if !keep {
                        evicted += 1;
                    }
                    keep
                });
                let keep = !protocols.is_empty();
                if !keep {
                    evicted += 1;
                }
                keep
            });

        self.tls_source_refresh_counter.retain(|_, v| {
            let keep = v.nanos_since_update(self.epoch) < ttl_nanos;
            if !keep {
                evicted += 1;
            }
            keep
        });

        self.tls_source_fetch_duration_buckets.retain(|_, v| {
            let keep = v.nanos_since_update(self.epoch) < ttl_nanos;
            if !keep {
                evicted += 1;
            }
            keep
        });

        self.tls_source_fetch_failure_counter.retain(|_, v| {
            let keep = v.nanos_since_update(self.epoch) < ttl_nanos;
            if !keep {
                evicted += 1;
            }
            keep
        });

        self.tls_cert_rotation_counter.retain(|_, v| {
            let keep = v.nanos_since_update(self.epoch) < ttl_nanos;
            if !keep {
                evicted += 1;
            }
            keep
        });

        if evicted > 0 {
            // Invalidate render cache after eviction
            self.render_cache.store(Arc::new(None));
        }

        evicted
    }

    /// Render metrics in Prometheus exposition format.
    /// Returns a cached result if the cache is still fresh (within render_cache_ttl_secs).
    /// Also runs lazy stale-entry eviction on each cache miss to bound memory growth.
    ///
    /// Mesh observability and NodeWaypoint ADR process-static families are
    /// appended **after** the cache lookup so a scrape always observes the
    /// latest samples. Those producers live outside this registry and do not
    /// invalidate `render_cache`; folding them into the cached body made live
    /// before/after probes within `render_cache_ttl_secs` miss counter movement
    /// (issue #3334 / PR #3388 live gate for NodeWaypoint; the multicluster
    /// poller partition live gate for mesh federation / remote discovery).
    ///
    /// The mesh block additionally carries wall-clock freshness gauges
    /// (`ferrum_mesh_federation_bundle_age_seconds`,
    /// `ferrum_mesh_remote_discovery_endpoint_age_seconds`). Nothing increments
    /// when time simply passes, so no invalidation hook could keep those honest
    /// inside a memoized body — a cached age is wrong by however long the cache
    /// has been held. Rendering them live is the only correct option.
    ///
    /// Families read from other modules' process-wide state (service
    /// discovery, compression, admin audit, UDP amplification, gateway trust,
    /// the connection limiters, the node agent) are appended live for the same
    /// reason: their producers cannot invalidate `render_cache` (issue #7145).
    ///
    /// Cache rebuilds are single-flight (see `cacheable_body`): a
    /// published body is never replaced by one rendered from older counter
    /// reads, so successive scrapes of the cached families are monotonic.
    pub fn render(&self) -> String {
        let body = self.cacheable_body();
        // One copy of the shared cached body, with headroom for the live
        // families appended below so they do not force a second full-body
        // reallocation.
        let mut output = String::with_capacity(body.len() + RENDER_LIVE_TAIL_RESERVE_BYTES);
        output.push_str(&body);
        drop(body);
        self.append_mesh_observability_prometheus(&mut output);
        self.append_node_waypoint_observability_prometheus(&mut output);
        self.append_grpc_stream_auth_prometheus(&mut output);
        self.append_udp_placement_migration_prometheus(&mut output);
        self.append_destination_active_request_prometheus(&mut output);
        self.append_dp_config_freshness_prometheus(&mut output);
        self.append_cp_dp_trust_reload_prometheus(&mut output);
        self.append_frontend_client_trust_prometheus(&mut output);
        self.append_gateway_trust_retirement_prometheus(&mut output);
        self.append_gateway_listener_status_prometheus(&mut output);
        self.append_frontend_tls_withdrawn_listeners_prometheus(&mut output);
        self.append_k8s_controller_prometheus(&mut output);
        self.append_external_process_prometheus(&mut output);
        output
    }

    /// The cached body when it is still within `render_cache_ttl_seconds`.
    fn fresh_cached_body(&self, ttl_secs: u64) -> Option<Arc<str>> {
        let cached = self.render_cache.load();
        match &**cached {
            Some((generated_at, body)) if generated_at.elapsed().as_secs() < ttl_secs => {
                Some(Arc::clone(body))
            }
            _ => None,
        }
    }

    /// Return the memoized registry-owned body, rebuilding it on a miss.
    ///
    /// Hits are lock-free. A miss takes the scrape-only `render_rebuild_lock`
    /// and re-checks the cache, so concurrent misses (for example an HA
    /// Prometheus pair) coalesce onto one rebuild + eviction sweep. Because
    /// rebuild and publication are serialized, each published body was read
    /// from counters no older than the previous publication's: a slower
    /// renderer can no longer overwrite a newer snapshot and make a cached
    /// counter go backwards (which `rate()`/`increase()` would read as a
    /// reset). The generation timestamp is taken before rendering, so the TTL
    /// never extends past what the body's counter reads justify.
    fn cacheable_body(&self) -> Arc<str> {
        let ttl_secs = self.render_cache_ttl_secs.load(Ordering::Relaxed);
        if let Some(body) = self.fresh_cached_body(ttl_secs) {
            return body;
        }
        let _rebuild = self.lock_render_rebuild();
        if let Some(body) = self.fresh_cached_body(ttl_secs) {
            return body;
        }
        let started_at = Instant::now();
        // Lazy eviction: piggyback on cache-miss (at most once per render_cache_ttl_secs)
        let stale_ttl = self.stale_entry_ttl_nanos.load(Ordering::Relaxed);
        self.evict_stale(stale_ttl);
        let body: Arc<str> = Arc::from(self.render_cacheable_body());
        self.render_cache
            .store(Arc::new(Some((started_at, Arc::clone(&body)))));
        body
    }

    /// Append the bounded DP configuration-freshness families from live state.
    ///
    /// Kept off the render cache (issue #3726): every one of these series comes
    /// from process-static atomics and from the passage of time — snapshot age,
    /// the stale/blocked bits, and counters that no registry producer can
    /// invalidate the cache for. A memoized body would report an age and an
    /// admission state that are wrong by however long the cache has been held,
    /// which is exactly the window an operator is watching during an outage.
    fn append_dp_config_freshness_prometheus(&self, output: &mut String) {
        let ns_label = self
            .namespace_label
            .read()
            .map(|label| label.clone())
            .unwrap_or_default();
        render_dp_config_freshness_prometheus(
            output,
            &ns_label,
            crate::dp_config_freshness::snapshot().as_ref(),
        );
    }

    /// Append the bounded CP/DP trust-reload families from live state.
    ///
    /// Kept off the render cache for the same reason as the DP families
    /// (issue #3813): the last-acceptance age, the degraded/stale bits, and
    /// the stalled-worker gauge come from process-static atomics and the
    /// passage of time, so a memoized body would report a stale-trust state
    /// that is wrong by however long the cache has been held — exactly the
    /// window an operator is watching during a failed rotation.
    fn append_cp_dp_trust_reload_prometheus(&self, output: &mut String) {
        let ns_label = self
            .namespace_label
            .read()
            .map(|label| label.clone())
            .unwrap_or_default();
        render_cp_dp_trust_reload_prometheus(
            output,
            &ns_label,
            crate::grpc::cp_trust_health::snapshot().as_ref(),
        );
    }

    /// Append the bounded frontend client-CA / CRL trust families (issue #3857).
    ///
    /// Kept off the render cache for the same reason as the CP/DP trust
    /// families: the generation gauge and the retirement counters are the state
    /// an operator watches DURING a revocation rollout, and a memoized body
    /// would report a pre-withdrawal generation for up to the cache TTL —
    /// exactly the window in which "did the CRL take effect?" is the question.
    /// Emits nothing when no listener scope has accepted client-trust material.
    fn append_frontend_client_trust_prometheus(&self, output: &mut String) {
        let ns_label = self
            .namespace_label
            .read()
            .map(|label| label.clone())
            .unwrap_or_default();
        crate::tls::client_trust::render_prometheus(output, &ns_label);
    }

    /// Append the bounded gateway-trust live-retirement families (issue #3859).
    ///
    /// Kept off the render cache for the same reason as the families above: the
    /// accepted generation and the retirement counters are the CURRENT
    /// withdrawal state, and a memoized body would keep reporting a gateway as
    /// still serving the outgoing trust generation for the whole cache window —
    /// exactly the moment an operator is watching after revoking a root.
    fn append_gateway_trust_retirement_prometheus(&self, output: &mut String) {
        let ns_label = self
            .namespace_label
            .read()
            .map(|label| label.clone())
            .unwrap_or_default();
        render_gateway_trust_retirement_prometheus(
            output,
            &ns_label,
            &crate::proxy::mesh_trust_registry::metrics_snapshot(),
        );
    }

    /// Append the bounded dynamic Gateway API listener realization families.
    ///
    /// Kept off the render cache (issue #3810) for the same reason as DP
    /// configuration freshness: these gauges are the CURRENT bind state, and a
    /// memoized body would keep reporting a listener as failed for up to the
    /// cache TTL after a retry bound it — exactly the window an operator is
    /// watching. Emits nothing outside the modes that bind dynamic Gateway
    /// listeners.
    fn append_gateway_listener_status_prometheus(&self, output: &mut String) {
        let ns_label = self
            .namespace_label
            .read()
            .map(|label| label.clone())
            .unwrap_or_default();
        crate::proxy::gateway_listener_status::render_prometheus(
            output,
            &ns_label,
            crate::proxy::gateway_listener_status::global().map(|status| &**status),
        );
    }

    /// Append the data plane's withdrawn Gateway listener gauge (issue #8061)
    /// from live state. Kept off the render cache: a retry that restores a
    /// listener must show on the next scrape, and the process-static atomics
    /// it reads cannot invalidate the cache.
    fn append_frontend_tls_withdrawn_listeners_prometheus(&self, output: &mut String) {
        let ns_label = self
            .namespace_label
            .read()
            .map(|label| label.clone())
            .unwrap_or_default();
        crate::grpc::frontend_tls_retry::render_withdrawn_listeners_prometheus(
            output,
            &ns_label,
            crate::grpc::frontend_tls_retry::withdrawn_listener_gauge().snapshot(),
        );
    }

    /// Append unlabeled Istio status CAS counters from the live controller
    /// `Arc`. Kept off the render cache so conflict/retry outcomes are visible
    /// on the next scrape even though the atomics live outside this registry.
    fn append_k8s_controller_prometheus(&self, output: &mut String) {
        let metrics = self.k8s_controller_metrics.load_full();
        let Some(metrics) = metrics.as_ref() else {
            return;
        };
        let snapshot = metrics.snapshot();
        output.push_str(
            "# HELP ferrum_k8s_controller_errors_total Kubernetes translation skips and hard translation failures observed during reconcile.\n",
        );
        output.push_str("# TYPE ferrum_k8s_controller_errors_total counter\n");
        render_process_counter(
            output,
            "ferrum_k8s_controller_errors_total",
            snapshot.errors,
            "",
        );
        output.push_str(
            "# HELP ferrum_k8s_controller_translations_abandoned_total Kubernetes reconciles that published nothing because translating the snapshot reached its pass limit or did not finish; the last published configuration stays in place.\n",
        );
        output.push_str("# TYPE ferrum_k8s_controller_translations_abandoned_total counter\n");
        render_process_counter(
            output,
            "ferrum_k8s_controller_translations_abandoned_total",
            snapshot.translations_abandoned,
            "",
        );
        output.push_str(
            "# HELP ferrum_k8s_controller_full_syncs_total Periodic Kubernetes controller full-sync reconcile passes.\n",
        );
        output.push_str("# TYPE ferrum_k8s_controller_full_syncs_total counter\n");
        render_process_counter(
            output,
            "ferrum_k8s_controller_full_syncs_total",
            snapshot.full_syncs,
            "",
        );
        output.push_str(
            "# HELP ferrum_k8s_controller_last_reconcile_duration_milliseconds Wall-clock duration of the most recently completed Kubernetes controller reconcile, in milliseconds.\n",
        );
        output
            .push_str("# TYPE ferrum_k8s_controller_last_reconcile_duration_milliseconds gauge\n");
        render_process_gauge(
            output,
            "ferrum_k8s_controller_last_reconcile_duration_milliseconds",
            i64::try_from(snapshot.last_reconcile_duration_ms).unwrap_or(i64::MAX),
            "",
        );
        output.push_str(
            "# HELP ferrum_k8s_controller_last_route_status_publish_latency_milliseconds Milliseconds from the route object's Kubernetes creationTimestamp to a successful Ferrum parent-status patch. Zero until the first successful publication.\n",
        );
        output.push_str(
            "# TYPE ferrum_k8s_controller_last_route_status_publish_latency_milliseconds gauge\n",
        );
        render_process_gauge(
            output,
            "ferrum_k8s_controller_last_route_status_publish_latency_milliseconds",
            i64::try_from(snapshot.last_route_status_publish_latency_ms).unwrap_or(i64::MAX),
            "",
        );
        output.push_str(
            "# HELP ferrum_k8s_controller_reconciliations_total Kubernetes controller reconcile passes started, including periodic full-syncs and watch-driven reconciles.\n",
        );
        output.push_str("# TYPE ferrum_k8s_controller_reconciliations_total counter\n");
        render_process_counter(
            output,
            "ferrum_k8s_controller_reconciliations_total",
            snapshot.reconciliations,
            "",
        );
        output.push_str(
            "# HELP ferrum_k8s_controller_route_status_publications_total Successful Gateway API route parent-status patches (HTTPRoute, GRPCRoute, TCPRoute, TLSRoute, UDPRoute).\n",
        );
        output.push_str("# TYPE ferrum_k8s_controller_route_status_publications_total counter\n");
        render_process_counter(
            output,
            "ferrum_k8s_controller_route_status_publications_total",
            snapshot.route_status_publications,
            "",
        );
        output.push_str(
            "# HELP ferrum_k8s_controller_config_publications_total Kubernetes reconciles that committed a changed gateway configuration snapshot.\n",
        );
        output.push_str("# TYPE ferrum_k8s_controller_config_publications_total counter\n");
        render_process_counter(
            output,
            "ferrum_k8s_controller_config_publications_total",
            snapshot.config_publications,
            "",
        );
        output.push_str(
            "# HELP ferrum_k8s_controller_watch_deletes_total Kubernetes watch Delete events observed across every watched scope.\n",
        );
        output.push_str("# TYPE ferrum_k8s_controller_watch_deletes_total counter\n");
        render_process_counter(
            output,
            "ferrum_k8s_controller_watch_deletes_total",
            snapshot.watch_deletes,
            "",
        );
        output.push_str(
            "# HELP ferrum_k8s_controller_watch_idle_relists_total Watch-scope reflector rebuilds triggered because a scope delivered no event for the configured idle window, or because a replacement generation never finished its initial list.\n",
        );
        output.push_str("# TYPE ferrum_k8s_controller_watch_idle_relists_total counter\n");
        render_process_counter(
            output,
            "ferrum_k8s_controller_watch_idle_relists_total",
            snapshot.watch_idle_relists,
            "",
        );
        output.push_str(
            "# HELP ferrum_k8s_controller_watch_evidence_refresh_relists_total Watch-scope reflector rebuilds started by a demand-driven revision-evidence refresh; the scope's live watch keeps delivering while the replacement lists.\n",
        );
        output.push_str(
            "# TYPE ferrum_k8s_controller_watch_evidence_refresh_relists_total counter\n",
        );
        render_process_counter(
            output,
            "ferrum_k8s_controller_watch_evidence_refresh_relists_total",
            snapshot.watch_evidence_refresh_relists,
            "",
        );
        output.push_str(
            "# HELP ferrum_k8s_controller_watch_errors_total Kubernetes watch stream errors observed across every watched scope, including refused initial lists and failed watch starts.\n",
        );
        output.push_str("# TYPE ferrum_k8s_controller_watch_errors_total counter\n");
        render_process_counter(
            output,
            "ferrum_k8s_controller_watch_errors_total",
            snapshot.watch_errors,
            "",
        );
        output.push_str(
            "# HELP ferrum_k8s_controller_watch_relist_missed_deletes_total Objects an authoritative Kubernetes relist found missing from the watch scope's previous store: withdrawals no Delete event delivered.\n",
        );
        output.push_str("# TYPE ferrum_k8s_controller_watch_relist_missed_deletes_total counter\n");
        render_process_counter(
            output,
            "ferrum_k8s_controller_watch_relist_missed_deletes_total",
            snapshot.watch_relist_missed_deletes,
            "",
        );
        output.push_str(
            "# HELP ferrum_k8s_controller_watch_relist_missed_adds_total Objects an authoritative Kubernetes relist found that the watch scope's previous store never held: creations no Apply event delivered.\n",
        );
        output.push_str("# TYPE ferrum_k8s_controller_watch_relist_missed_adds_total counter\n");
        render_process_counter(
            output,
            "ferrum_k8s_controller_watch_relist_missed_adds_total",
            snapshot.watch_relist_missed_adds,
            "",
        );
        output.push_str(
            "# HELP ferrum_k8s_controller_istio_status_conflicts_total Istio status JSON Merge Patch 409 conflicts observed while applying Ferrum-owned conditions.\n",
        );
        output.push_str("# TYPE ferrum_k8s_controller_istio_status_conflicts_total counter\n");
        render_process_counter(
            output,
            "ferrum_k8s_controller_istio_status_conflicts_total",
            snapshot.istio_status_conflicts,
            "",
        );
        output.push_str(
            "# HELP ferrum_k8s_controller_istio_status_missing_uid_total Istio status writes refused because the planned watch-snapshot UID was missing.\n",
        );
        output.push_str("# TYPE ferrum_k8s_controller_istio_status_missing_uid_total counter\n");
        render_process_counter(
            output,
            "ferrum_k8s_controller_istio_status_missing_uid_total",
            snapshot.istio_status_missing_uid,
            "",
        );
        output.push_str(
            "# HELP ferrum_k8s_controller_istio_status_not_found_total Istio status writes aborted because the status read or write returned HTTP 404.\n",
        );
        output.push_str("# TYPE ferrum_k8s_controller_istio_status_not_found_total counter\n");
        render_process_counter(
            output,
            "ferrum_k8s_controller_istio_status_not_found_total",
            snapshot.istio_status_not_found,
            "",
        );
        output.push_str(
            "# HELP ferrum_k8s_controller_istio_status_recreated_total Istio status writes aborted because the live UID no longer matched the planned object.\n",
        );
        output.push_str("# TYPE ferrum_k8s_controller_istio_status_recreated_total counter\n");
        render_process_counter(
            output,
            "ferrum_k8s_controller_istio_status_recreated_total",
            snapshot.istio_status_recreated,
            "",
        );
        output.push_str(
            "# HELP ferrum_k8s_controller_istio_status_retries_total Istio status writes that succeeded after at least one resourceVersion conflict retry.\n",
        );
        output.push_str("# TYPE ferrum_k8s_controller_istio_status_retries_total counter\n");
        render_process_counter(
            output,
            "ferrum_k8s_controller_istio_status_retries_total",
            snapshot.istio_status_retries,
            "",
        );
        output.push_str(
            "# HELP ferrum_k8s_controller_istio_status_retry_exhausted_total Istio status writes that exhausted the bounded conflict retry budget without an unversioned fallback.\n",
        );
        output
            .push_str("# TYPE ferrum_k8s_controller_istio_status_retry_exhausted_total counter\n");
        render_process_counter(
            output,
            "ferrum_k8s_controller_istio_status_retry_exhausted_total",
            snapshot.istio_status_retry_exhausted,
            "",
        );
        output.push_str(
            "# HELP ferrum_k8s_controller_istio_status_unsupported_total Istio status writes aborted because the API server does not serve the Istio resource or its status subresource.\n",
        );
        output.push_str("# TYPE ferrum_k8s_controller_istio_status_unsupported_total counter\n");
        render_process_counter(
            output,
            "ferrum_k8s_controller_istio_status_unsupported_total",
            snapshot.istio_status_unsupported,
            "",
        );
        output.push_str(
            "# HELP ferrum_k8s_controller_status_batch_timeouts_total Kubernetes status patch batches abandoned by the reconciler's defensive outer timeout after the batch failed to bound itself.\n",
        );
        output.push_str("# TYPE ferrum_k8s_controller_status_batch_timeouts_total counter\n");
        render_process_counter(
            output,
            "ferrum_k8s_controller_status_batch_timeouts_total",
            snapshot.status_batch_timeouts,
            "",
        );
        output.push_str(
            "# HELP ferrum_k8s_controller_status_request_timeouts_total Kubernetes status reads and writes abandoned because they exceeded their wall-clock budget on the serialized reconcile loop.\n",
        );
        output.push_str("# TYPE ferrum_k8s_controller_status_request_timeouts_total counter\n");
        render_process_counter(
            output,
            "ferrum_k8s_controller_status_request_timeouts_total",
            snapshot.status_request_timeouts,
            "",
        );
    }

    /// Append the process-static mesh observability families from live state.
    ///
    /// Kept off the render cache so `/metrics` scrapes see federation and
    /// remote-discovery counter increments immediately, and so the cached-bundle
    /// age gauges report the age at scrape time rather than at cache-fill time.
    fn append_mesh_observability_prometheus(&self, output: &mut String) {
        let ns_label = self
            .namespace_label
            .read()
            .map(|l| l.clone())
            .unwrap_or_default();
        let gateway_ns_label = gateway_namespace_label(&ns_label);
        prometheus_helpers::render_mesh_observability_metrics_with_gateway_namespace(
            output,
            &gateway_ns_label,
        );
    }

    /// Append NodeWaypoint ADR series from the live process-static atomics.
    ///
    /// Kept off the render cache so `/metrics` scrapes see increments immediately.
    fn append_node_waypoint_observability_prometheus(&self, output: &mut String) {
        let ns_label = self
            .namespace_label
            .read()
            .map(|l| l.clone())
            .unwrap_or_default();
        let gateway_ns_label = gateway_namespace_label(&ns_label);
        crate::modes::mesh::node_waypoint_observability::render_prometheus(
            output,
            &gateway_ns_label,
        );
        // Issue #3235: CUSTOM external-authorization outcomes. Rendered here,
        // outside the render cache, for the same reason as the series above —
        // the counters are process-static and a fail-closed spike must be
        // visible on the next scrape. Labels are a closed outcome enum plus the
        // gateway namespace; never provider, policy, route, host, or principal.
        crate::plugins::mesh::ext_authz::render_prometheus(output, &gateway_ns_label);
        // Issue #4533: rewritten kubelet application-probe outcomes. Same
        // reasoning — process-static counters whose failure spike must be
        // visible on the next scrape. Labels are the pod's own fixed
        // container/probe pairs plus a bounded outcome.
        crate::modes::mesh::app_probe::render_prometheus(output, &gateway_ns_label);
        // Stream routes this mesh data plane opens no listener for. Labels are
        // a closed reason set plus the gateway namespace; the routes are named
        // in the log and, for a failed bind, on `/overload`.
        crate::modes::mesh::stream_listener_scope::render_prometheus(output, &gateway_ns_label);
        // Live HBONE tunnel revocations: rendered outside the render cache so
        // an in-flight scrape cannot publish a stale count behind the 5 s TTL
        // right after an admission-fence revocation.
        if !self.hbone_tunnel_revocation_counter.is_empty() {
            output.push_str(
                "# HELP ferrum_mesh_hbone_tunnel_revocations_total Live HBONE tunnels revoked by the admission fence because the current policy generation, peer credential, or enforced revocation list would no longer admit their CONNECT, or would no longer let it carry later application operations, or because the tunnel reached its authenticated-stream maximum lifetime.\n",
            );
            output.push_str("# TYPE ferrum_mesh_hbone_tunnel_revocations_total counter\n");
            for entry in self.hbone_tunnel_revocation_counter.iter() {
                let key = entry.key();
                let count = entry.value().value.load(Ordering::Relaxed);
                let proxy_id = escape_label_value(&key.proxy_id);
                let _ = writeln!(
                    output,
                    "ferrum_mesh_hbone_tunnel_revocations_total{{proxy_id=\"{}\",reason=\"{}\"{}}} {}",
                    proxy_id, key.reason, ns_label, count
                );
            }
        }
        // Issue #7501: ServiceWaypoint L7 termination tunnels and refusals.
        // Process-static, closed-cardinality; labelled with the gateway
        // `namespace` like `ferrum_mesh_hbone_tunnel_revocations_total`.
        crate::proxy::service_waypoint_l7_proxy::render_prometheus(output, &ns_label);
    }

    fn append_grpc_stream_auth_prometheus(&self, output: &mut String) {
        let ns_label = self
            .namespace_label
            .read()
            .map(|label| label.clone())
            .unwrap_or_default();
        let gateway_ns_label = gateway_namespace_label(&ns_label);
        crate::grpc::auth::render_stream_auth_metrics(output, &gateway_ns_label);
    }

    /// Append the bounded Ambient UDP placement migration state outside the
    /// render cache so phase/outstanding changes are visible immediately.
    fn append_udp_placement_migration_prometheus(&self, output: &mut String) {
        let ns_label = self
            .namespace_label
            .read()
            .map(|label| label.clone())
            .unwrap_or_default();
        let gateway_ns_label = gateway_namespace_label(&ns_label);
        crate::proxy::udp_placement_migration::render_prometheus(output, &gateway_ns_label);
    }

    /// Append the fixed-cardinality DestinationRule `http2MaxRequests`
    /// active-request breaker totals outside the render cache, so a shed or a
    /// released permit is visible on the next scrape.
    fn append_destination_active_request_prometheus(&self, output: &mut String) {
        let ns_label = self
            .namespace_label
            .read()
            .map(|label| label.clone())
            .unwrap_or_default();
        let gateway_ns_label = gateway_namespace_label(&ns_label);
        crate::backend_active_request_limit::render_prometheus(output, &gateway_ns_label);
    }

    /// Append the families whose producers live outside this registry and
    /// never invalidate `render_cache` (issue #7145): service-discovery task
    /// health (including the wall-clock last-success age), compression codec
    /// admission, the admin audit pipeline and its availability gauges, UDP
    /// response amplification, gateway trust bundles, the admin and CP gRPC
    /// connection limiters, and the node agent. Cached, they would stay frozen
    /// for up to `render_cache_ttl_seconds` on a node where nothing else
    /// invalidates the cache, so every scrape renders them from live state.
    fn append_external_process_prometheus(&self, output: &mut String) {
        let ns_label = self
            .namespace_label
            .read()
            .map(|label| label.clone())
            .unwrap_or_default();
        // Service-discovery task lifecycle / staleness gauges (issues #3717 /
        // #3721 / #3722). Aggregated across every configured upstream — the
        // namespaced upstream identity stays off `/metrics` entirely and is
        // exposed only on the authenticated `/health` and `/status` surfaces.
        let discovery_health = crate::service_discovery::health::aggregate();
        for (name, help, value) in [
            (
                "ferrum_service_discovery_tasks",
                "Service-discovery tasks currently supervised.",
                discovery_health.tasks as i64,
            ),
            (
                "ferrum_service_discovery_tasks_running",
                "Service-discovery tasks whose retained health state is starting or running; a recorded lifecycle state, not a live poller-handle census.",
                discovery_health.running as i64,
            ),
            (
                "ferrum_service_discovery_tasks_restarting",
                "Service-discovery tasks whose retained health state is restarting after an unexpected poller exit; the state persists through backoff and respawn until a snapshot is published.",
                discovery_health.restarting as i64,
            ),
            (
                "ferrum_service_discovery_tasks_crash_looping",
                "Service-discovery tasks whose retained health state is crash-looping after repeated unexpected exits without an intervening published snapshot; the state persists through respawn until a snapshot is published.",
                discovery_health.crash_looping as i64,
            ),
            (
                "ferrum_service_discovery_tasks_stale",
                "Service-discovery tasks whose staleness anchor (last published snapshot, or task start before any) has reached the effective staleness bound (configured window floored at three poll intervals).",
                discovery_health.stale as i64,
            ),
            (
                "ferrum_service_discovery_tasks_withdrawn",
                "Service-discovery tasks whose discovered targets are currently withdrawn by the staleness policy.",
                discovery_health.withdrawn as i64,
            ),
            (
                "ferrum_service_discovery_tasks_readiness_failing",
                "Stale service-discovery tasks failing readiness by policy or because withdrawal publication is still retrying.",
                discovery_health.readiness_failing as i64,
            ),
            (
                "ferrum_service_discovery_tasks_never_succeeded",
                "Service-discovery tasks that have never published an admitted snapshot.",
                discovery_health.never_succeeded as i64,
            ),
            (
                "ferrum_service_discovery_last_success_age_seconds_max",
                "Maximum age in seconds of the staleness anchor across service-discovery tasks (task start when no snapshot has ever been published).",
                discovery_health.max_anchor_age_seconds as i64,
            ),
        ] {
            let _ = writeln!(output, "# HELP {name} {help}");
            let _ = writeln!(output, "# TYPE {name} gauge");
            render_process_gauge(output, name, value, &ns_label);
        }

        // Compression codec admission / worker outcomes (process-wide).
        let compression_codec = crate::plugins::compression::compression_codec_metrics();
        for (name, help, value) in [
            (
                "ferrum_compression_codec_admitted_total",
                "Compression codec jobs admitted to the bounded spawn_blocking pool.",
                compression_codec.admitted,
            ),
            (
                "ferrum_compression_codec_saturated_total",
                "Compression codec admission refusals when the bounded pool is saturated.",
                compression_codec.saturated,
            ),
            (
                "ferrum_compression_codec_join_failures_total",
                "Compression codec spawn_blocking tasks that failed to join.",
                compression_codec.join_failures,
            ),
            (
                "ferrum_compression_codec_worker_failures_total",
                "Compression codec worker errors (encode/decode failures inside spawn_blocking).",
                compression_codec.worker_failures,
            ),
            (
                "ferrum_compression_response_buffer_admitted_total",
                "Response-compression buffer admissions granted (bounds bodies collected for compression).",
                compression_codec.response_buffer_admitted,
            ),
            (
                "ferrum_compression_response_buffer_saturated_total",
                "Response-compression buffer admission refusals; the response streams identity (or 406) instead.",
                compression_codec.response_buffer_saturated,
            ),
        ] {
            let _ = writeln!(output, "# HELP {name} {help}");
            let _ = writeln!(output, "# TYPE {name} counter");
            render_process_counter(output, name, value, &ns_label);
        }

        // Admin audit delivery pipeline (issue #2421). Process-wide counters
        // and bounded-backlog gauges so an operator can reconcile committed
        // mutations against durable audit rows. Values only — no actor subject,
        // token, diff, resource id, or spool path ever reaches the exposition,
        // and the single `reason` label comes from a closed `&'static str` set.
        let audit_pipeline = crate::admin::audit::pipeline_metrics_snapshot();
        for (name, help, value) in [
            (
                "ferrum_admin_audit_events_accepted_total",
                "Admin audit events accepted from a committed admin mutation.",
                audit_pipeline.accepted_total,
            ),
            (
                "ferrum_admin_audit_intents_prepared_total",
                "Pre-mutation admin audit intents made durable (fsynced) before the configuration mutation was invoked.",
                audit_pipeline.prepared_total,
            ),
            (
                "ferrum_admin_audit_events_finalized_total",
                "Admin audit intents durably finalized with the mutation's known outcome.",
                audit_pipeline.finalized_total,
            ),
            (
                "ferrum_admin_audit_unknown_outcome_total",
                "Prepared admin audit records whose trustworthy outcome observer was lost to process exit or request cancellation.",
                audit_pipeline.unknown_outcome_total,
            ),
            (
                "ferrum_admin_audit_events_enqueued_total",
                "Admin audit events admitted to the bounded in-memory delivery queue.",
                audit_pipeline.enqueued_total,
            ),
            (
                "ferrum_admin_audit_events_delivered_total",
                "Admin audit events accepted by the configured database backend.",
                audit_pipeline.delivered_total,
            ),
            (
                "ferrum_admin_audit_events_replayed_total",
                "Durable admin audit records re-read from the spool for delivery (restart, queue overflow, or an expired shutdown drain).",
                audit_pipeline.replayed_total,
            ),
            (
                "ferrum_admin_audit_delivery_retries_total",
                "Bounded-backoff retries scheduled after a transient admin audit delivery failure.",
                audit_pipeline.retries_total,
            ),
            (
                "ferrum_admin_audit_delivery_failures_total",
                "Admin audit delivery attempts that returned an error from the database backend.",
                audit_pipeline.delivery_failures_total,
            ),
            (
                "ferrum_admin_audit_events_retained_total",
                "Admin audit events that exhausted the delivery-attempt budget and were retained for operator remediation.",
                audit_pipeline.retained_total,
            ),
            (
                "ferrum_admin_audit_corrupt_records_total",
                "Durable admin audit records quarantined as corrupt (bad version, unparseable, oversized, or id mismatch).",
                audit_pipeline.corrupt_records_total,
            ),
            (
                "ferrum_admin_audit_destination_mismatch_total",
                "Durable admin audit records quarantined because they target a different database or namespace destination.",
                audit_pipeline.destination_mismatch_total,
            ),
            (
                "ferrum_admin_audit_truncated_diffs_total",
                "Admin audit events whose diff was replaced by a redacted marker because it exceeded the durable record ceiling.",
                audit_pipeline.truncated_diffs_total,
            ),
            (
                "ferrum_admin_audit_fail_closed_rejections_total",
                "Admin mutations refused up front because the audit pipeline is unavailable under the fail_closed policy.",
                audit_pipeline.fail_closed_rejections_total,
            ),
            (
                "ferrum_admin_audit_fail_open_unaudited_mutations_total",
                "Admin mutations allowed to proceed without durable pre-mutation audit evidence under the fail_open policy.",
                audit_pipeline.fail_open_unaudited_mutations_total,
            ),
        ] {
            let _ = writeln!(output, "# HELP {name} {help}");
            let _ = writeln!(output, "# TYPE {name} counter");
            render_process_counter(output, name, value, &ns_label);
        }
        output.push_str(
            "# HELP ferrum_admin_audit_events_dropped_total Admin audit events lost without a durable record, by reason.\n",
        );
        output.push_str("# TYPE ferrum_admin_audit_events_dropped_total counter\n");
        // Emit every reason bucket even at zero so dashboards can pin them.
        for (reason, value) in [
            (
                "durable_handoff_failed",
                audit_pipeline.dropped_durable_handoff_failed_total,
            ),
            (
                "no_durable_spool",
                audit_pipeline.dropped_no_durable_spool_total,
            ),
            (
                "retained_capacity",
                audit_pipeline.dropped_retained_capacity_total,
            ),
        ] {
            let _ = writeln!(
                output,
                "ferrum_admin_audit_events_dropped_total{{reason=\"{reason}\"{ns_label}}} {value}"
            );
        }
        let audit_status = crate::admin::audit::pipeline_status();
        for (name, help, value) in [
            (
                "ferrum_admin_audit_queue_depth",
                "Admin audit events currently waiting in the bounded in-memory delivery queue.",
                audit_pipeline.queue_depth as i64,
            ),
            (
                "ferrum_admin_audit_queue_capacity",
                "Configured depth of the bounded in-memory admin audit delivery queue.",
                audit_status.queue_capacity as i64,
            ),
            (
                "ferrum_admin_audit_delivery_in_flight",
                "Admin audit delivery attempts currently in flight.",
                audit_pipeline.delivery_in_flight as i64,
            ),
            (
                "ferrum_admin_audit_spool_prepared_records",
                "Durable pre-mutation admin audit intents awaiting finalization.",
                audit_pipeline.spool_prepared_records as i64,
            ),
            (
                "ferrum_admin_audit_spool_pending_records",
                "Durable admin audit records awaiting delivery (O(1) admission counter; a saturated background scan reports a floor).",
                audit_pipeline.spool_pending_records as i64,
            ),
            (
                "ferrum_admin_audit_retained_records",
                "Durable admin audit records retained as unrecoverable for operator remediation.",
                audit_pipeline.spool_retained_records as i64,
            ),
            (
                "ferrum_admin_audit_available",
                "Whether the admin audit pipeline can durably record committed mutations (1) or not (0).",
                i64::from(audit_status.available),
            ),
            (
                "ferrum_admin_audit_degraded",
                "Sticky evidence that admin audit records were corrupted, retained as unrecoverable, or permanently discarded (1) or not (0). A later successful delivery does not clear it.",
                i64::from(audit_status.degraded),
            ),
            (
                "ferrum_admin_audit_evidence_lost",
                "Whether admin audit evidence has been permanently discarded (1) or not (0). Never clears.",
                i64::from(audit_status.evidence_lost),
            ),
        ] {
            let _ = writeln!(output, "# HELP {name} {help}");
            let _ = writeln!(output, "# TYPE {name} gauge");
            render_process_gauge(output, name, value, &ns_label);
        }

        let amp = crate::udp_amplification::metrics_snapshot();
        for (name, help, value) in [
            (
                "ferrum_udp_amplification_responses_allowed_total",
                "UDP backend responses admitted by the per-request amplification budget.",
                amp.responses_allowed,
            ),
            (
                "ferrum_udp_amplification_responses_dropped_total",
                "UDP backend responses dropped for exceeding the per-request amplification budget.",
                amp.responses_dropped,
            ),
            (
                "ferrum_udp_amplification_policy_invalid_total",
                "UDPResponseAmplificationPolicy admission refusals: one per invalid, unauthorized, or unresolved policy object in each translation pass (repeats across passes); otherwise-valid policies that lose a conflict are not counted.",
                amp.policy_invalid,
            ),
            (
                "ferrum_udp_amplification_unlimited_total",
                "UDP/DTLS sessions admitted without a response-amplification limit.",
                amp.policy_unlimited,
            ),
        ] {
            let _ = writeln!(output, "# HELP {name} {help}");
            let _ = writeln!(output, "# TYPE {name} counter");
            render_process_counter(output, name, value, &ns_label);
        }

        // Gateway trust bundles (issue #3727). Fixed cardinality: no namespace,
        // trust-domain, or resource-id labels — the namespace-scoped view is on
        // the authenticated admin status surface. Nothing here can carry
        // PEM/JWKS bytes or a secret/provider URI.
        {
            // LABEL-FREE by construction: every series below is rendered with
            // an empty label set, never `ns_label`. A namespace label here would
            // be unbounded on a cluster-wide CP and would publish
            // tenant-identifying names to any `/metrics` reader; the
            // namespace-scoped view lives on the authenticated
            // `GET /gateway-trust/status` surface instead. There is likewise no
            // per-namespace revision gauge: a process-wide "published revision"
            // would be a last-writer-wins lie on a multi-namespace CP.
            const NO_LABELS: &str = "";
            let trust = crate::config::gateway_trust::observability_snapshot();
            output.push_str(
                "# HELP ferrum_gateway_trust_bundle_published_generations_total Gateway trust-bundle generations carrying a database-sourced record that reached the live configuration swap; a generation refused by the ambiguous-authority rule is not counted.\n",
            );
            output.push_str(
                "# TYPE ferrum_gateway_trust_bundle_published_generations_total counter\n",
            );
            render_process_counter(
                output,
                "ferrum_gateway_trust_bundle_published_generations_total",
                trust.published_generations_total,
                NO_LABELS,
            );

            output.push_str(
                "# HELP ferrum_gateway_trust_bundle_load_rejections_total Gateway trust-bundle candidates refused before the live swap; the previous valid generation stays active.\n",
            );
            output.push_str("# TYPE ferrum_gateway_trust_bundle_load_rejections_total counter\n");
            render_process_counter(
                output,
                "ferrum_gateway_trust_bundle_load_rejections_total",
                trust.load_rejections_total,
                NO_LABELS,
            );

            output.push_str(
                "# HELP ferrum_gateway_trust_bundle_ambiguous_authority_total Publications that found both a database record and a file-sourced trust value and kept the previously accepted trust.\n",
            );
            output
                .push_str("# TYPE ferrum_gateway_trust_bundle_ambiguous_authority_total counter\n");
            render_process_counter(
                output,
                "ferrum_gateway_trust_bundle_ambiguous_authority_total",
                trust.ambiguous_authority_total,
                NO_LABELS,
            );

            output.push_str(
                "# HELP ferrum_gateway_trust_bundle_last_published_unix_seconds Unix time of the most recently published gateway trust-bundle generation; 0 when none.\n",
            );
            output
                .push_str("# TYPE ferrum_gateway_trust_bundle_last_published_unix_seconds gauge\n");
            render_process_counter(
                output,
                "ferrum_gateway_trust_bundle_last_published_unix_seconds",
                trust.last_published_unix_seconds,
                NO_LABELS,
            );
        }

        let admin_conn_metrics = self.admin_conn_metrics.load_full();
        if let Some(limiter) = admin_conn_metrics.as_ref() {
            let snapshot = limiter.snapshot();
            output.push_str(
                "# HELP ferrum_admin_active_connections Admin/management-plane connections currently in flight.\n",
            );
            output.push_str("# TYPE ferrum_admin_active_connections gauge\n");
            render_process_counter(
                output,
                "ferrum_admin_active_connections",
                snapshot.active_connections,
                &ns_label,
            );
            output.push_str(
                "# HELP ferrum_admin_max_connections Configured admin connection cap (0 = unlimited).\n",
            );
            output.push_str("# TYPE ferrum_admin_max_connections gauge\n");
            render_process_counter(
                output,
                "ferrum_admin_max_connections",
                snapshot.max_connections as u64,
                &ns_label,
            );
            output.push_str(
                "# HELP ferrum_admin_max_connections_per_ip Configured per-source-IP admin connection cap (0 = unlimited).\n",
            );
            output.push_str("# TYPE ferrum_admin_max_connections_per_ip gauge\n");
            render_process_counter(
                output,
                "ferrum_admin_max_connections_per_ip",
                snapshot.max_connections_per_ip as u64,
                &ns_label,
            );
            output.push_str(
                "# HELP ferrum_admin_rejected_connections_total Admin connections rejected by the connection limiter, by reason.\n",
            );
            output.push_str("# TYPE ferrum_admin_rejected_connections_total counter\n");
            // Emit both reason buckets even at zero so dashboards can pin them.
            for (reason, value) in [
                ("max_connections", snapshot.rejected_max_connections),
                (
                    "max_connections_per_ip",
                    snapshot.rejected_max_connections_per_ip,
                ),
            ] {
                let _ = writeln!(
                    output,
                    "ferrum_admin_rejected_connections_total{{reason=\"{reason}\"{ns_label}}} {value}"
                );
            }
        }

        // CP gRPC pre-authentication connection admission (advisory
        // GHSA-2xqr-7j7p-77qp). Fixed cardinality: no source-IP label, and the
        // reason labels come from a closed `&'static str` set.
        let cp_grpc_conn_metrics = self.cp_grpc_conn_metrics.load_full();
        if let Some(limiter) = cp_grpc_conn_metrics.as_ref() {
            let snapshot = limiter.snapshot();
            output.push_str(
                "# HELP ferrum_cp_grpc_active_connections CP gRPC listener connections currently admitted (pre-handshake through served HTTP/2 session).\n",
            );
            output.push_str("# TYPE ferrum_cp_grpc_active_connections gauge\n");
            render_process_counter(
                output,
                "ferrum_cp_grpc_active_connections",
                snapshot.active_connections,
                &ns_label,
            );
            output.push_str(
                "# HELP ferrum_cp_grpc_max_connections Configured CP gRPC connection cap (0 = unlimited).\n",
            );
            output.push_str("# TYPE ferrum_cp_grpc_max_connections gauge\n");
            render_process_counter(
                output,
                "ferrum_cp_grpc_max_connections",
                snapshot.max_connections as u64,
                &ns_label,
            );
            output.push_str(
                "# HELP ferrum_cp_grpc_max_connections_per_ip Configured per-source-IP CP gRPC connection cap (0 = unlimited).\n",
            );
            output.push_str("# TYPE ferrum_cp_grpc_max_connections_per_ip gauge\n");
            render_process_counter(
                output,
                "ferrum_cp_grpc_max_connections_per_ip",
                snapshot.max_connections_per_ip as u64,
                &ns_label,
            );
            output.push_str(
                "# HELP ferrum_cp_grpc_rejected_connections_total CP gRPC connections rejected before any handshake work was allocated, by reason.\n",
            );
            output.push_str("# TYPE ferrum_cp_grpc_rejected_connections_total counter\n");
            // Emit both reason buckets even at zero so dashboards can pin them.
            for (reason, value) in [
                ("max_connections", snapshot.rejected_max_connections),
                (
                    "max_connections_per_ip",
                    snapshot.rejected_max_connections_per_ip,
                ),
            ] {
                let _ = writeln!(
                    output,
                    "ferrum_cp_grpc_rejected_connections_total{{reason=\"{reason}\"{ns_label}}} {value}"
                );
            }
        }

        let node_agent_metrics = self.node_agent_metrics.load_full();
        if let Some(metrics) = node_agent_metrics.as_ref() {
            let snapshot = metrics.snapshot();
            output.push_str(
                "# HELP ferrum_node_agent_pods_enrolled_total Pods enrolled for node-agent capture.\n",
            );
            output.push_str("# TYPE ferrum_node_agent_pods_enrolled_total counter\n");
            render_process_counter(
                output,
                "ferrum_node_agent_pods_enrolled_total",
                snapshot.pods_enrolled,
                &ns_label,
            );
            output.push_str(
                "# HELP ferrum_node_agent_pods_unenrolled_total Pods unenrolled from node-agent capture.\n",
            );
            output.push_str("# TYPE ferrum_node_agent_pods_unenrolled_total counter\n");
            render_process_counter(
                output,
                "ferrum_node_agent_pods_unenrolled_total",
                snapshot.pods_unenrolled,
                &ns_label,
            );
            output.push_str(
                "# HELP ferrum_node_agent_attach_errors_total Node-agent BPF attachment or map update errors.\n",
            );
            output.push_str("# TYPE ferrum_node_agent_attach_errors_total counter\n");
            render_process_counter(
                output,
                "ferrum_node_agent_attach_errors_total",
                snapshot.attach_errors,
                &ns_label,
            );
            output.push_str(
                "# HELP ferrum_node_agent_pod_annotation_updates_applied_total Mid-life pod includeOutboundPorts annotation changes re-applied to the BPF map.\n",
            );
            output.push_str(
                "# TYPE ferrum_node_agent_pod_annotation_updates_applied_total counter\n",
            );
            render_process_counter(
                output,
                "ferrum_node_agent_pod_annotation_updates_applied_total",
                snapshot.pod_annotation_updates_applied,
                &ns_label,
            );
            output.push_str(
                "# HELP ferrum_node_agent_pod_annotation_updates_failed_total Mid-life pod includeOutboundPorts annotation changes that failed to re-apply (annotation parse error or BPF map write error). Cgroup-id-unavailable retries are intentionally not counted here because they are routinely observed during early pod startup and are retried on the next Apply event.\n",
            );
            output
                .push_str("# TYPE ferrum_node_agent_pod_annotation_updates_failed_total counter\n");
            render_process_counter(
                output,
                "ferrum_node_agent_pod_annotation_updates_failed_total",
                snapshot.pod_annotation_updates_failed,
                &ns_label,
            );

            output.push_str(
                "# HELP ferrum_node_agent_cni_socket_lifecycle_total Node-agent CNI socket lifecycle failures by bounded reason.\n",
            );
            output.push_str("# TYPE ferrum_node_agent_cni_socket_lifecycle_total counter\n");
            for reason in crate::ebpf::CniSocketLifecycleReason::all() {
                let value = snapshot.cni_socket_lifecycle[reason as usize];
                let _ = writeln!(
                    output,
                    "ferrum_node_agent_cni_socket_lifecycle_total{{reason=\"{}\"{}}} {}",
                    reason.label(),
                    ns_label,
                    value,
                );
            }

            output.push_str(
                "# HELP ferrum_node_agent_cni_calls_total Node-agent CNI plugin RPC outcomes by verb.\n",
            );
            output.push_str("# TYPE ferrum_node_agent_cni_calls_total counter\n");
            for verb in crate::ebpf::CniCallVerb::all() {
                for outcome in crate::ebpf::CniCallOutcome::all() {
                    let value = snapshot.cni_calls[verb as usize][outcome as usize];
                    let _ = writeln!(
                        output,
                        "ferrum_node_agent_cni_calls_total{{verb=\"{}\",outcome=\"{}\"{}}} {}",
                        verb.label(),
                        outcome.label(),
                        ns_label,
                        value,
                    );
                }
            }

            // Capture-state gauge — one hot label from a closed set. This is
            // the readiness/condition surface operators alert on; the
            // topology-degraded gauge below explains the first degradation
            // reason in more detail.
            output.push_str(
                "# HELP ferrum_node_agent_capture_state \
                 Node-agent capture backend condition. Exactly one state label is 1.\n",
            );
            output.push_str("# TYPE ferrum_node_agent_capture_state gauge\n");
            for state in crate::ebpf::NODE_AGENT_CAPTURE_STATES {
                let value = u64::from(snapshot.capture_state == *state);
                let _ = writeln!(
                    output,
                    "ferrum_node_agent_capture_state{{state=\"{}\"{}}} {}",
                    state, ns_label, value,
                );
            }

            // Ingress-interface topology proof. State and reason are closed
            // enums; configured/expected interface names are deliberately
            // absent from labels and values to keep cardinality bounded and
            // avoid exposing operator- or host-controlled strings.
            let topology = snapshot.ingress_topology;
            output.push_str(
                "# HELP ferrum_node_agent_ingress_interface_topology NodeWaypoint ingress-interface topology validation state and bounded reason.\n",
            );
            output.push_str("# TYPE ferrum_node_agent_ingress_interface_topology gauge\n");
            let _ = writeln!(
                output,
                "ferrum_node_agent_ingress_interface_topology{{state=\"{}\",reason=\"{}\"{}}} 1",
                topology.state.label(),
                topology.reason.label(),
                ns_label,
            );
            output.push_str(
                "# HELP ferrum_node_agent_ingress_interface_configured_interfaces Number of explicitly configured ingress interfaces (names are never labels).\n",
            );
            output.push_str(
                "# TYPE ferrum_node_agent_ingress_interface_configured_interfaces gauge\n",
            );
            render_process_counter(
                output,
                "ferrum_node_agent_ingress_interface_configured_interfaces",
                u64::from(topology.configured_interfaces),
                &ns_label,
            );
            output.push_str(
                "# HELP ferrum_node_agent_ingress_interface_expected_interfaces Ingress interfaces established for the node/CNI route topology (names are never labels): the complete required set only when topology validation succeeds; while topology is unavailable, the partial count reached before validation stopped, not readiness or complete route coverage.\n",
            );
            output
                .push_str("# TYPE ferrum_node_agent_ingress_interface_expected_interfaces gauge\n");
            render_process_counter(
                output,
                "ferrum_node_agent_ingress_interface_expected_interfaces",
                u64::from(topology.expected_interfaces),
                &ns_label,
            );
            output.push_str(
                "# HELP ferrum_node_agent_ingress_interface_family_required Whether a route family must be covered by the configured interface set.\n",
            );
            output.push_str("# TYPE ferrum_node_agent_ingress_interface_family_required gauge\n");
            for (family, required) in [
                ("ipv4", topology.ipv4_required),
                ("ipv6", topology.ipv6_required),
            ] {
                let _ = writeln!(
                    output,
                    "ferrum_node_agent_ingress_interface_family_required{{family=\"{family}\"{ns_label}}} {}",
                    u64::from(required),
                );
            }
            output.push_str(
                "# HELP ferrum_node_agent_ingress_interface_family_covered Whether the required route family is currently proved complete.\n",
            );
            output.push_str("# TYPE ferrum_node_agent_ingress_interface_family_covered gauge\n");
            for (family, covered) in [
                ("ipv4", topology.ipv4_covered),
                ("ipv6", topology.ipv6_covered),
            ] {
                let _ = writeln!(
                    output,
                    "ferrum_node_agent_ingress_interface_family_covered{{family=\"{family}\"{ns_label}}} {}",
                    u64::from(covered),
                );
            }

            // Topology-degraded gauge — emitted whenever the node-agent
            // metrics are registered so dashboards can pin "expected: 0"
            // even on healthy nodes. `reason` is a closed snake_case set
            // from KernelProbeResult::degradation_reason (kernel_too_old,
            // cgroup_v1, bpffs_missing), plus ebpf_feature_disabled when the
            // binary was built without `--features ebpf` and falls back to the
            // mock backend (GAP-1b), plus a single "none" series on nominal
            // nodes — total cardinality is bounded per node.
            output.push_str(
                "# HELP ferrum_mesh_node_topology_degraded \
                 Node-agent detected missing eBPF prerequisites or a build without eBPF capture. \
                 1 with a reason label means degraded, 0 with reason=\"none\" means nominal.\n",
            );
            output.push_str("# TYPE ferrum_mesh_node_topology_degraded gauge\n");
            let (reason, value) = match snapshot.topology_degraded_reason {
                Some(reason) => (reason, 1u64),
                None => ("none", 0u64),
            };
            let _ = writeln!(
                output,
                "ferrum_mesh_node_topology_degraded{{reason=\"{}\"{}}} {}",
                reason, ns_label, value,
            );
        }
    }

    /// Render metrics without caching. Used internally and for testing.
    ///
    /// Includes the process-static mesh observability families so this stays a
    /// complete rendering of everything the registry owns plus everything it
    /// composes. `render()` reaches the same families through a live append
    /// rather than through the cached body.
    pub fn render_uncached(&self) -> String {
        let mut output = self.render_cacheable_body();
        self.append_mesh_observability_prometheus(&mut output);
        self.append_node_waypoint_observability_prometheus(&mut output);
        self.append_grpc_stream_auth_prometheus(&mut output);
        self.append_udp_placement_migration_prometheus(&mut output);
        self.append_destination_active_request_prometheus(&mut output);
        self.append_dp_config_freshness_prometheus(&mut output);
        self.append_cp_dp_trust_reload_prometheus(&mut output);
        self.append_frontend_client_trust_prometheus(&mut output);
        self.append_gateway_trust_retirement_prometheus(&mut output);
        self.append_gateway_listener_status_prometheus(&mut output);
        self.append_frontend_tls_withdrawn_listeners_prometheus(&mut output);
        self.append_k8s_controller_prometheus(&mut output);
        self.append_external_process_prometheus(&mut output);
        output
    }

    /// Render only the families whose producers invalidate `render_cache`.
    ///
    /// This is the body that `render()` is allowed to memoize for
    /// `render_cache_ttl_secs`. Anything sourced from process-static state
    /// outside this registry must be appended by the caller instead, because
    /// such producers cannot invalidate the cache.
    fn render_cacheable_body(&self) -> String {
        // Pre-estimate capacity: ~200 bytes per counter entry, ~800 per histogram proxy
        let estimated_cap = 512
            + self.request_counter.len() * 200
            + self.request_duration_buckets.len() * 800
            + self.backend_duration_buckets.len() * 800
            + self.gateway_overhead_buckets.len() * 800
            + self.ai_prompt_tokens_counter.len() * 180
            + self.ai_completion_tokens_counter.len() * 180
            + self.ai_total_tokens_counter.len() * 180
            + self.ai_estimated_cost_counter.len() * 300
            + self.mesh_request_counter.len() * 600
            + self.mesh_request_duration_buckets.len() * 1800
            + self.mesh_request_bytes_buckets.len() * 1800
            + self.mesh_response_bytes_buckets.len() * 1800
            + self.mesh_tcp_opened_counter.len() * 600
            + self.mesh_tcp_closed_counter.len() * 600
            + self.mesh_tcp_sent_bytes_counter.len() * 600
            + self.mesh_tcp_received_bytes_counter.len() * 600
            + self.mesh_grpc_request_messages_counter.len() * 600
            + self.mesh_grpc_response_messages_counter.len() * 600
            + self.stream_connection_counter.len() * 200
            + self.stream_duration_buckets.len() * 800
            + self.tcp_connection_throttle_rejections.len() * 180
            + self.ws_session_counter.len() * 320
            + self.ws_session_duration_buckets.len() * 1000
            + self.ws_bytes_counter.len() * 180
            + self.ws_frames_counter.len() * 180
            + self.hbone_relay_failure_counter.len() * 240
            + self.hbone_tunnel_revocation_counter.len() * 200
            + self.ai_federation_provider_circuits_open.len() * 160
            + self.ai_federation_provider_circuits_opened.len() * 160
            + self.ai_federation_provider_circuits_closed.len() * 160
            + self.hbone_inner_pool_event_counter.len() * 160
            + self.mesh_tcp_egress_connection_counter.len() * 120
            + self
                .mesh_outbound_registry_decisions
                .iter()
                .map(|entry| entry.value().len())
                .sum::<usize>()
                * 320
            + self
                .mesh_outbound_registry_stream_decisions
                .iter()
                .map(|entry| entry.value().len())
                .sum::<usize>()
                * 240
            + self.tls_cert_gauges.len() * 260
            + self.tls_revocation_gauges.len() * 200
            + self.tls_source_refresh_counter.len() * 220
            + self.tls_source_fetch_duration_buckets.len() * 700
            + self.tls_source_fetch_failure_counter.len() * 220
            + self.tls_cert_rotation_counter.len() * 220
            + if self.database_delta_poll_metrics.load().is_some() {
                // Includes the optional config-change watcher families.
                3200
            } else {
                0
            }
            + if self.configsync_divergence_metrics.load().is_some() {
                400
            } else {
                0
            };
        let mut output = String::with_capacity(estimated_cap);

        // Read namespace label fragment once for the render pass.
        let ns_label = self
            .namespace_label
            .read()
            .map(|l| l.clone())
            .unwrap_or_default();
        // Mesh families reserve `namespace` for workload/resource namespaces,
        // so the gateway's configured namespace uses a distinct stable label.
        let gateway_ns_label = gateway_namespace_label(&ns_label);

        // Request counter
        output.push_str("# HELP ferrum_requests_total Total number of requests processed.\n");
        output.push_str("# TYPE ferrum_requests_total counter\n");
        for entry in self.request_counter.iter() {
            let key = entry.key();
            let count = entry.value().value.load(Ordering::Relaxed);
            let proxy_id = escape_label_value(&key.proxy_id);
            if let Some(grpc_status) = key.grpc_status {
                if let Some(error_class) = key.error_class {
                    let _ = writeln!(
                        output,
                        "ferrum_requests_total{{proxy_id=\"{}\",method=\"{}\",status_code=\"{}\",grpc_status=\"{}\",error_class=\"{}\"{}}} {}",
                        proxy_id,
                        key.method,
                        key.status_code,
                        grpc_status,
                        error_class,
                        ns_label,
                        count
                    );
                } else {
                    let _ = writeln!(
                        output,
                        "ferrum_requests_total{{proxy_id=\"{}\",method=\"{}\",status_code=\"{}\",grpc_status=\"{}\"{}}} {}",
                        proxy_id, key.method, key.status_code, grpc_status, ns_label, count
                    );
                }
            } else if let Some(error_class) = key.error_class {
                let _ = writeln!(
                    output,
                    "ferrum_requests_total{{proxy_id=\"{}\",method=\"{}\",status_code=\"{}\",error_class=\"{}\"{}}} {}",
                    proxy_id, key.method, key.status_code, error_class, ns_label, count
                );
            } else {
                let _ = writeln!(
                    output,
                    "ferrum_requests_total{{proxy_id=\"{}\",method=\"{}\",status_code=\"{}\"{}}} {}",
                    proxy_id, key.method, key.status_code, ns_label, count
                );
            }
        }

        render_ai_counter_family(
            &mut output,
            "ferrum_ai_prompt_tokens_total",
            "Prompt tokens reported by AI providers.",
            &self.ai_prompt_tokens_counter,
            &ns_label,
        );
        render_ai_counter_family(
            &mut output,
            "ferrum_ai_completion_tokens_total",
            "Completion tokens reported by AI providers.",
            &self.ai_completion_tokens_counter,
            &ns_label,
        );
        render_ai_counter_family(
            &mut output,
            "ferrum_ai_tokens_total",
            "Total tokens reported by AI providers.",
            &self.ai_total_tokens_counter,
            &ns_label,
        );
        if !self.ai_estimated_cost_counter.is_empty() {
            output.push_str(
                "# HELP ferrum_ai_estimated_cost_currency_units_total Estimated AI cost in the configured currency units, retaining sub-micro precision and rounding the aggregate to six decimals.\n",
            );
            output.push_str("# TYPE ferrum_ai_estimated_cost_currency_units_total counter\n");
            for entry in self.ai_estimated_cost_counter.iter() {
                let key = entry.key();
                let value = entry.value().rounded_microunits();
                let proxy_id = escape_label_value(&key.proxy_id);
                let _ = writeln!(
                    output,
                    "ferrum_ai_estimated_cost_currency_units_total{{proxy_id=\"{}\",provider=\"{}\"{}}} {}.{:06}",
                    proxy_id,
                    key.provider,
                    ns_label,
                    value / 1_000_000,
                    value % 1_000_000
                );
            }
        }

        // Request duration histogram
        output.push_str("# HELP ferrum_request_duration_ms Request duration in milliseconds.\n");
        output.push_str("# TYPE ferrum_request_duration_ms histogram\n");
        for entry in self.request_duration_buckets.iter() {
            let proxy_id = escape_label_value(entry.key());
            render_histogram(
                &mut output,
                "ferrum_request_duration_ms",
                &proxy_id,
                entry.value(),
                &ns_label,
            );
        }

        // Backend duration histogram
        output
            .push_str("# HELP ferrum_backend_duration_ms Backend response time in milliseconds.\n");
        output.push_str("# TYPE ferrum_backend_duration_ms histogram\n");
        for entry in self.backend_duration_buckets.iter() {
            let proxy_id = escape_label_value(entry.key());
            render_histogram(
                &mut output,
                "ferrum_backend_duration_ms",
                &proxy_id,
                entry.value(),
                &ns_label,
            );
        }

        // Gateway overhead histogram
        output.push_str(
            "# HELP ferrum_edge_overhead_ms Gateway overhead (excluding backend and plugins) in milliseconds.\n",
        );
        output.push_str("# TYPE ferrum_edge_overhead_ms histogram\n");
        for entry in self.gateway_overhead_buckets.iter() {
            let proxy_id = escape_label_value(entry.key());
            render_histogram(
                &mut output,
                "ferrum_edge_overhead_ms",
                &proxy_id,
                entry.value(),
                &ns_label,
            );
        }

        if !self.mesh_request_counter.is_empty() {
            output.push_str(
                "# HELP ferrum_mesh_requests_total Mesh requests by Istio/GAMMA identity labels.\n",
            );
            output.push_str("# TYPE ferrum_mesh_requests_total counter\n");
            for entry in self.mesh_request_counter.iter() {
                let count = entry.value().value.load(Ordering::Relaxed);
                let labels = prometheus_helpers::mesh_label_fragment(entry.key(), None);
                let counter_gateway_ns_label = if labels.is_empty() {
                    gateway_ns_label
                        .strip_prefix(',')
                        .unwrap_or(gateway_ns_label.as_str())
                } else {
                    gateway_ns_label.as_str()
                };
                let _ = writeln!(
                    output,
                    "ferrum_mesh_requests_total{{{}{}}} {}",
                    labels, counter_gateway_ns_label, count
                );
            }
        }

        if !self.mesh_request_duration_buckets.is_empty() {
            output.push_str(
                "# HELP ferrum_mesh_request_duration_ms Mesh request duration in milliseconds.\n",
            );
            output.push_str("# TYPE ferrum_mesh_request_duration_ms histogram\n");
            for entry in self.mesh_request_duration_buckets.iter() {
                prometheus_helpers::render_mesh_histogram(
                    &mut output,
                    entry.key(),
                    entry.value(),
                    &gateway_ns_label,
                );
            }
        }

        if !self.mesh_request_bytes_buckets.is_empty() {
            output.push_str(
                "# HELP ferrum_mesh_request_bytes Mesh HTTP/gRPC request body size in bytes.\n",
            );
            output.push_str("# TYPE ferrum_mesh_request_bytes histogram\n");
            for entry in self.mesh_request_bytes_buckets.iter() {
                prometheus_helpers::render_mesh_histogram_named(
                    &mut output,
                    "ferrum_mesh_request_bytes",
                    entry.key(),
                    entry.value(),
                    &gateway_ns_label,
                );
            }
        }

        if !self.mesh_response_bytes_buckets.is_empty() {
            output.push_str(
                "# HELP ferrum_mesh_response_bytes Mesh HTTP/gRPC response body size in bytes.\n",
            );
            output.push_str("# TYPE ferrum_mesh_response_bytes histogram\n");
            for entry in self.mesh_response_bytes_buckets.iter() {
                prometheus_helpers::render_mesh_histogram_named(
                    &mut output,
                    "ferrum_mesh_response_bytes",
                    entry.key(),
                    entry.value(),
                    &gateway_ns_label,
                );
            }
        }

        for (map, name, help) in [
            (
                &self.mesh_tcp_opened_counter,
                "ferrum_mesh_tcp_connections_opened_total",
                "Mesh TCP connections opened.",
            ),
            (
                &self.mesh_tcp_closed_counter,
                "ferrum_mesh_tcp_connections_closed_total",
                "Mesh TCP connections closed.",
            ),
            (
                &self.mesh_tcp_sent_bytes_counter,
                "ferrum_mesh_tcp_sent_bytes_total",
                "Mesh TCP response bytes sent backend->client on closed connections.",
            ),
            (
                &self.mesh_tcp_received_bytes_counter,
                "ferrum_mesh_tcp_received_bytes_total",
                "Mesh TCP request bytes received client->backend on closed connections.",
            ),
            (
                &self.mesh_grpc_request_messages_counter,
                "ferrum_mesh_request_messages_total",
                "Mesh gRPC request messages.",
            ),
            (
                &self.mesh_grpc_response_messages_counter,
                "ferrum_mesh_response_messages_total",
                "Mesh gRPC response messages.",
            ),
        ] {
            if map.is_empty() {
                continue;
            }
            let _ = writeln!(output, "# HELP {name} {help}");
            let _ = writeln!(output, "# TYPE {name} counter");
            for entry in map.iter() {
                let count = entry.value().value.load(Ordering::Relaxed);
                let labels = prometheus_helpers::mesh_label_fragment(entry.key(), None);
                let counter_gateway_ns_label = if labels.is_empty() {
                    gateway_ns_label
                        .strip_prefix(',')
                        .unwrap_or(gateway_ns_label.as_str())
                } else {
                    gateway_ns_label.as_str()
                };
                let _ = writeln!(
                    output,
                    "{name}{{{}{}}} {}",
                    labels, counter_gateway_ns_label, count
                );
            }
        }

        let mesh_overflow_total: u64 = self
            .mesh_series_budgets
            .iter()
            .map(|budget| budget.overflow_total.load(Ordering::Relaxed))
            .sum();
        if mesh_overflow_total > 0 {
            output.push_str(
                "# HELP ferrum_mesh_metric_series_overflow_total Mesh metric series admissions dropped because the per-family live-series budget (prometheus_metrics.mesh_series_budget_per_family) was exhausted. The budget is shared by ordinary identity series and CEL-derived keys; overflow has fixed family labels only.\n",
            );
            output.push_str("# TYPE ferrum_mesh_metric_series_overflow_total counter\n");
            for family in prometheus_helpers::MeshMetricFamily::ALL {
                let count = self.mesh_series_budgets[family.index()]
                    .overflow_total
                    .load(Ordering::Relaxed);
                if count == 0 {
                    continue;
                }
                let _ = writeln!(
                    output,
                    "ferrum_mesh_metric_series_overflow_total{{family=\"{}\"{}}} {}",
                    family.overflow_family_label(),
                    gateway_ns_label,
                    count
                );
            }
        }

        // Rate limit exceeded
        for (name, help, value) in [
            (
                "ferrum_rate_limit_local_fallback_decisions_total",
                "Rate-limit decisions taken on the per-process fallback budget.",
                self.rate_limit_fallback_decisions.load(Ordering::Relaxed),
            ),
            (
                "ferrum_rate_limit_enforcement_unavailable_total",
                "Requests refused because centralized rate-limit enforcement was unavailable.",
                self.rate_limit_unavailable_denials.load(Ordering::Relaxed),
            ),
            (
                "ferrum_ai_rate_limit_local_accounting_tokens_total",
                "AI tokens charged locally after centralized reconciliation failed.",
                self.ai_rate_limit_local_accounting_tokens
                    .load(Ordering::Relaxed),
            ),
            (
                "ferrum_ai_rate_limit_unaccounted_tokens_total",
                "AI tokens not charged because local reconciliation capacity was exhausted.",
                self.ai_rate_limit_unaccounted_tokens
                    .load(Ordering::Relaxed),
            ),
        ] {
            let _ = writeln!(output, "# HELP {name} {help}");
            let _ = writeln!(output, "# TYPE {name} counter");
            render_process_counter(&mut output, name, value, &ns_label);
        }
        output.push_str("# HELP ferrum_rate_limit_exceeded_total Total rate limit rejections.\n");
        output.push_str("# TYPE ferrum_rate_limit_exceeded_total counter\n");
        render_process_counter(
            &mut output,
            "ferrum_rate_limit_exceeded_total",
            self.rate_limit_exceeded.load(Ordering::Relaxed),
            &ns_label,
        );

        output.push_str(
            "# HELP ferrum_oauth2_introspection_cache_entries OAuth2 introspection cache entries retained across live plugin generations.\n",
        );
        output.push_str("# TYPE ferrum_oauth2_introspection_cache_entries gauge\n");
        output.push_str(
            "# HELP ferrum_oauth2_introspection_cache_retained_bytes OAuth2 introspection cache bytes retained across live plugin generations, including fixed eviction indexes.\n",
        );
        output.push_str("# TYPE ferrum_oauth2_introspection_cache_retained_bytes gauge\n");
        for (class_idx, class) in OAUTH2_INTROSPECTION_CACHE_CLASSES.iter().enumerate() {
            let _ = writeln!(
                output,
                "ferrum_oauth2_introspection_cache_entries{{class=\"{class}\"{ns_label}}} {}",
                self.oauth2_introspection_cache_entries[class_idx].load(Ordering::Relaxed)
            );
            let _ = writeln!(
                output,
                "ferrum_oauth2_introspection_cache_retained_bytes{{class=\"{class}\"{ns_label}}} {}",
                self.oauth2_introspection_cache_retained_bytes[class_idx].load(Ordering::Relaxed)
            );
        }
        output.push_str(
            "# HELP ferrum_oauth2_introspection_cache_admission_skips_total OAuth2 introspection results not retained because a bounded cache admission could not complete.\n",
        );
        output.push_str("# TYPE ferrum_oauth2_introspection_cache_admission_skips_total counter\n");
        for (class_idx, class) in OAUTH2_INTROSPECTION_CACHE_CLASSES.iter().enumerate() {
            for (reason_idx, reason) in OAUTH2_INTROSPECTION_CACHE_ADMISSION_SKIP_REASONS
                .iter()
                .enumerate()
            {
                let value = self.oauth2_introspection_cache_admission_skips[class_idx][reason_idx]
                    .load(Ordering::Relaxed);
                let _ = writeln!(
                    output,
                    "ferrum_oauth2_introspection_cache_admission_skips_total{{class=\"{class}\",reason=\"{reason}\"{ns_label}}} {value}"
                );
            }
        }
        output.push_str(
            "# HELP ferrum_oauth2_introspection_cache_evictions_total OAuth2 introspection cache entries evicted by bounded cleanup or capacity admission.\n",
        );
        output.push_str("# TYPE ferrum_oauth2_introspection_cache_evictions_total counter\n");
        for (class_idx, class) in OAUTH2_INTROSPECTION_CACHE_CLASSES.iter().enumerate() {
            for (reason_idx, reason) in OAUTH2_INTROSPECTION_CACHE_EVICTION_REASONS
                .iter()
                .enumerate()
            {
                let value = self.oauth2_introspection_cache_evictions[class_idx][reason_idx]
                    .load(Ordering::Relaxed);
                let _ = writeln!(
                    output,
                    "ferrum_oauth2_introspection_cache_evictions_total{{class=\"{class}\",reason=\"{reason}\"{ns_label}}} {value}"
                );
            }
        }
        output.push_str(
            "# HELP ferrum_oauth2_introspection_cache_cleanup_work_total Bounded OAuth2 introspection eviction-index tickets examined.\n",
        );
        output.push_str("# TYPE ferrum_oauth2_introspection_cache_cleanup_work_total counter\n");
        render_process_counter(
            &mut output,
            "ferrum_oauth2_introspection_cache_cleanup_work_total",
            self.oauth2_introspection_cache_cleanup_work
                .load(Ordering::Relaxed),
            &ns_label,
        );

        output.push_str(
            "# HELP ferrum_response_cache_lookups_total response_caching lookup outcomes by X-Cache-Status class, across every plugin instance in this process.\n",
        );
        output.push_str("# TYPE ferrum_response_cache_lookups_total counter\n");
        for (index, (_, label)) in RESPONSE_CACHE_LOOKUP_STATUSES.iter().enumerate() {
            let value = self.response_cache_lookups[index].load(Ordering::Relaxed);
            let _ = writeln!(
                output,
                "ferrum_response_cache_lookups_total{{status=\"{label}\"{ns_label}}} {value}"
            );
        }

        output.push_str(
            "# HELP ferrum_ws_message_size_limit_rejected_total WebSocket sessions closed with 1009 because a ws_message_size_limiting frame or message ceiling was exceeded, by direction of the rejected input.\n",
        );
        output.push_str("# TYPE ferrum_ws_message_size_limit_rejected_total counter\n");
        for (index, label) in WS_MESSAGE_SIZE_LIMIT_DIRECTIONS.iter().enumerate() {
            let value = self.ws_message_size_limit_rejections[index].load(Ordering::Relaxed);
            let _ = writeln!(
                output,
                "ferrum_ws_message_size_limit_rejected_total{{direction=\"{label}\"{ns_label}}} {value}"
            );
        }

        // request_mirror lifecycle (aggregate, label-safe; no URLs/plugin IDs).
        // Terminal outcomes for dispatched tasks sum to dispatched:
        // completed + request_timeouts + request_failures + drain_timeouts +
        // drain_failures + drain_truncations + cancellations == dispatched.
        // Admission drops are separate (never dispatched).
        for (name, help, value) in [
            (
                "ferrum_request_mirror_dispatched_total",
                "request_mirror detached tasks admitted past concurrency and retained-body budgets.",
                self.request_mirror_dispatched.load(Ordering::Relaxed),
            ),
            (
                "ferrum_request_mirror_completed_total",
                "request_mirror tasks that obtained a response of any HTTP status (including a locally synthesized 502) and fully drained it within byte and time bounds.",
                self.request_mirror_completed.load(Ordering::Relaxed),
            ),
            (
                "ferrum_request_mirror_request_timeouts_total",
                "request_mirror request-phase deadline expiries (connect/headers/body).",
                self.request_mirror_request_timeouts.load(Ordering::Relaxed),
            ),
            (
                "ferrum_request_mirror_request_failures_total",
                "request_mirror non-timeout failures before a response was obtained: local client or request construction failures and transport errors (DNS, refused, reset, TLS).",
                self.request_mirror_request_failures.load(Ordering::Relaxed),
            ),
            (
                "ferrum_request_mirror_drain_timeouts_total",
                "request_mirror response-body drain deadline expiries.",
                self.request_mirror_drain_timeouts.load(Ordering::Relaxed),
            ),
            (
                "ferrum_request_mirror_drain_failures_total",
                "request_mirror response-body drain transport failures.",
                self.request_mirror_drain_failures.load(Ordering::Relaxed),
            ),
            (
                "ferrum_request_mirror_drain_truncations_total",
                "request_mirror responses truncated at max_response_body_bytes during bounded drain.",
                self.request_mirror_drain_truncations
                    .load(Ordering::Relaxed),
            ),
            (
                "ferrum_request_mirror_cancellations_total",
                "request_mirror dispatched tasks dropped before a terminal outcome, including tasks dropped before their first poll (shutdown/panic/cancellation).",
                self.request_mirror_cancellations.load(Ordering::Relaxed),
            ),
            (
                "ferrum_request_mirror_concurrency_drops_total",
                "request_mirror attempts dropped because max_in_flight was saturated.",
                self.request_mirror_concurrency_drops
                    .load(Ordering::Relaxed),
            ),
            (
                "ferrum_request_mirror_budget_drops_total",
                "request_mirror attempts dropped because max_retained_request_body_bytes was exhausted.",
                self.request_mirror_budget_drops.load(Ordering::Relaxed),
            ),
        ] {
            let _ = writeln!(output, "# HELP {name} {help}");
            let _ = writeln!(output, "# TYPE {name} counter");
            render_process_counter(&mut output, name, value, &ns_label);
        }

        // Service-discovery admission / cursor / body-bound events (aggregate, label-safe).
        for (name, help, value) in [
            (
                "ferrum_service_discovery_body_budget_rejected_total",
                "Service-discovery HTTP responses rejected because the concurrent body budget was exhausted.",
                self.service_discovery_body_budget_rejected
                    .load(Ordering::Relaxed),
            ),
            (
                "ferrum_service_discovery_cursor_advance_total",
                "Service-discovery blocking-query cursor advances after an admitted higher-index snapshot.",
                self.service_discovery_cursor_advance
                    .load(Ordering::Relaxed),
            ),
            (
                "ferrum_service_discovery_cursor_rollback_total",
                "Service-discovery blocking-query cursor rollbacks after an admitted lower-index snapshot.",
                self.service_discovery_cursor_rollback
                    .load(Ordering::Relaxed),
            ),
            (
                "ferrum_service_discovery_malformed_envelope_total",
                "Service-discovery Kubernetes EndpointSliceList envelopes rejected as malformed.",
                self.service_discovery_malformed_envelope
                    .load(Ordering::Relaxed),
            ),
            (
                "ferrum_service_discovery_provider_normalization_rejected_total",
                "Service-discovery snapshots rejected because every provider catalog entry failed provider normalization.",
                self.service_discovery_provider_normalization_rejected
                    .load(Ordering::Relaxed),
            ),
            (
                "ferrum_service_discovery_response_oversized_total",
                "Service-discovery HTTP responses rejected for oversized or ambiguous body bounds.",
                self.service_discovery_response_oversized
                    .load(Ordering::Relaxed),
            ),
            (
                "ferrum_service_discovery_shared_admission_rejected_total",
                "Service-discovery snapshots rejected by shared host/egress target admission.",
                self.service_discovery_shared_admission_rejected
                    .load(Ordering::Relaxed),
            ),
            (
                "ferrum_service_discovery_stale_expiries_total",
                "Service-discovery stale episodes whose expiry was claimed: the staleness anchor (last published snapshot, or task start before any) reached the effective bound (configured window floored at three poll intervals), then the episode was claimed after lifecycle checks (retain policy) or a successful withdrawal publication (withdrawing policies).",
                self.service_discovery_stale_expiries
                    .load(Ordering::Relaxed),
            ),
            (
                "ferrum_service_discovery_stale_recoveries_total",
                "Service-discovery stale episodes cleared by a freshly admitted and published snapshot.",
                self.service_discovery_stale_recoveries
                    .load(Ordering::Relaxed),
            ),
            (
                "ferrum_service_discovery_stale_withdrawals_total",
                "Service-discovery stale episodes whose expiry policy withdrew discovered targets and retained static targets.",
                self.service_discovery_stale_withdrawals
                    .load(Ordering::Relaxed),
            ),
            (
                "ferrum_service_discovery_task_panics_total",
                "Service-discovery poller or supervisor unwind panics: a poller JoinError observed by its supervisor, or a non-cancelled supervisor JoinError during teardown. Reachable only in panic=unwind builds.",
                self.service_discovery_task_panics.load(Ordering::Relaxed),
            ),
            (
                "ferrum_service_discovery_task_restarts_total",
                "Service-discovery poller restarts scheduled by their supervisor after an unexpected exit; counted before the cancellable restart backoff, so a reconcile or shutdown during backoff can prevent the respawn.",
                self.service_discovery_task_restarts.load(Ordering::Relaxed),
            ),
            (
                "ferrum_service_discovery_tasks_kept_total",
                "Service-discovery tasks kept running across a config reconcile because their effective specification was unchanged.",
                self.service_discovery_tasks_kept.load(Ordering::Relaxed),
            ),
            (
                "ferrum_service_discovery_tasks_replaced_total",
                "Service-discovery tasks replaced across a config reconcile because their effective specification changed or their previous task had already finished; counted even when the replacement provider fails to start.",
                self.service_discovery_tasks_replaced
                    .load(Ordering::Relaxed),
            ),
            (
                "ferrum_service_discovery_tasks_started_total",
                "Service-discovery tasks started for newly configured upstreams.",
                self.service_discovery_tasks_started.load(Ordering::Relaxed),
            ),
            (
                "ferrum_service_discovery_tasks_stopped_total",
                "Service-discovery stop decisions for tasks whose upstream no longer configures service discovery; counted when the stop is signalled, before the detached join completes.",
                self.service_discovery_tasks_stopped.load(Ordering::Relaxed),
            ),
        ] {
            let _ = writeln!(output, "# HELP {name} {help}");
            let _ = writeln!(output, "# TYPE {name} counter");
            render_process_counter(&mut output, name, value, &ns_label);
        }

        output.push_str(
            "# HELP ferrum_database_mtls_dns_admission_fences_retained mTLS DNS admission fences retained in this process after an uncertain protected config-store mutation outcome. Admissions for a fenced namespace fail closed; reconnect and failover are not blocked.\n",
        );
        output.push_str("# TYPE ferrum_database_mtls_dns_admission_fences_retained gauge\n");
        render_process_counter(
            &mut output,
            "ferrum_database_mtls_dns_admission_fences_retained",
            self.mtls_dns_admission_fences_retained
                .load(Ordering::Relaxed),
            &ns_label,
        );
        output.push_str(
            "# HELP ferrum_admin_read_only_rejected_mutations_total Admin configuration mutations refused because the Admin API is in read-only mode.\n",
        );
        output.push_str("# TYPE ferrum_admin_read_only_rejected_mutations_total counter\n");
        render_process_counter(
            &mut output,
            "ferrum_admin_read_only_rejected_mutations_total",
            self.admin_read_only_rejected_mutations
                .load(Ordering::Relaxed),
            &ns_label,
        );
        output.push_str(
            "# HELP ferrum_ai_federation_circuits_open Current ai_federation provider circuits in open or half-open recovery state.\n",
        );
        output.push_str("# TYPE ferrum_ai_federation_circuits_open gauge\n");
        render_process_gauge(
            &mut output,
            "ferrum_ai_federation_circuits_open",
            self.ai_federation_circuits_open.load(Ordering::Relaxed),
            &ns_label,
        );
        for (name, help, value) in [
            (
                "ferrum_ai_federation_circuits_opened_total",
                "ai_federation provider circuit closed-to-open transitions.",
                self.ai_federation_circuits_opened.load(Ordering::Relaxed),
            ),
            (
                "ferrum_ai_federation_circuits_closed_total",
                "ai_federation provider circuit half-open recoveries.",
                self.ai_federation_circuits_closed.load(Ordering::Relaxed),
            ),
            (
                "ferrum_ai_federation_circuit_half_open_probes_total",
                "ai_federation provider half-open probes admitted.",
                self.ai_federation_circuit_half_open_probes
                    .load(Ordering::Relaxed),
            ),
            (
                "ferrum_ai_federation_circuit_open_skips_total",
                "ai_federation provider attempts skipped by an open circuit.",
                self.ai_federation_circuit_open_skips
                    .load(Ordering::Relaxed),
            ),
        ] {
            let _ = writeln!(output, "# HELP {name} {help}");
            let _ = writeln!(output, "# TYPE {name} counter");
            render_process_counter(&mut output, name, value, &ns_label);
        }

        if !self.ai_federation_provider_circuits_open.is_empty() {
            output.push_str(
                "# HELP ferrum_ai_federation_provider_circuits_open Current ai_federation circuits in open or half-open recovery state, by configured provider name.\n",
            );
            output.push_str("# TYPE ferrum_ai_federation_provider_circuits_open gauge\n");
            for entry in self.ai_federation_provider_circuits_open.iter() {
                let provider = escape_label_value(entry.key());
                let _ = writeln!(
                    output,
                    "ferrum_ai_federation_provider_circuits_open{{provider=\"{}\"{}}} {}",
                    provider,
                    ns_label,
                    *entry.value()
                );
            }
        }
        for (name, help, map) in [
            (
                "ferrum_ai_federation_provider_circuits_opened_total",
                "ai_federation circuit closed-to-open transitions, by configured provider name.",
                &self.ai_federation_provider_circuits_opened,
            ),
            (
                "ferrum_ai_federation_provider_circuits_closed_total",
                "ai_federation circuit half-open recoveries, by configured provider name.",
                &self.ai_federation_provider_circuits_closed,
            ),
        ] {
            if map.is_empty() {
                continue;
            }
            let _ = writeln!(output, "# HELP {name} {help}");
            let _ = writeln!(output, "# TYPE {name} counter");
            for entry in map.iter() {
                let provider = escape_label_value(entry.key());
                let count = entry.value().value.load(Ordering::Relaxed);
                let _ = writeln!(
                    output,
                    "{name}{{provider=\"{provider}\"{ns_label}}} {count}"
                );
            }
        }

        // Stream connection counter
        if !self.stream_connection_counter.is_empty() {
            output.push_str(
                "# HELP ferrum_stream_connections_total Total stream connections (TCP/UDP).\n",
            );
            output.push_str("# TYPE ferrum_stream_connections_total counter\n");
            for entry in self.stream_connection_counter.iter() {
                let key = entry.key();
                let count = entry.value().value.load(Ordering::Relaxed);
                let proxy_id = escape_label_value(&key.proxy_id);
                let protocol = escape_label_value(&key.protocol);
                let _ = writeln!(
                    output,
                    "ferrum_stream_connections_total{{proxy_id=\"{}\",protocol=\"{}\"{}}} {}",
                    proxy_id, protocol, ns_label, count
                );
            }
        }

        // Stream duration histogram
        if !self.stream_duration_buckets.is_empty() {
            output.push_str(
                "# HELP ferrum_stream_duration_ms Stream connection duration in milliseconds.\n",
            );
            output.push_str("# TYPE ferrum_stream_duration_ms histogram\n");
            for entry in self.stream_duration_buckets.iter() {
                let proxy_id = escape_label_value(entry.key());
                render_histogram(
                    &mut output,
                    "ferrum_stream_duration_ms",
                    &proxy_id,
                    entry.value(),
                    &ns_label,
                );
            }
        }

        // `tcp_connection_throttle` refusals. Emitted only once one occurred.
        if !self.tcp_connection_throttle_rejections.is_empty() {
            output.push_str(
                "# HELP ferrum_tcp_connection_throttle_rejections_total TCP connections refused by tcp_connection_throttle because the connection's Consumer or client-IP key was at max_connections_per_key.\n",
            );
            output.push_str("# TYPE ferrum_tcp_connection_throttle_rejections_total counter\n");
            for entry in self.tcp_connection_throttle_rejections.iter() {
                let count = entry.value().value.load(Ordering::Relaxed);
                let proxy_id = escape_label_value(entry.key());
                let _ = writeln!(
                    output,
                    "ferrum_tcp_connection_throttle_rejections_total{{proxy_id=\"{}\"{}}} {}",
                    proxy_id, ns_label, count
                );
            }
        }

        if !self.ws_session_counter.is_empty() {
            output.push_str(
                "# HELP ferrum_websocket_sessions_total Completed WebSocket sessions by bounded terminal classification.\n",
            );
            output.push_str("# TYPE ferrum_websocket_sessions_total counter\n");
            for entry in self.ws_session_counter.iter() {
                let key = entry.key();
                let count = entry.value().value.load(Ordering::Relaxed);
                let proxy_id = escape_label_value(&key.proxy_id);
                let _ = writeln!(
                    output,
                    "ferrum_websocket_sessions_total{{proxy_id=\"{}\",result=\"{}\",direction=\"{}\",io_side=\"{}\",error_class=\"{}\",termination_reason=\"{}\"{}}} {}",
                    proxy_id,
                    key.result,
                    key.direction,
                    key.io_side,
                    key.error_class,
                    key.termination_reason,
                    ns_label,
                    count
                );
            }
        }

        if !self.ws_session_duration_buckets.is_empty() {
            output.push_str(
                "# HELP ferrum_websocket_session_duration_ms WebSocket session duration in milliseconds.\n",
            );
            output.push_str("# TYPE ferrum_websocket_session_duration_ms histogram\n");
            for entry in self.ws_session_duration_buckets.iter() {
                render_ws_histogram(&mut output, entry.key(), entry.value(), &ns_label);
            }
        }

        if !self.ws_bytes_counter.is_empty() {
            output.push_str(
                "# HELP ferrum_websocket_bytes_total WebSocket bytes relayed by direction: frame payload bytes in framed mode, raw copied bytes under FERRUM_WEBSOCKET_TUNNEL_MODE; a tunnel-mode session stopped by gateway policy reports only its pre-relay residual bytes.\n",
            );
            output.push_str("# TYPE ferrum_websocket_bytes_total counter\n");
            for entry in self.ws_bytes_counter.iter() {
                let key = entry.key();
                let count = entry.value().value.load(Ordering::Relaxed);
                let proxy_id = escape_label_value(&key.proxy_id);
                let _ = writeln!(
                    output,
                    "ferrum_websocket_bytes_total{{proxy_id=\"{}\",direction=\"{}\"{}}} {}",
                    proxy_id, key.direction, ns_label, count
                );
            }
        }

        if !self.ws_frames_counter.is_empty() {
            output.push_str(
                "# HELP ferrum_websocket_frames_total WebSocket frames relayed by direction in framed mode; FERRUM_WEBSOCKET_TUNNEL_MODE sessions do not parse frames and add 0, so zero frames does not mean an empty session.\n",
            );
            output.push_str("# TYPE ferrum_websocket_frames_total counter\n");
            for entry in self.ws_frames_counter.iter() {
                let key = entry.key();
                let count = entry.value().value.load(Ordering::Relaxed);
                let proxy_id = escape_label_value(&key.proxy_id);
                let _ = writeln!(
                    output,
                    "ferrum_websocket_frames_total{{proxy_id=\"{}\",direction=\"{}\"{}}} {}",
                    proxy_id, key.direction, ns_label, count
                );
            }
        }

        // HTTP-family client disconnect counter. Emitted only when non-empty
        // so the exposition stays tidy for deployments where it never fires.
        if !self.client_disconnect_counter.is_empty() {
            output.push_str(
                "# HELP ferrum_client_disconnects_total Requests where the client disconnected before receiving the full response.\n",
            );
            output.push_str("# TYPE ferrum_client_disconnects_total counter\n");
            for entry in self.client_disconnect_counter.iter() {
                let key = entry.key();
                let count = entry.value().value.load(Ordering::Relaxed);
                let proxy_id = escape_label_value(&key.proxy_id);
                let _ = writeln!(
                    output,
                    "ferrum_client_disconnects_total{{proxy_id=\"{}\"{}}} {}",
                    proxy_id, ns_label, count
                );
            }
        }

        // Per-proxy HTTP-family body bandwidth (request/response body bytes).
        for (map, name, help) in [
            (
                &self.request_body_bytes_counter,
                "ferrum_request_body_bytes_total",
                "HTTP-family request body bytes relayed from clients to backends.",
            ),
            (
                &self.response_body_bytes_counter,
                "ferrum_response_body_bytes_total",
                "HTTP-family response body bytes relayed from backends to clients.",
            ),
        ] {
            if map.is_empty() {
                continue;
            }
            let _ = writeln!(output, "# HELP {name} {help}");
            let _ = writeln!(output, "# TYPE {name} counter");
            for entry in map.iter() {
                let count = entry.value().value.load(Ordering::Relaxed);
                let proxy_id = escape_label_value(entry.key());
                let _ = writeln!(
                    output,
                    "{name}{{proxy_id=\"{}\"{}}} {}",
                    proxy_id, ns_label, count
                );
            }
        }

        // adaptive_concurrency shed / shadow would-reject / key-cap bypass
        // decisions. Emitted only once a decision has occurred.
        if self
            .adaptive_concurrency_decisions
            .iter()
            .any(|counters| !counters.is_empty())
        {
            output.push_str(
                "# HELP ferrum_adaptive_concurrency_decisions_total adaptive_concurrency admission decisions other than an ordinary within-limit admit, by proxy and decision.\n",
            );
            output.push_str("# TYPE ferrum_adaptive_concurrency_decisions_total counter\n");
            for decision in AdaptiveConcurrencyDecision::ALL {
                let label = decision.label();
                for entry in self.adaptive_concurrency_decisions[decision.index()].iter() {
                    let count = entry.value().value.load(Ordering::Relaxed);
                    let proxy_id = escape_label_value(entry.key());
                    let _ = writeln!(
                        output,
                        "ferrum_adaptive_concurrency_decisions_total{{proxy_id=\"{proxy_id}\",decision=\"{label}\"{ns_label}}} {count}"
                    );
                }
            }
        }

        // Pre-routing rejections that never reach a plugin (unmatched 404s,
        // mesh REGISTRY_ONLY refusals). Emitted only once one has occurred.
        if !self.unmatched_request_counter.is_empty() {
            output.push_str(
                "# HELP ferrum_unmatched_requests_total Requests refused before routing because no proxy matched or the mesh REGISTRY_ONLY policy refused an outbound route miss, by closed reason and response status.\n",
            );
            output.push_str("# TYPE ferrum_unmatched_requests_total counter\n");
            for entry in self.unmatched_request_counter.iter() {
                let key = entry.key();
                let count = entry.value().load(Ordering::Relaxed);
                let _ = writeln!(
                    output,
                    "ferrum_unmatched_requests_total{{reason=\"{}\",status_code=\"{}\"{}}} {}",
                    key.reason, key.status_code, ns_label, count
                );
            }
        }

        // Stream disconnect counter, labelled by cause and direction. Recorded
        // for every stream (clean shutdowns included); emitted once any series
        // exists, like the connection counter.
        if !self.stream_disconnect_counter.is_empty() {
            output.push_str(
                "# HELP ferrum_stream_disconnects_total Stream disconnects (TCP/UDP) by cause, direction, and optional error_class.\n",
            );
            output.push_str("# TYPE ferrum_stream_disconnects_total counter\n");
            for entry in self.stream_disconnect_counter.iter() {
                let key = entry.key();
                let count = entry.value().value.load(Ordering::Relaxed);
                let proxy_id = escape_label_value(&key.proxy_id);
                let protocol = escape_label_value(&key.protocol);
                // cause, direction, and error_class are &'static str from
                // bounded enums — no escaping needed (snake_case ASCII only).
                if let Some(error_class) = key.error_class {
                    let _ = writeln!(
                        output,
                        "ferrum_stream_disconnects_total{{proxy_id=\"{}\",protocol=\"{}\",cause=\"{}\",direction=\"{}\",error_class=\"{}\"{}}} {}",
                        proxy_id, protocol, key.cause, key.direction, error_class, ns_label, count
                    );
                } else {
                    let _ = writeln!(
                        output,
                        "ferrum_stream_disconnects_total{{proxy_id=\"{}\",protocol=\"{}\",cause=\"{}\",direction=\"{}\"{}}} {}",
                        proxy_id, protocol, key.cause, key.direction, ns_label, count
                    );
                }
            }
        }

        let mesh_dns_exhaustions = self
            .mesh_dns_upstream_id_exhaustions
            .load(Ordering::Relaxed);
        output.push_str(
            "# HELP ferrum_mesh_dns_upstream_id_exhaustions_total Mesh DNS upstream transaction ID exhaustion events.\n",
        );
        output.push_str("# TYPE ferrum_mesh_dns_upstream_id_exhaustions_total counter\n");
        let _ = writeln!(
            output,
            "ferrum_mesh_dns_upstream_id_exhaustions_total {}",
            mesh_dns_exhaustions
        );

        if !self.hbone_relay_failure_counter.is_empty() {
            output.push_str(
                "# HELP ferrum_mesh_hbone_relay_failures_total HBONE CONNECT tunnel relay failures after the 200 response has been sent.\n",
            );
            output.push_str("# TYPE ferrum_mesh_hbone_relay_failures_total counter\n");
            for entry in self.hbone_relay_failure_counter.iter() {
                let key = entry.key();
                let count = entry.value().value.load(Ordering::Relaxed);
                let proxy_id = escape_label_value(&key.proxy_id);
                let error_class = escape_label_value(key.error_class);
                let _ = writeln!(
                    output,
                    "ferrum_mesh_hbone_relay_failures_total{{proxy_id=\"{}\",direction=\"{}\",error_class=\"{}\"{}}} {}",
                    proxy_id, key.direction, error_class, ns_label, count
                );
            }
        }

        if !self.hbone_inner_pool_event_counter.is_empty() {
            output.push_str(
                "# HELP ferrum_mesh_hbone_inner_pool_events_total Inner application connections reused inside fenced HBONE tunnels, by inner wire protocol and outcome (hit, miss, eviction, discard, fenced).\n",
            );
            output.push_str("# TYPE ferrum_mesh_hbone_inner_pool_events_total counter\n");
            for entry in self.hbone_inner_pool_event_counter.iter() {
                let key = entry.key();
                let count = entry.value().value.load(Ordering::Relaxed);
                let _ = writeln!(
                    output,
                    "ferrum_mesh_hbone_inner_pool_events_total{{protocol=\"{}\",event=\"{}\"{}}} {}",
                    key.protocol, key.event, ns_label, count
                );
            }
        }

        if !self.mesh_tcp_egress_connection_counter.is_empty() {
            output.push_str(
                "# HELP ferrum_mesh_tcp_egress_connections_total Raw-TCP mesh egress relay connections by transport and outcome.\n",
            );
            output.push_str("# TYPE ferrum_mesh_tcp_egress_connections_total counter\n");
            for entry in self.mesh_tcp_egress_connection_counter.iter() {
                let key = entry.key();
                let count = entry.value().value.load(Ordering::Relaxed);
                let _ = writeln!(
                    output,
                    "ferrum_mesh_tcp_egress_connections_total{{transport=\"{}\",result=\"{}\"{}}} {}",
                    key.transport, key.result, ns_label, count
                );
            }
        }

        if !self.mesh_outbound_registry_decisions.is_empty() {
            output.push_str(
                "# HELP ferrum_mesh_outbound_registry_decisions_total Mesh outbound registry decisions with bounded host buckets (<admit_explicit>, <admit_wildcard>, <denied>).\n",
            );
            output.push_str("# TYPE ferrum_mesh_outbound_registry_decisions_total counter\n");
            for namespace_entry in self.mesh_outbound_registry_decisions.iter() {
                let mesh_namespace = escape_label_value(namespace_entry.key().as_ref());
                for host_entry in namespace_entry.value().iter() {
                    let host = escape_label_value(host_entry.key().as_ref());
                    let counters = host_entry.value();
                    let admit = counters.admit.value.load(Ordering::Relaxed);
                    if admit > 0 {
                        let _ = writeln!(
                            output,
                            "ferrum_mesh_outbound_registry_decisions_total{{mesh_namespace=\"{}\",host=\"{}\",decision=\"admit\"{}}} {}",
                            mesh_namespace, host, ns_label, admit
                        );
                    }
                    let deny = counters.deny.value.load(Ordering::Relaxed);
                    if deny > 0 {
                        let _ = writeln!(
                            output,
                            "ferrum_mesh_outbound_registry_decisions_total{{mesh_namespace=\"{}\",host=\"{}\",decision=\"deny\"{}}} {}",
                            mesh_namespace, host, ns_label, deny
                        );
                    }
                }
            }
        }

        if !self.mesh_outbound_registry_stream_decisions.is_empty() {
            output.push_str(
                "# HELP ferrum_mesh_outbound_registry_stream_decisions_total Mesh outbound registry decisions for stream-family egress (TCP/UDP/TCP+TLS/UDP+DTLS) by protocol.\n",
            );
            output
                .push_str("# TYPE ferrum_mesh_outbound_registry_stream_decisions_total counter\n");
            for namespace_entry in self.mesh_outbound_registry_stream_decisions.iter() {
                let mesh_namespace = escape_label_value(namespace_entry.key().as_ref());
                for protocol_entry in namespace_entry.value().iter() {
                    // Protocol values come from a fixed, pre-interned set,
                    // so escape_label_value is defensive only — there is no
                    // attacker path that supplies these strings.
                    let protocol = escape_label_value(protocol_entry.key());
                    let counters = protocol_entry.value();
                    let admit = counters.admit.value.load(Ordering::Relaxed);
                    if admit > 0 {
                        let _ = writeln!(
                            output,
                            "ferrum_mesh_outbound_registry_stream_decisions_total{{mesh_namespace=\"{}\",protocol=\"{}\",decision=\"admit\"{}}} {}",
                            mesh_namespace, protocol, ns_label, admit
                        );
                    }
                    let deny = counters.deny.value.load(Ordering::Relaxed);
                    if deny > 0 {
                        let _ = writeln!(
                            output,
                            "ferrum_mesh_outbound_registry_stream_decisions_total{{mesh_namespace=\"{}\",protocol=\"{}\",decision=\"deny\"{}}} {}",
                            mesh_namespace, protocol, ns_label, deny
                        );
                    }
                }
            }
        }

        if !self.tls_cert_gauges.is_empty() {
            let now_ts = crate::time_compat::UtcTimestamp::now().unix_timestamp();
            output.push_str(
                "# HELP ferrum_tls_cert_expiry_seconds Seconds until the certificate leaf not_after timestamp. Negative means expired.\n",
            );
            output.push_str("# TYPE ferrum_tls_cert_expiry_seconds gauge\n");
            output.push_str(
                "# HELP ferrum_tls_cert_not_before_seconds Certificate leaf not_before timestamp as Unix seconds.\n",
            );
            output.push_str("# TYPE ferrum_tls_cert_not_before_seconds gauge\n");
            for entry in self.tls_cert_gauges.iter() {
                let key = entry.key();
                let cert_id = escape_label_value(&key.cert_id);
                let surface = escape_label_value(&key.surface);
                let source_kind = escape_label_value(&key.source_kind);
                let expiry = entry
                    .value()
                    .not_after_unix_seconds
                    .load(Ordering::Relaxed)
                    .saturating_sub(now_ts);
                let not_before = entry
                    .value()
                    .not_before_unix_seconds
                    .load(Ordering::Relaxed);
                let _ = writeln!(
                    output,
                    "ferrum_tls_cert_expiry_seconds{{cert_id=\"{}\",surface=\"{}\",source_kind=\"{}\"{}}} {}",
                    cert_id, surface, source_kind, ns_label, expiry
                );
                let _ = writeln!(
                    output,
                    "ferrum_tls_cert_not_before_seconds{{cert_id=\"{}\",surface=\"{}\",source_kind=\"{}\"{}}} {}",
                    cert_id, surface, source_kind, ns_label, not_before
                );
            }
        }

        if !self.tls_revocation_gauges.is_empty() {
            let now_ts = crate::time_compat::UtcTimestamp::now().unix_timestamp();
            output.push_str(
                "# HELP ferrum_tls_revocation_expiry_seconds Seconds until the revocation material nextUpdate. Negative means expired; expired material is refused at reload and at startup.\n",
            );
            output.push_str("# TYPE ferrum_tls_revocation_expiry_seconds gauge\n");
            for entry in self.tls_revocation_gauges.iter() {
                let key = entry.key();
                let material_id = escape_label_value(&key.material_id);
                let kind = escape_label_value(&key.kind);
                let source_kind = escape_label_value(&key.source_kind);
                let expiry = entry
                    .value()
                    .next_update_unix_seconds
                    .load(Ordering::Relaxed)
                    .saturating_sub(now_ts);
                let _ = writeln!(
                    output,
                    "ferrum_tls_revocation_expiry_seconds{{material_id=\"{}\",kind=\"{}\",source_kind=\"{}\"{}}} {}",
                    material_id, kind, source_kind, ns_label, expiry
                );
            }
        }

        if let Some((collected_at, max_age_seconds)) = **self.tls_inventory_freshness.load() {
            // Explicit, bounded freshness for the cached snapshot the
            // certificate gauges are rendered from (issue #2410). Alerts read
            // `time() - ferrum_tls_inventory_snapshot_timestamp_seconds` against
            // the exported bound instead of assuming scrape-time collection.
            output.push_str(
                "# HELP ferrum_tls_inventory_snapshot_timestamp_seconds Unix timestamp of the cached, non-secret TLS inventory snapshot backing the certificate gauges.\n",
            );
            output.push_str("# TYPE ferrum_tls_inventory_snapshot_timestamp_seconds gauge\n");
            render_process_gauge(
                &mut output,
                "ferrum_tls_inventory_snapshot_timestamp_seconds",
                collected_at,
                &ns_label,
            );
            output.push_str(
                "# HELP ferrum_tls_inventory_snapshot_max_age_seconds Configured maximum snapshot age (FERRUM_TLS_INVENTORY_SNAPSHOT_TTL_SECONDS) before a scrape schedules a background refresh.\n",
            );
            output.push_str("# TYPE ferrum_tls_inventory_snapshot_max_age_seconds gauge\n");
            render_process_counter(
                &mut output,
                "ferrum_tls_inventory_snapshot_max_age_seconds",
                max_age_seconds,
                &ns_label,
            );
        }

        if !self.tls_source_refresh_counter.is_empty() {
            output.push_str(
                "# HELP ferrum_tls_source_refresh_total TLS material source refresh attempts by scheme, kind, surface, and outcome.\n",
            );
            output.push_str("# TYPE ferrum_tls_source_refresh_total counter\n");
            for entry in self.tls_source_refresh_counter.iter() {
                let key = entry.key();
                let scheme = escape_label_value(&key.scheme);
                let kind = escape_label_value(&key.kind);
                let surface = escape_label_value(&key.surface);
                let outcome = escape_label_value(&key.outcome);
                let count = entry.value().value.load(Ordering::Relaxed);
                let _ = writeln!(
                    output,
                    "ferrum_tls_source_refresh_total{{scheme=\"{}\",kind=\"{}\",surface=\"{}\",outcome=\"{}\"{}}} {}",
                    scheme, kind, surface, outcome, ns_label, count
                );
            }
        }

        if !self.tls_source_fetch_duration_buckets.is_empty() {
            output.push_str(
                "# HELP ferrum_tls_source_fetch_duration_seconds TLS material source fetch duration in seconds.\n",
            );
            output.push_str("# TYPE ferrum_tls_source_fetch_duration_seconds histogram\n");
            for entry in self.tls_source_fetch_duration_buckets.iter() {
                render_tls_source_fetch_histogram(
                    &mut output,
                    entry.key(),
                    entry.value(),
                    &ns_label,
                );
            }
        }

        if !self.tls_source_fetch_failure_counter.is_empty() {
            output.push_str(
                "# HELP ferrum_tls_source_fetch_failures_total TLS material source fetch failures by scheme, kind, and bounded reason.\n",
            );
            output.push_str("# TYPE ferrum_tls_source_fetch_failures_total counter\n");
            for entry in self.tls_source_fetch_failure_counter.iter() {
                let key = entry.key();
                let scheme = escape_label_value(&key.scheme);
                let kind = escape_label_value(&key.kind);
                let reason = escape_label_value(&key.reason);
                let count = entry.value().value.load(Ordering::Relaxed);
                let _ = writeln!(
                    output,
                    "ferrum_tls_source_fetch_failures_total{{scheme=\"{}\",kind=\"{}\",reason=\"{}\"{}}} {}",
                    scheme, kind, reason, ns_label, count
                );
            }
        }

        if !self.tls_cert_rotation_counter.is_empty() {
            output.push_str(
                "# HELP ferrum_tls_cert_rotations_total TLS certificate rotation outcomes by cert ID, reason, and outcome.\n",
            );
            output.push_str("# TYPE ferrum_tls_cert_rotations_total counter\n");
            for entry in self.tls_cert_rotation_counter.iter() {
                let key = entry.key();
                let cert_id = escape_label_value(&key.cert_id);
                let reason = escape_label_value(&key.reason);
                let outcome = escape_label_value(&key.outcome);
                let count = entry.value().value.load(Ordering::Relaxed);
                let _ = writeln!(
                    output,
                    "ferrum_tls_cert_rotations_total{{cert_id=\"{}\",reason=\"{}\",outcome=\"{}\"{}}} {}",
                    cert_id, reason, outcome, ns_label, count
                );
            }
        }

        output.push_str(
            "# HELP ferrum_tls_store_document_bytes Current serialized byte length of a persistent TLS store document.\n",
        );
        output.push_str("# TYPE ferrum_tls_store_document_bytes gauge\n");
        for kind in crate::tls::shared_store::TlsPersistentStoreKind::ALL {
            let bytes = self.tls_store_document_bytes[kind.index()].load(Ordering::Relaxed);
            let _ = writeln!(
                output,
                "ferrum_tls_store_document_bytes{{store=\"{}\"{}}} {}",
                kind.as_str(),
                ns_label,
                bytes
            );
        }
        output.push_str(
            "# HELP ferrum_tls_store_record_count Current logical record count in a persistent TLS store.\n",
        );
        output.push_str("# TYPE ferrum_tls_store_record_count gauge\n");
        for kind in crate::tls::shared_store::TlsPersistentStoreKind::ALL {
            let records = self.tls_store_record_count[kind.index()].load(Ordering::Relaxed);
            let _ = writeln!(
                output,
                "ferrum_tls_store_record_count{{store=\"{}\"{}}} {}",
                kind.as_str(),
                ns_label,
                records
            );
        }
        output.push_str(
            "# HELP ferrum_tls_store_oversized_total Oversized persistent TLS store document refusals by store and direction.\n",
        );
        output.push_str("# TYPE ferrum_tls_store_oversized_total counter\n");
        for kind in crate::tls::shared_store::TlsPersistentStoreKind::ALL {
            for direction in [
                crate::tls::shared_store::TlsStoreIoDirection::Read,
                crate::tls::shared_store::TlsStoreIoDirection::Write,
            ] {
                let count = self.tls_store_oversized_total[kind.index()][direction as usize]
                    .load(Ordering::Relaxed);
                let _ = writeln!(
                    output,
                    "ferrum_tls_store_oversized_total{{store=\"{}\",direction=\"{}\"{}}} {}",
                    kind.as_str(),
                    direction.as_str(),
                    ns_label,
                    count
                );
            }
        }
        output.push_str(
            "# HELP ferrum_tls_store_admission_rejected_total Logical persistent TLS store admission refusals by store and reason.\n",
        );
        output.push_str("# TYPE ferrum_tls_store_admission_rejected_total counter\n");
        for kind in crate::tls::shared_store::TlsPersistentStoreKind::ALL {
            for reason in [
                crate::tls::shared_store::TlsStoreAdmissionReason::RecordLimit,
                crate::tls::shared_store::TlsStoreAdmissionReason::DocumentBytes,
            ] {
                let count = self.tls_store_admission_rejected_total[kind.index()][reason as usize]
                    .load(Ordering::Relaxed);
                let _ = writeln!(
                    output,
                    "ferrum_tls_store_admission_rejected_total{{store=\"{}\",reason=\"{}\"{}}} {}",
                    kind.as_str(),
                    reason.as_str(),
                    ns_label,
                    count
                );
            }
        }
        output.push_str(
            "# HELP ferrum_tls_store_pruned_total Terminal ACME order history entries pruned under the exclusive mutation lock.\n",
        );
        output.push_str("# TYPE ferrum_tls_store_pruned_total counter\n");
        render_process_counter(
            &mut output,
            "ferrum_tls_store_pruned_total",
            self.tls_store_pruned_total.load(Ordering::Relaxed),
            &ns_label,
        );

        // Mesh observability and NodeWaypoint ADR families are appended outside
        // this cached body — do not fold either of them back in here.

        if let Some(snapshot) = self.database_delta_poll_metrics_snapshot() {
            output.push_str(
                "# HELP ferrum_database_delta_rejections_total Database incremental deltas rejected by validation, bucketed by bounded resource category.\n",
            );
            output.push_str("# TYPE ferrum_database_delta_rejections_total counter\n");
            for category in crate::modes::database::DATABASE_DELTA_RESOURCE_CATEGORY_LABELS {
                let count = snapshot
                    .rejected_deltas_by_resource_category
                    .get(category)
                    .copied()
                    .unwrap_or(0);
                let _ = writeln!(
                    output,
                    "ferrum_database_delta_rejections_total{{resource_category=\"{}\"{}}} {}",
                    category, ns_label, count
                );
            }

            output.push_str(
                "# HELP ferrum_database_delta_consecutive_identical_rejections Consecutive identical rejected database deltas currently being retried.\n",
            );
            output
                .push_str("# TYPE ferrum_database_delta_consecutive_identical_rejections gauge\n");
            render_process_counter(
                &mut output,
                "ferrum_database_delta_consecutive_identical_rejections",
                snapshot.consecutive_identical_rejections,
                &ns_label,
            );

            output.push_str(
                "# HELP ferrum_database_delta_backoff_bucket Current rejected-delta retry backoff bucket. Exactly one bucket is 1.\n",
            );
            output.push_str("# TYPE ferrum_database_delta_backoff_bucket gauge\n");
            for bucket in crate::modes::database::DATABASE_DELTA_BACKOFF_BUCKET_LABELS {
                let value = if bucket == snapshot.current_backoff_bucket {
                    1
                } else {
                    0
                };
                let _ = writeln!(
                    output,
                    "ferrum_database_delta_backoff_bucket{{bucket=\"{}\"{}}} {}",
                    bucket, ns_label, value
                );
            }

            output.push_str(
                "# HELP ferrum_database_delta_forced_full_reloads_total Authoritative full reload attempts triggered by repeated rejected database deltas.\n",
            );
            output.push_str("# TYPE ferrum_database_delta_forced_full_reloads_total counter\n");
            render_process_counter(
                &mut output,
                "ferrum_database_delta_forced_full_reloads_total",
                snapshot.forced_full_reloads_total,
                &ns_label,
            );

            output.push_str(
                "# HELP ferrum_database_delta_recoveries_total Rejected database delta recovery events after an accepted incremental apply or full reload.\n",
            );
            output.push_str("# TYPE ferrum_database_delta_recoveries_total counter\n");
            render_process_counter(
                &mut output,
                "ferrum_database_delta_recoveries_total",
                snapshot.recoveries_total,
                &ns_label,
            );

            // Availability of the configuration source itself (issue #4528).
            // `ferrum_database_poll_last_completed_timestamp_seconds` below
            // advances on every normally completed poll outcome — including a
            // handled error — because it detects poll-task death (issue
            // #2986), so it cannot double as an outage signal. This gauge is
            // the outage signal.
            output.push_str(
                "# HELP ferrum_database_config_source_connected Whether the configuration database (database mode) or the control plane's backing database (cp mode) is currently reachable and usable: 1 connected, 0 unavailable.\n",
            );
            output.push_str("# TYPE ferrum_database_config_source_connected gauge\n");
            render_process_counter(
                &mut output,
                "ferrum_database_config_source_connected",
                u64::from(snapshot.config_source_connected),
                &ns_label,
            );

            output.push_str(
                "# HELP ferrum_database_poll_failures_total Database/CP config poll failures by bounded reason.\n",
            );
            output.push_str("# TYPE ferrum_database_poll_failures_total counter\n");
            for reason in crate::modes::database::DATABASE_POLL_FAILURE_REASON_LABELS {
                let count = snapshot
                    .poll_failures_by_reason
                    .get(reason)
                    .copied()
                    .unwrap_or(0);
                let _ = writeln!(
                    output,
                    "ferrum_database_poll_failures_total{{reason=\"{}\"{}}} {}",
                    reason, ns_label, count
                );
            }

            output.push_str(
                "# HELP ferrum_database_poll_last_completed_timestamp_seconds Unix timestamp of the most recently completed database/CP config poll attempt (including empty success).\n",
            );
            output.push_str("# TYPE ferrum_database_poll_last_completed_timestamp_seconds gauge\n");
            let last_poll_secs = snapshot.last_poll_completed_at_unix_ms / 1000;
            render_process_counter(
                &mut output,
                "ferrum_database_poll_last_completed_timestamp_seconds",
                last_poll_secs,
                &ns_label,
            );

            // Backend config-change watcher (issue #3330). Fixed cardinality:
            // one series per family plus one `reason` label from the bounded
            // degraded-reason enum. The only deployment label is the existing
            // stable gateway namespace; there are no resource IDs or URLs.
            if let Some(change_stream) = snapshot.change_stream {
                output.push_str(
                    "# HELP ferrum_database_change_stream_connected Whether the backend config-change watcher currently has an open stream (1) or is degraded (0). Periodic polling stays authoritative either way.\n",
                );
                output.push_str("# TYPE ferrum_database_change_stream_connected gauge\n");
                render_process_counter(
                    &mut output,
                    "ferrum_database_change_stream_connected",
                    u64::from(change_stream.connected),
                    &ns_label,
                );

                output.push_str(
                    "# HELP ferrum_database_change_stream_degraded_reason Current bounded degraded reason for the backend config-change watcher. Exactly one reason is 1.\n",
                );
                output.push_str("# TYPE ferrum_database_change_stream_degraded_reason gauge\n");
                for reason in
                    crate::config::config_change_watch::CONFIG_CHANGE_WATCH_DEGRADED_REASON_LABELS
                {
                    let value = if reason == change_stream.degraded_reason {
                        1
                    } else {
                        0
                    };
                    let _ = writeln!(
                        output,
                        "ferrum_database_change_stream_degraded_reason{{reason=\"{}\"{}}} {}",
                        reason, ns_label, value
                    );
                }

                output.push_str(
                    "# HELP ferrum_database_change_stream_events_total Config-change notifications observed by the backend watcher. Each one only triggers the authoritative cursor poll; it never advances the accepted sequence.\n",
                );
                output.push_str("# TYPE ferrum_database_change_stream_events_total counter\n");
                render_process_counter(
                    &mut output,
                    "ferrum_database_change_stream_events_total",
                    change_stream.events_total,
                    &ns_label,
                );

                output.push_str(
                    "# HELP ferrum_database_change_stream_reconnects_total Times the backend config-change watcher (re)established a stream.\n",
                );
                output.push_str("# TYPE ferrum_database_change_stream_reconnects_total counter\n");
                render_process_counter(
                    &mut output,
                    "ferrum_database_change_stream_reconnects_total",
                    change_stream.reconnects_total,
                    &ns_label,
                );

                output.push_str(
                    "# HELP ferrum_database_change_stream_invalidations_total Backend config-change watch invalidations (watched collection dropped, renamed, or database dropped).\n",
                );
                output
                    .push_str("# TYPE ferrum_database_change_stream_invalidations_total counter\n");
                render_process_counter(
                    &mut output,
                    "ferrum_database_change_stream_invalidations_total",
                    change_stream.invalidations_total,
                    &ns_label,
                );

                output.push_str(
                    "# HELP ferrum_database_change_stream_history_losses_total Times the retained watch resume point fell out of the backend's history and was dropped.\n",
                );
                output.push_str(
                    "# TYPE ferrum_database_change_stream_history_losses_total counter\n",
                );
                render_process_counter(
                    &mut output,
                    "ferrum_database_change_stream_history_losses_total",
                    change_stream.history_losses_total,
                    &ns_label,
                );
            }
        }

        if let Some(snapshot) = self.configsync_divergence_metrics_snapshot() {
            output.push_str(
                "# HELP ferrum_configsync_delta_rejections_total Non-empty ConfigSync deltas rejected by the DP, forcing an authoritative FULL_SNAPSHOT resync.\n",
            );
            output.push_str("# TYPE ferrum_configsync_delta_rejections_total counter\n");
            render_process_counter(
                &mut output,
                "ferrum_configsync_delta_rejections_total",
                snapshot.rejected_nonempty_deltas_total,
                &ns_label,
            );

            output.push_str(
                "# HELP ferrum_configsync_divergence_recoveries_total ConfigSync divergence recoveries after an accepted authoritative FULL_SNAPSHOT.\n",
            );
            output.push_str("# TYPE ferrum_configsync_divergence_recoveries_total counter\n");
            render_process_counter(
                &mut output,
                "ferrum_configsync_divergence_recoveries_total",
                snapshot.recoveries_total,
                &ns_label,
            );

            output.push_str(
                "# HELP ferrum_configsync_diverged Whether the DP is currently sticky-diverged after a rejected ConfigSync delta (1) or converged (0).\n",
            );
            output.push_str("# TYPE ferrum_configsync_diverged gauge\n");
            render_process_counter(
                &mut output,
                "ferrum_configsync_diverged",
                u64::from(snapshot.diverged),
                &ns_label,
            );

            output.push_str(
                "# HELP ferrum_configsync_fenced_full_snapshots_total ConfigSync FULL_SNAPSHOTs the DP fenced without applying (stale/older, unorderable/inconsistent, or an implausibly-future CP clock stamp); last-known-good config keeps serving.\n",
            );
            output.push_str("# TYPE ferrum_configsync_fenced_full_snapshots_total counter\n");
            render_process_counter(
                &mut output,
                "ferrum_configsync_fenced_full_snapshots_total",
                snapshot.fenced_full_snapshots_total,
                &ns_label,
            );
        }

        output
    }
}

fn render_ai_counter_family(
    output: &mut String,
    metric_name: &str,
    help: &str,
    counters: &DashMap<AiUsageKey, TimestampedCounter>,
    ns_label: &str,
) {
    if counters.is_empty() {
        return;
    }
    let _ = writeln!(output, "# HELP {metric_name} {help}");
    let _ = writeln!(output, "# TYPE {metric_name} counter");
    for entry in counters.iter() {
        let key = entry.key();
        let value = entry.value().value.load(Ordering::Relaxed);
        let proxy_id = escape_label_value(&key.proxy_id);
        let _ = writeln!(
            output,
            "{metric_name}{{proxy_id=\"{}\",provider=\"{}\"{}}} {}",
            proxy_id, key.provider, ns_label, value
        );
    }
}

/// Render the bounded DP last-known-good configuration families (issue #3726).
///
/// A free function taking the projection explicitly so the exact rendered text
/// is testable without installing the process-global DP tracker, which would
/// publish a process-wide admission flag inside a shared test binary.
///
/// Present only in DP mode (`freshness` is `None` everywhere else). Every
/// series is fixed-cardinality: `namespace` is the only standard metric label.
/// CP endpoint, credential, node id, and configuration content are not exposed
/// as labels — the closed-set reason is exposed on authenticated `/health`
/// instead.
pub fn render_dp_config_freshness_prometheus(
    output: &mut String,
    ns_label: &str,
    freshness: Option<&crate::dp_config_freshness::DpConfigFreshnessSnapshot>,
) {
    let Some(freshness) = freshness else {
        return;
    };
    output.push_str(
        "# HELP ferrum_dp_config_snapshot_age_seconds Age of the DP's last validated and successfully applied CP configuration snapshot, on a monotonic clock.\n",
    );
    output.push_str("# TYPE ferrum_dp_config_snapshot_age_seconds gauge\n");
    render_process_counter(
        output,
        "ferrum_dp_config_snapshot_age_seconds",
        freshness.snapshot_age_seconds,
        ns_label,
    );

    output.push_str(
        "# HELP ferrum_dp_config_max_stale_seconds Configured maximum applied-snapshot age before the DP degrades readiness (0 = bound disabled).\n",
    );
    output.push_str("# TYPE ferrum_dp_config_max_stale_seconds gauge\n");
    render_process_counter(
        output,
        "ferrum_dp_config_max_stale_seconds",
        freshness.max_stale_seconds,
        ns_label,
    );

    output.push_str(
        "# HELP ferrum_dp_config_stale Whether the DP's applied configuration is past its bound with no authoritative CP (1) or not (0).\n",
    );
    output.push_str("# TYPE ferrum_dp_config_stale gauge\n");
    render_process_counter(
        output,
        "ferrum_dp_config_stale",
        u64::from(freshness.stale),
        ns_label,
    );

    output.push_str(
        "# HELP ferrum_dp_config_new_traffic_blocked Whether the DP is refusing new HTTP/TCP/UDP-session/DTLS-session admissions because its configuration is stale (1) or not (0).\n",
    );
    output.push_str("# TYPE ferrum_dp_config_new_traffic_blocked gauge\n");
    render_process_counter(
        output,
        "ferrum_dp_config_new_traffic_blocked",
        u64::from(freshness.new_traffic_blocked),
        ns_label,
    );

    output.push_str(
        "# HELP ferrum_dp_config_cp_connected Whether the DP currently has a ConfigSync stream to some control plane (1) or none (0).\n",
    );
    output.push_str("# TYPE ferrum_dp_config_cp_connected gauge\n");
    render_process_counter(
        output,
        "ferrum_dp_config_cp_connected",
        u64::from(freshness.cp_connected),
        ns_label,
    );

    output.push_str(
        "# HELP ferrum_dp_config_stale_transitions_total Transitions into the stale state since process start.\n",
    );
    output.push_str("# TYPE ferrum_dp_config_stale_transitions_total counter\n");
    render_process_counter(
        output,
        "ferrum_dp_config_stale_transitions_total",
        freshness.stale_transitions_total,
        ns_label,
    );

    output.push_str(
        "# HELP ferrum_dp_config_snapshots_applied_total CP snapshots/deltas validated and successfully applied since process start.\n",
    );
    output.push_str("# TYPE ferrum_dp_config_snapshots_applied_total counter\n");
    render_process_counter(
        output,
        "ferrum_dp_config_snapshots_applied_total",
        freshness.applied_total,
        ns_label,
    );

    output.push_str(
        "# HELP ferrum_dp_config_snapshots_rejected_total CP payloads refused before apply since process start.\n",
    );
    output.push_str("# TYPE ferrum_dp_config_snapshots_rejected_total counter\n");
    render_process_counter(
        output,
        "ferrum_dp_config_snapshots_rejected_total",
        freshness.rejected_total,
        ns_label,
    );

    output.push_str(
        "# HELP ferrum_dp_cp_admission_refused_total ConfigSync subscriptions the control plane refused with RESOURCE_EXHAUSTED because a CP gRPC stream admission budget is saturated. The CP is alive, so a refusal is recorded as reconnecting and never latches the stale-config bound.\n",
    );
    output.push_str("# TYPE ferrum_dp_cp_admission_refused_total counter\n");
    render_process_counter(
        output,
        "ferrum_dp_cp_admission_refused_total",
        freshness.cp_admission_refused_total,
        ns_label,
    );

    output.push_str(
        "# HELP ferrum_dp_config_snapshot_apply_failures_total CP snapshots that were admitted and then failed to apply since process start.\n",
    );
    output.push_str("# TYPE ferrum_dp_config_snapshot_apply_failures_total counter\n");
    render_process_counter(
        output,
        "ferrum_dp_config_snapshot_apply_failures_total",
        freshness.apply_failed_total,
        ns_label,
    );
}

/// Render the bounded CP/DP trust-reload families (issue #3813).
///
/// A free function taking the projection explicitly so the exact rendered text
/// is testable without installing the process-global CP status, which would
/// publish CP-wide state inside a shared test binary.
///
/// Present only on a control plane that watches a trust bundle (`status` is
/// `None` everywhere else). Every series is fixed-cardinality: `namespace` and
/// the closed [`crate::grpc::cp_trust_health::TrustReloadFailure`] set are the
/// only labels. No bundle path, `kid`, namespace inventory, credential
/// identifier, generation identifier, fingerprint, HMAC tag, or any other
/// value derived from key material is ever a label value or a sample value.
/// The keyed `active_generation` identifier is authenticated `/health` only.
pub fn render_cp_dp_trust_reload_prometheus(
    output: &mut String,
    ns_label: &str,
    status: Option<&crate::grpc::cp_trust_health::CpDpTrustReloadSnapshot>,
) {
    let Some(status) = status else {
        return;
    };
    output.push_str(
        "# HELP ferrum_cp_dp_trust_reload_attempts_total CP/DP trust-bundle reload attempts started since process start. A wedged in-flight read is counted here before it produces an acceptance or rejection.\n",
    );
    output.push_str("# TYPE ferrum_cp_dp_trust_reload_attempts_total counter\n");
    render_process_counter(
        output,
        "ferrum_cp_dp_trust_reload_attempts_total",
        status.attempts_total,
        ns_label,
    );

    output.push_str(
        "# HELP ferrum_cp_dp_trust_reload_acceptances_total Reload attempts that produced a usable trust generation (replaced or confirmed unchanged).\n",
    );
    output.push_str("# TYPE ferrum_cp_dp_trust_reload_acceptances_total counter\n");
    render_process_counter(
        output,
        "ferrum_cp_dp_trust_reload_acceptances_total",
        status.acceptances_total,
        ns_label,
    );

    output.push_str(
        "# HELP ferrum_cp_dp_trust_reload_rejections_total Reload candidates refused or reload workers exited unexpectedly, by closed reason. The previous verifier was retained when applicable.\n",
    );
    output.push_str("# TYPE ferrum_cp_dp_trust_reload_rejections_total counter\n");
    for failure in crate::grpc::cp_trust_health::TRUST_RELOAD_FAILURES {
        let value = status
            .rejections_by_reason
            .get(failure.as_str())
            .copied()
            .unwrap_or(0);
        let _ = writeln!(
            output,
            "ferrum_cp_dp_trust_reload_rejections_total{{reason=\"{}\"{}}} {}",
            failure.as_str(),
            ns_label,
            value,
        );
    }

    output.push_str(
        "# HELP ferrum_cp_dp_trust_reload_recoveries_total Failure episodes ended by a later valid candidate.\n",
    );
    output.push_str("# TYPE ferrum_cp_dp_trust_reload_recoveries_total counter\n");
    render_process_counter(
        output,
        "ferrum_cp_dp_trust_reload_recoveries_total",
        status.recoveries_total,
        ns_label,
    );

    output.push_str(
        "# HELP ferrum_cp_dp_trust_reload_consecutive_failures Consecutive refused reload candidates or fatal worker exits since the last accepted generation.\n",
    );
    output.push_str("# TYPE ferrum_cp_dp_trust_reload_consecutive_failures gauge\n");
    render_process_counter(
        output,
        "ferrum_cp_dp_trust_reload_consecutive_failures",
        status.consecutive_failures,
        ns_label,
    );

    output.push_str(
        "# HELP ferrum_cp_dp_trust_last_acceptance_age_seconds Seconds since the CP last accepted (replaced or confirmed) its trust source, on a monotonic clock.\n",
    );
    output.push_str("# TYPE ferrum_cp_dp_trust_last_acceptance_age_seconds gauge\n");
    render_process_counter(
        output,
        "ferrum_cp_dp_trust_last_acceptance_age_seconds",
        status.last_acceptance_age_seconds.unwrap_or(0),
        ns_label,
    );

    output.push_str(
        "# HELP ferrum_cp_dp_trust_max_stale_seconds Configured maximum unrevalidated trust-generation age before admission fails closed (0 = unbounded, explicit opt-in).\n",
    );
    output.push_str("# TYPE ferrum_cp_dp_trust_max_stale_seconds gauge\n");
    render_process_counter(
        output,
        "ferrum_cp_dp_trust_max_stale_seconds",
        status.max_stale_seconds,
        ns_label,
    );

    output.push_str(
        "# HELP ferrum_cp_dp_trust_degraded Whether the CP is authorizing with a trust generation it could not revalidate, or the reload worker is stalled or failed (1) or not (0).\n",
    );
    output.push_str("# TYPE ferrum_cp_dp_trust_degraded gauge\n");
    render_process_counter(
        output,
        "ferrum_cp_dp_trust_degraded",
        u64::from(status.degraded),
        ns_label,
    );

    output.push_str(
        "# HELP ferrum_cp_dp_trust_stale Whether the active trust generation has aged past its bound, refusing new configuration streams (1) or not (0).\n",
    );
    output.push_str("# TYPE ferrum_cp_dp_trust_stale gauge\n");
    render_process_counter(
        output,
        "ferrum_cp_dp_trust_stale",
        u64::from(status.stale),
        ns_label,
    );

    output.push_str(
        "# HELP ferrum_cp_dp_trust_reload_worker_running Whether the trust-bundle reload worker is alive (1) or stopped/failed (0). A stalled worker is still alive.\n",
    );
    output.push_str("# TYPE ferrum_cp_dp_trust_reload_worker_running gauge\n");
    render_process_counter(
        output,
        "ferrum_cp_dp_trust_reload_worker_running",
        u64::from(status.worker_running),
        ns_label,
    );

    output.push_str(
        "# HELP ferrum_cp_dp_trust_reload_worker_stalled Whether the trust-bundle reload worker is alive but has not completed an attempt inside the stall window (1) or not (0).\n",
    );
    output.push_str("# TYPE ferrum_cp_dp_trust_reload_worker_stalled gauge\n");
    render_process_counter(
        output,
        "ferrum_cp_dp_trust_reload_worker_stalled",
        u64::from(status.worker_state == "stalled"),
        ns_label,
    );
}

/// Render the bounded gateway-trust live-retirement families (issue #3859).
///
/// A free function taking the projection explicitly so the exact rendered text
/// is testable without installing a process-global gateway trust registry.
///
/// Every series is fixed-cardinality: `namespace`, the closed
/// [`crate::proxy::mesh_trust_registry::TrustWithdrawalReason`] set, and the
/// closed [`crate::proxy::mesh_trust_registry::MeshTransportKind`] set are the
/// only labels. No trust material, trust domain, certificate subject, key id,
/// fingerprint, source path, or peer identity is ever a label value or a sample
/// value; the generation counter is a local monotonic integer that identifies no
/// authority.
pub fn render_gateway_trust_retirement_prometheus(
    output: &mut String,
    ns_label: &str,
    metrics: &crate::proxy::mesh_trust_registry::MeshTrustRetirementMetrics,
) {
    output.push_str(
        "# HELP ferrum_gateway_trust_accepted_generation Monotonic accepted gateway-to-mesh trust generation. It advances only when an accepted publication withdraws an authority.\n",
    );
    output.push_str("# TYPE ferrum_gateway_trust_accepted_generation gauge\n");
    render_process_counter(
        output,
        "ferrum_gateway_trust_accepted_generation",
        metrics.accepted_generation,
        ns_label,
    );

    output.push_str(
        "# HELP ferrum_gateway_trust_withdrawals_total Accepted gateway trust publications that removed an authority and retired the outgoing generation, by closed reason.\n",
    );
    output.push_str("# TYPE ferrum_gateway_trust_withdrawals_total counter\n");
    for reason in crate::proxy::mesh_trust_registry::TRUST_WITHDRAWAL_REASONS {
        let _ = writeln!(
            output,
            "ferrum_gateway_trust_withdrawals_total{{reason=\"{}\"{}}} {}",
            reason.as_str(),
            ns_label,
            metrics.withdrawals_for(reason),
        );
    }

    output.push_str(
        "# HELP ferrum_gateway_trust_retired_transports_total Live gateway-to-mesh transports terminated by a trust withdrawal, by transport class. Counts connections, not requests or streams.\n",
    );
    output.push_str("# TYPE ferrum_gateway_trust_retired_transports_total counter\n");
    for kind in crate::proxy::mesh_trust_registry::MESH_TRANSPORT_KINDS {
        let _ = writeln!(
            output,
            "ferrum_gateway_trust_retired_transports_total{{transport=\"{}\"{}}} {}",
            kind.as_str(),
            ns_label,
            metrics.retired_for(kind),
        );
    }

    output.push_str(
        "# HELP ferrum_gateway_trust_admission_refusals_total Gateway-to-mesh connections refused because the accepted trust generation advanced while they were being established, by transport class.\n",
    );
    output.push_str("# TYPE ferrum_gateway_trust_admission_refusals_total counter\n");
    for kind in crate::proxy::mesh_trust_registry::MESH_TRANSPORT_KINDS {
        let _ = writeln!(
            output,
            "ferrum_gateway_trust_admission_refusals_total{{transport=\"{}\"{}}} {}",
            kind.as_str(),
            ns_label,
            metrics.refused_for(kind),
        );
    }
}

fn render_process_counter(output: &mut String, metric_name: &str, value: u64, ns_label: &str) {
    if ns_label.is_empty() {
        let _ = writeln!(output, "{metric_name} {value}");
    } else {
        let _ = writeln!(
            output,
            "{metric_name}{{{}}} {value}",
            namespace_label_body(ns_label)
        );
    }
}

fn render_process_gauge(output: &mut String, metric_name: &str, value: i64, ns_label: &str) {
    if ns_label.is_empty() {
        let _ = writeln!(output, "{metric_name} {value}");
    } else {
        let _ = writeln!(
            output,
            "{metric_name}{{{}}} {value}",
            namespace_label_body(ns_label)
        );
    }
}

fn namespace_label_body(ns_label: &str) -> &str {
    debug_assert!(ns_label.starts_with(','));
    ns_label.strip_prefix(',').unwrap_or(ns_label)
}

fn gateway_namespace_label(ns_label: &str) -> String {
    if ns_label.is_empty() {
        String::new()
    } else {
        format!(",gateway_{}", namespace_label_body(ns_label))
    }
}

/// Render a single histogram's buckets, sum, and count into the output buffer.
fn render_histogram(
    output: &mut String,
    metric_name: &str,
    proxy_id: &str,
    histogram: &HistogramBuckets,
    ns_label: &str,
) {
    let mut finite_total = 0;
    for (boundary, count) in histogram.cumulative_buckets() {
        finite_total = count;
        let _ = writeln!(
            output,
            "{}_bucket{{proxy_id=\"{}\",le=\"{}\"{}}} {}",
            metric_name, proxy_id, boundary, ns_label, count
        );
    }
    let total_count = histogram.rendered_total(finite_total);
    let sum = f64::from_bits(histogram.sum.load(Ordering::Relaxed));
    let _ = writeln!(
        output,
        "{}_bucket{{proxy_id=\"{}\",le=\"+Inf\"{}}} {}",
        metric_name, proxy_id, ns_label, total_count
    );
    let _ = writeln!(
        output,
        "{}_sum{{proxy_id=\"{}\"{}}} {:.2}",
        metric_name, proxy_id, ns_label, sum
    );
    let _ = writeln!(
        output,
        "{}_count{{proxy_id=\"{}\"{}}} {}",
        metric_name, proxy_id, ns_label, total_count
    );
}

fn render_ws_histogram(
    output: &mut String,
    key: &WsSessionKey,
    histogram: &HistogramBuckets,
    ns_label: &str,
) {
    let proxy_id = escape_label_value(&key.proxy_id);
    let mut finite_total = 0;
    for (boundary, count) in histogram.cumulative_buckets() {
        finite_total = count;
        let _ = writeln!(
            output,
            "ferrum_websocket_session_duration_ms_bucket{{proxy_id=\"{}\",result=\"{}\",direction=\"{}\",io_side=\"{}\",error_class=\"{}\",termination_reason=\"{}\",le=\"{}\"{}}} {}",
            proxy_id,
            key.result,
            key.direction,
            key.io_side,
            key.error_class,
            key.termination_reason,
            boundary,
            ns_label,
            count
        );
    }
    let total_count = histogram.rendered_total(finite_total);
    let sum = f64::from_bits(histogram.sum.load(Ordering::Relaxed));
    let labels = format!(
        "proxy_id=\"{}\",result=\"{}\",direction=\"{}\",io_side=\"{}\",error_class=\"{}\",termination_reason=\"{}\"",
        proxy_id, key.result, key.direction, key.io_side, key.error_class, key.termination_reason
    );
    let _ = writeln!(
        output,
        "ferrum_websocket_session_duration_ms_bucket{{{},le=\"+Inf\"{}}} {}",
        labels, ns_label, total_count
    );
    let _ = writeln!(
        output,
        "ferrum_websocket_session_duration_ms_sum{{{}{}}} {:.2}",
        labels, ns_label, sum
    );
    let _ = writeln!(
        output,
        "ferrum_websocket_session_duration_ms_count{{{}{}}} {}",
        labels, ns_label, total_count
    );
}

fn render_tls_source_fetch_histogram(
    output: &mut String,
    key: &TlsSourceFetchKey,
    histogram: &HistogramBuckets,
    ns_label: &str,
) {
    let scheme = escape_label_value(&key.scheme);
    let kind = escape_label_value(&key.kind);
    let mut finite_total = 0;
    for (boundary, count) in histogram.cumulative_buckets() {
        finite_total = count;
        let _ = writeln!(
            output,
            "ferrum_tls_source_fetch_duration_seconds_bucket{{scheme=\"{}\",kind=\"{}\",le=\"{}\"{}}} {}",
            scheme, kind, boundary, ns_label, count
        );
    }
    let total_count = histogram.rendered_total(finite_total);
    let sum = f64::from_bits(histogram.sum.load(Ordering::Relaxed));
    let _ = writeln!(
        output,
        "ferrum_tls_source_fetch_duration_seconds_bucket{{scheme=\"{}\",kind=\"{}\",le=\"+Inf\"{}}} {}",
        scheme, kind, ns_label, total_count
    );
    let _ = writeln!(
        output,
        "ferrum_tls_source_fetch_duration_seconds_sum{{scheme=\"{}\",kind=\"{}\"{}}} {:.6}",
        scheme, kind, ns_label, sum
    );
    let _ = writeln!(
        output,
        "ferrum_tls_source_fetch_duration_seconds_count{{scheme=\"{}\",kind=\"{}\"{}}} {}",
        scheme, kind, ns_label, total_count
    );
}

/// Process-wide tunables parsed during admission and published only from
/// [`Plugin::commit_background_tasks`] after the plugin-cache generation is
/// atomically installed. Construction and shared validation must not write
/// these into the live registry.
struct PrometheusMetricsTunables {
    render_cache_ttl_secs: u64,
    stale_entry_ttl_secs: u64,
    cache_invalidation_min_age_ms: u64,
    mesh_series_budget_per_family: usize,
    request_duration_buckets_ms: Vec<f64>,
    session_duration_buckets_ms: Vec<f64>,
    namespace: String,
}

pub struct PrometheusMetrics {
    registry: Arc<MetricsRegistry>,
    tunables: PrometheusMetricsTunables,
}

fn optional_u64(config: &Value, key: &str, default: u64) -> Result<u64, String> {
    match config.get(key) {
        Some(value) => value
            .as_u64()
            .ok_or_else(|| format!("prometheus_metrics: `{key}` must be an unsigned integer")),
        None => Ok(default),
    }
}

/// Read `mesh_series_budget_per_family`, rejecting `0` and values above the
/// documented ceiling. There is no unlimited mode: the budget always remains a
/// nonzero finite cap shared by ordinary identity series and CEL-derived keys.
fn optional_mesh_series_budget_per_family(config: &Value) -> Result<usize, String> {
    let value = optional_u64(
        config,
        "mesh_series_budget_per_family",
        DEFAULT_MESH_SERIES_BUDGET_PER_FAMILY as u64,
    )?;
    let min = MIN_MESH_SERIES_BUDGET_PER_FAMILY as u64;
    let max = MAX_MESH_SERIES_BUDGET_PER_FAMILY as u64;
    if !(min..=max).contains(&value) {
        return Err(format!(
            "prometheus_metrics: `mesh_series_budget_per_family` must be between \
             {min} and {max} (inclusive); 0 is rejected because the mesh series \
             budget has no unlimited mode"
        ));
    }
    usize::try_from(value).map_err(|_| {
        format!("prometheus_metrics: `mesh_series_budget_per_family` (\"{value}\") exceeds usize")
    })
}

/// Read an optional duration bucket layout: a non-empty array of at most
/// [`MAX_DURATION_BUCKETS`] finite, positive, strictly increasing millisecond
/// upper bounds. The implicit `+Inf` bucket is always appended at render time,
/// so it must not be listed.
fn optional_duration_buckets(
    config: &Value,
    key: &str,
    default: &[f64],
) -> Result<Vec<f64>, String> {
    let Some(value) = config.get(key) else {
        return Ok(default.to_vec());
    };
    let Some(items) = value.as_array() else {
        return Err(format!(
            "prometheus_metrics: `{key}` must be an array of bucket upper bounds in milliseconds"
        ));
    };
    if items.is_empty() || items.len() > MAX_DURATION_BUCKETS {
        return Err(format!(
            "prometheus_metrics: `{key}` must list between 1 and {MAX_DURATION_BUCKETS} bucket \
             upper bounds (the +Inf bucket is implicit)"
        ));
    }
    let mut bounds: Vec<f64> = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let Some(bound) = item.as_f64() else {
            return Err(format!(
                "prometheus_metrics: `{key}[{index}]` must be a number"
            ));
        };
        if !bound.is_finite() || bound <= 0.0 {
            return Err(format!(
                "prometheus_metrics: `{key}[{index}]` must be a finite number greater than 0"
            ));
        }
        if let Some(previous) = bounds.last()
            && bound <= *previous
        {
            return Err(format!(
                "prometheus_metrics: `{key}` must be strictly increasing; `{key}[{index}]` \
                 ({bound}) is not greater than the previous bound ({previous})"
            ));
        }
        bounds.push(bound);
    }
    Ok(bounds)
}

impl PrometheusMetrics {
    pub fn new(config: &Value, namespace: &str) -> Result<Self, String> {
        Self::new_with_registry(config, namespace, global_registry())
    }

    fn new_with_registry(
        config: &Value,
        namespace: &str,
        registry: Arc<MetricsRegistry>,
    ) -> Result<Self, String> {
        if !(config.is_object() || config.is_null()) {
            return Err("prometheus_metrics: config must be an object".to_string());
        }
        if let Some(config_obj) = config.as_object() {
            reject_unknown_keys(
                config_obj,
                "config",
                PROMETHEUS_METRICS_CONFIG_KEYS,
                "prometheus_metrics: `config`: ",
            )?;
        }
        if config.get("schema").is_some() || config.get("schema_ref").is_some() {
            return Err(
                "prometheus_metrics: `schema` / `schema_ref` is not supported \
                 (transaction-log schema customization applies only to log-shipping plugins; \
                 see docs/plugins.md)"
                    .to_string(),
            );
        }

        let render_cache_ttl_secs = optional_u64(
            config,
            "render_cache_ttl_seconds",
            DEFAULT_RENDER_CACHE_TTL_SECS,
        )?;
        let stale_entry_ttl_secs = optional_u64(
            config,
            "stale_entry_ttl_seconds",
            DEFAULT_STALE_TTL_NANOS / 1_000_000_000,
        )?;
        let cache_invalidation_min_age_ms = optional_u64(
            config,
            "cache_invalidation_min_age_ms",
            DEFAULT_CACHE_INVALIDATION_MIN_AGE_NANOS / 1_000_000,
        )?;
        let mesh_series_budget_per_family = optional_mesh_series_budget_per_family(config)?;
        let request_duration_buckets_ms = optional_duration_buckets(
            config,
            "request_duration_buckets_ms",
            DEFAULT_REQUEST_DURATION_BUCKETS_MS,
        )?;
        let session_duration_buckets_ms = optional_duration_buckets(
            config,
            "session_duration_buckets_ms",
            DEFAULT_SESSION_DURATION_BUCKETS_MS,
        )?;

        Ok(Self {
            registry,
            tunables: PrometheusMetricsTunables {
                render_cache_ttl_secs,
                stale_entry_ttl_secs,
                cache_invalidation_min_age_ms,
                mesh_series_budget_per_family,
                request_duration_buckets_ms,
                session_duration_buckets_ms,
                namespace: namespace.to_string(),
            },
        })
    }

    /// Construct against an isolated registry while exercising the production
    /// config wire-through. External unit tests use this to avoid racing the
    /// process-global registry when the test harness runs constructors in
    /// parallel.
    #[doc(hidden)]
    pub fn new_with_registry_for_test(
        config: &Value,
        namespace: &str,
        registry: Arc<MetricsRegistry>,
    ) -> Result<Self, String> {
        Self::new_with_registry(config, namespace, registry)
    }
}

#[async_trait]
impl Plugin for PrometheusMetrics {
    fn name(&self) -> &str {
        "prometheus_metrics"
    }

    fn is_authorize_plugin(&self) -> bool {
        false
    }

    fn uses_mesh_request_key(&self) -> bool {
        true
    }

    fn priority(&self) -> u16 {
        super::priority::PROMETHEUS_METRICS
    }

    fn lifecycle_hooks(&self) -> crate::plugins::PluginHooks {
        crate::plugins::PluginHooks::ON_REQUEST_RECEIVED | crate::plugins::PluginHooks::LOG
    }

    fn supported_protocols(&self) -> &'static [super::ProxyProtocol] {
        super::ALL_PROTOCOLS
    }

    /// Publish this generation's process-wide registry tunables.
    ///
    /// Infallible and idempotent, and reached only after the plugin cache has
    /// atomically installed the generation — so Admin/CP validation, file
    /// admission, and a rejected candidate never mutate the live render-cache
    /// policy, retained series, or namespace labels.
    fn commit_background_tasks(&self) {
        self.registry.configure(
            self.tunables.render_cache_ttl_secs,
            self.tunables.stale_entry_ttl_secs,
            self.tunables.cache_invalidation_min_age_ms,
            self.tunables.mesh_series_budget_per_family,
            &self.tunables.namespace,
        );
        self.registry.configure_duration_buckets(
            &self.tunables.request_duration_buckets_ms,
            &self.tunables.session_duration_buckets_ms,
        );
    }

    /// Reusable (issue #5583): pure observability. Its request-phase hooks
    /// mark the context as observed (a typed bit for HTTP, one metadata marker
    /// for streams); everything else it does is
    /// recording completed transactions. It takes no admission decision, holds
    /// no per-request budget, makes no external
    /// admission call, and never rejects — so nothing an elided CONNECT would
    /// have decided is lost. What reuse costs here is FIDELITY, not
    /// enforcement: one tunnel summary stands for every operation the tunnel
    /// carried, the same trade the relay already makes for the inner requests
    /// it byte-copies without ever parsing them.
    fn allows_hbone_inner_reuse(&self) -> bool {
        true
    }

    async fn on_request_received(&self, ctx: &mut RequestContext) -> PluginResult {
        // A typed context bit, not a metadata marker: the per-request hook
        // allocates nothing and touches no map. The gRPC message scanners read
        // it through `prometheus_helpers::request_observes_grpc_messages`.
        ctx.mark_prometheus_metrics_observed();
        PluginResult::Continue
    }

    async fn on_stream_connect(&self, ctx: &mut StreamConnectionContext) -> PluginResult {
        ctx.metadata.get_or_insert_with(Default::default).insert(
            prometheus_helpers::MESH_PROMETHEUS_METRICS_OBSERVED_METADATA.to_string(),
            "1".to_string(),
        );
        PluginResult::Continue
    }

    async fn on_stream_disconnect(&self, summary: &StreamTransactionSummary) {
        self.registry.record_stream(summary);
    }

    fn requires_ws_disconnect_hooks(&self) -> bool {
        true
    }

    async fn on_ws_disconnect(&self, ctx: &WsDisconnectContext) {
        self.registry.record_ws_session(ctx);
    }

    async fn log(&self, summary: &TransactionSummary) {
        self.registry.record(summary);
    }

    async fn log_with_mesh_key(
        &self,
        summary: &TransactionSummary,
        mesh_key: Option<&MeshRequestKey>,
    ) {
        self.registry.record_with_mesh_key(summary, mesh_key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time_compat::UtcTimestamp;
    use crate::tls::inventory::{
        TlsInventory, TlsInventoryEntry, TlsInventorySource, TlsInventoryState, TlsInventoryUsage,
    };

    fn mesh_summary() -> TransactionSummary {
        TransactionSummary {
            proxy_id: Some("orders".to_string()),
            proxy_name: Some("orders".to_string()),
            response_status_code: 200,
            latency_total_ms: 12.0,
            metadata: crate::plugins::MetadataMap::from_iter([
                ("mesh.source.workload".to_string(), "frontend".to_string()),
                (
                    "mesh.destination.workload".to_string(),
                    "orders".to_string(),
                ),
            ]),
            ..TransactionSummary::default()
        }
    }

    fn days_from_now(days: i64) -> UtcTimestamp {
        UtcTimestamp::now()
            .checked_add(::time::SignedDuration::days(days))
            .expect("test instant in range")
    }

    fn test_inventory(not_before: UtcTimestamp, not_after: UtcTimestamp) -> TlsInventory {
        TlsInventory {
            entries: vec![TlsInventoryEntry {
                id: "certificate-test".to_string(),
                material_kind: "certificate".to_string(),
                source: TlsInventorySource {
                    kind: "file".to_string(),
                    identifier: "/tmp/cert.pem".to_string(),
                    refreshable: true,
                    version: None,
                },
                state: TlsInventoryState::Loaded,
                used_by: vec![TlsInventoryUsage {
                    surface: "frontend_tls".to_string(),
                    role: "server_certificate".to_string(),
                    resource_type: "env".to_string(),
                    resource_id: "runtime".to_string(),
                    field: "FERRUM_FRONTEND_TLS_CERT".to_string(),
                }],
                subject: Some("CN=localhost".to_string()),
                issuer: Some("CN=localhost".to_string()),
                sans: vec!["dns:localhost".to_string()],
                not_before: Some(not_before),
                not_after: Some(not_after),
                days_until_expiry: Some(30),
                next_update: None,
                days_until_next_update: None,
                fingerprint_sha256: Some("abc123".to_string()),
                certificate_count: Some(1),
                crl_count: None,
                error: None,
            }],
        }
    }

    #[test]
    fn renders_tls_certificate_inventory_gauges() {
        let registry = MetricsRegistry::new();
        let not_before = days_from_now(-1);
        let not_after = days_from_now(30);
        let inventory = test_inventory(not_before, not_after);

        registry.refresh_tls_certificate_inventory(&inventory);
        let output = registry.render_uncached();

        assert!(output.contains("ferrum_tls_cert_expiry_seconds"));
        assert!(output.contains("ferrum_tls_cert_not_before_seconds"));
        assert!(output.contains("cert_id=\"certificate-test\""));
        assert!(output.contains("surface=\"frontend_tls\""));
        assert!(output.contains("source_kind=\"file\""));
    }

    #[test]
    fn renders_fixed_cardinality_oauth2_introspection_cache_metrics() {
        let registry = MetricsRegistry::new();
        registry.adjust_oauth2_introspection_cache_retention("active", 1, 512);
        registry.record_oauth2_introspection_cache_admission_skip("negative", "entry_count");
        registry.record_oauth2_introspection_cache_eviction("active", "capacity");
        registry.record_oauth2_introspection_cache_cleanup_work();

        let output = registry.render_uncached();
        assert!(output.contains("ferrum_oauth2_introspection_cache_entries{class=\"active\"} 1"));
        assert!(
            output
                .contains("ferrum_oauth2_introspection_cache_retained_bytes{class=\"active\"} 512")
        );
        assert!(output.contains(
            "ferrum_oauth2_introspection_cache_admission_skips_total{class=\"negative\",reason=\"entry_count\"} 1"
        ));
        assert!(output.contains(
            "ferrum_oauth2_introspection_cache_evictions_total{class=\"active\",reason=\"capacity\"} 1"
        ));
        assert!(output.contains("ferrum_oauth2_introspection_cache_cleanup_work_total 1"));
        let cache_samples = output
            .lines()
            .filter(|line| line.starts_with("ferrum_oauth2_introspection_cache_"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!cache_samples.contains("token="));
        assert!(!cache_samples.contains("digest="));
        assert!(!cache_samples.contains("subject="));
        assert!(!cache_samples.contains("endpoint="));
    }

    #[test]
    fn unchanged_tls_inventory_preserves_render_cache() {
        let registry = MetricsRegistry::new();
        let inventory = test_inventory(days_from_now(-1), days_from_now(30));
        registry.refresh_tls_certificate_inventory(&inventory);
        let _ = registry.render();
        let before = registry.render_cache.load_full();

        registry.refresh_tls_certificate_inventory(&inventory);
        let after = registry.render_cache.load_full();

        assert!(Arc::ptr_eq(&before, &after));
        assert!(after.is_some());
    }

    #[test]
    fn changed_or_removed_tls_inventory_invalidates_render_cache() {
        let registry = MetricsRegistry::new();
        let mut inventory = test_inventory(days_from_now(-1), days_from_now(30));
        registry.refresh_tls_certificate_inventory(&inventory);
        let _ = registry.render();

        inventory.entries[0].not_after = Some(days_from_now(60));
        registry.refresh_tls_certificate_inventory(&inventory);
        assert!(registry.render_cache.load().is_none());

        let _ = registry.render();
        registry.refresh_tls_certificate_inventory(&TlsInventory {
            entries: Vec::new(),
        });
        assert!(registry.render_cache.load().is_none());
        assert!(registry.tls_cert_gauges.is_empty());
    }

    #[test]
    fn recording_while_cache_is_invalid_does_not_replace_empty_arc() {
        let registry = MetricsRegistry::new();
        let before = registry.render_cache.load_full();
        registry.record_rate_limit_exceeded();
        let after = registry.render_cache.load_full();

        assert!(Arc::ptr_eq(&before, &after));
        assert!(after.is_none());
    }

    #[test]
    fn renders_tls_source_refresh_counters() {
        let registry = MetricsRegistry::new();
        registry.record_tls_source_refresh("file", "cert", "proxy_https", "rotated");

        let output = registry.render_uncached();

        assert!(output.contains("ferrum_tls_source_refresh_total"));
        assert!(output.contains("scheme=\"file\""));
        assert!(output.contains("kind=\"cert\""));
        assert!(output.contains("surface=\"proxy_https\""));
        assert!(output.contains("outcome=\"rotated\""));
    }

    #[test]
    fn renders_tls_source_fetch_metrics() {
        let registry = MetricsRegistry::new();
        registry.record_tls_source_fetch_duration("vault", "cert", 0.042);
        registry.record_tls_source_fetch_failure("vault", "cert", "secret");

        let output = registry.render_uncached();

        assert!(output.contains("ferrum_tls_source_fetch_duration_seconds_bucket"));
        assert!(output.contains("ferrum_tls_source_fetch_duration_seconds_sum"));
        assert!(output.contains("ferrum_tls_source_fetch_failures_total"));
        assert!(output.contains("scheme=\"vault\""));
        assert!(output.contains("kind=\"cert\""));
        assert!(output.contains("reason=\"secret\""));
    }

    #[test]
    fn renders_tls_cert_rotation_counters() {
        let registry = MetricsRegistry::new();
        registry.record_tls_cert_rotation("cert-a", "source_refresh", "success");

        let output = registry.render_uncached();

        assert!(output.contains("ferrum_tls_cert_rotations_total"));
        assert!(output.contains("cert_id=\"cert-a\""));
        assert!(output.contains("reason=\"source_refresh\""));
        assert!(output.contains("outcome=\"success\""));
    }

    #[test]
    fn disabled_mesh_metric_families_stop_recording_independently() {
        let registry = MetricsRegistry::new();
        let mut summary = mesh_summary();
        summary.metadata.insert(
            prometheus_helpers::MESH_METRICS_DISABLED_METADATA.to_string(),
            "request_count".to_string(),
        );

        registry.record(&summary);

        assert!(registry.mesh_request_counter.is_empty());
        assert_eq!(registry.mesh_request_duration_buckets.len(), 1);

        let registry = MetricsRegistry::new();
        summary.metadata.insert(
            prometheus_helpers::MESH_METRICS_DISABLED_METADATA.to_string(),
            "request_duration".to_string(),
        );
        registry.record(&summary);
        assert_eq!(registry.mesh_request_counter.len(), 1);
        assert!(registry.mesh_request_duration_buckets.is_empty());
    }

    #[test]
    fn metric_overrides_change_only_the_selected_rendered_family() {
        let registry = MetricsRegistry::new();
        let mut summary = mesh_summary();
        summary.metadata.insert(
            prometheus_helpers::MESH_REQUEST_COUNT_OVERRIDES_METADATA.to_string(),
            "m0;s0,4:edge;r11;".to_string(),
        );

        registry.record(&summary);
        let output = registry.render_uncached();
        let counter = output
            .lines()
            .find(|line| line.starts_with("ferrum_mesh_requests_total{"))
            .expect("mesh request counter");
        let duration = output
            .lines()
            .find(|line| line.starts_with("ferrum_mesh_request_duration_ms_count{"))
            .expect("mesh duration count");

        assert!(counter.contains("source_workload=\"edge\""), "{counter}");
        assert!(!counter.contains("response_flags="), "{counter}");
        assert!(
            duration.contains("source_workload=\"frontend\""),
            "{duration}"
        );
        assert!(duration.contains("response_flags="), "{duration}");
    }

    #[test]
    fn reenabled_mesh_metric_records_subsequent_transactions() {
        let registry = MetricsRegistry::new();
        let mut disabled = mesh_summary();
        disabled.metadata.insert(
            prometheus_helpers::MESH_METRICS_DISABLED_METADATA.to_string(),
            "request_count".to_string(),
        );
        registry.record(&disabled);
        registry.record(&mesh_summary());

        assert_eq!(registry.mesh_request_counter.len(), 1);
        assert_eq!(
            registry
                .mesh_request_counter
                .iter()
                .next()
                .expect("mesh counter")
                .value()
                .value
                .load(Ordering::Relaxed),
            1
        );
    }
}
