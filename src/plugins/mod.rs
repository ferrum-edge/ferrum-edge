//! Plugin system with a trait-based architecture.
//!
//! Plugins execute in priority order (lower number = runs first) through
//! lifecycle phases: `on_request_received` → `authenticate` → `authorize` →
//! `normalize_buffered_request_body_before_before_proxy` →
//! `validate_client_request_body_contract` →
//! `before_proxy` → backend-path policy enforcement →
//! deferred routing-header hooks → remaining deferred `before_proxy` hooks →
//! `transform_request_body` →
//! `on_final_request_body` → `dispatch_finalized_request_egress` →
//! `backend_admission` → `after_proxy` → `on_final_response_headers` →
//! `normalize_response_body` → `on_response_body` →
//! `transform_response_body` → `on_final_response_body` →
//! `on_response_committed` (buffered responses only) →
//! `on_response_stream_terminated` (streamed responses only) → `log` →
//! `on_ws_frame`.
//!
//! `on_final_response_headers` closes the `after_proxy` chain for the response
//! the proxy actually selected. It is the only response-side phase that runs
//! identically for streamed and buffered bodies after the headers are final, so
//! a plugin whose remaining work is decidable from status + headers completes it
//! there instead of stranding it behind `on_final_response_body`, which a
//! streaming response never reaches (`GHSA-pwcm-6rh8-f2gh`).
//!
//! `dispatch_finalized_request_egress` is irreversible outbound request egress
//! (`request_mirror`, `serverless_function`, `ai_federation`) after every
//! `on_final_request_body` hook accepted the request (`GHSA-4vr5-4wm3-x5xv`).
//! `backend_admission` runs last on the request side — after that egress phase,
//! immediately before the backend dispatch — so a rejected admission still skips
//! the actual upstream call but not the body or egress hooks that precede it.
//!
//! `validate_client_request_body_contract` is the CLIENT-contract phase and is
//! deliberately distinct from `on_final_request_body`, which is the
//! backend-contract phase. It observes the original client representation after
//! gateway-owned normalization (bounded `Content-Encoding` decoding) but before
//! any `before_proxy` or `transform_request_body` hook can add, remove, rename,
//! coerce, or replace fields, so a declared client contract cannot be satisfied
//! by gateway-synthesized data (`GHSA-896v-jx23-9g6p`).
//!
//! Each plugin declares which protocols it supports via `supported_protocols()`.
//! The `PluginCache` pre-filters plugins per protocol at config reload time
//! so the hot path does zero filtering.
//!
//! Enabled plugin configs that fail validation cause startup or config reload
//! publication to fail; the gateway keeps the last known-good plugin cache on
//! reload. Disabled plugin configs are not instantiated.

pub mod a2a_gateway;
pub mod access_control;
pub mod adaptive_concurrency;
pub mod ai_federation;
pub mod ai_prompt_compressor;
pub mod ai_prompt_shield;
pub mod ai_rate_limiter;
pub mod ai_request_guard;
pub mod ai_response_guard;
pub mod ai_semantic_cache;
pub mod ai_semantic_firewall;
pub mod ai_stream_router;
pub mod ai_token_metrics;
pub mod ai_tool_governor;
pub mod ai_transcript_audit;
pub mod api_chargeback;
pub mod api_chargeback_sink;
pub mod basic_auth;
pub mod body_validator;
pub mod bot_detection;
pub mod builtin_parity;
pub mod chargeback;
pub(crate) mod charged_decode;
pub mod compression;
pub mod config_contract;
pub mod correlation_id;
pub mod cors;
#[doc(hidden)]
pub mod early_route_total;
pub mod fault_injection;
pub mod geo_restriction;
pub mod graphql;
pub mod grpc_deadline;
pub mod grpc_method_router;
pub mod grpc_web;
pub mod hmac_auth;
pub mod http_logging;
pub mod ip_restriction;
pub mod jwks_auth;
pub mod jwt_auth;
pub mod kafka_logging;
pub mod key_auth;
pub mod ldap_auth;
pub mod load_testing;
pub mod loki_logging;
pub mod mcp_aggregate_sse;
pub mod mcp_gateway;
pub mod mcp_openapi_bridge;
pub mod mesh;
pub mod mesh_route_dispatch;
pub mod mtls_auth;
pub mod oauth2_introspection;
pub mod oidc_relying_party;
pub mod opa;
pub mod openapi_validator;
pub mod otel_tracing;
pub mod prometheus_metrics;
pub mod proxy_alerts;
pub mod rate_limiting;
pub mod request_deduplication;
pub mod request_mirror;
pub(crate) mod request_representation;
pub mod request_size_limiting;
pub mod request_termination;
pub mod request_transformer;
pub mod response_caching;
pub mod response_mock;
pub(crate) mod response_representation;
pub mod response_size_limiting;
pub mod response_transformer;
pub mod security_headers;
pub mod serverless_function;
pub mod soap_ws_security;
pub mod spec_expose;
pub mod sse;
pub mod statsd_logging;
pub mod stdout_logging;
pub mod tcp_connection_throttle;
pub mod tcp_logging;
pub mod transaction_debugger;
pub mod transaction_log_schema;
pub mod trigger;
pub mod udp_logging;
pub mod udp_rate_limiting;
pub mod utils;
pub mod waf;
pub mod ws_frame_logging;
pub mod ws_logging;
pub mod ws_message_size_limiting;
pub mod ws_rate_limiting;

pub use builtin_parity::{
    BUILTIN_PLUGIN_PARITY_META, BUILTIN_WEBSOCKET_FRAMING_PLUGINS, BuiltinPluginClassification,
    BuiltinPluginParityMeta, builtin_plugin_parity_meta,
};
pub use config_contract::PluginConfigContract;
pub use utils::PluginHttpClient;

use crate::time_compat::UtcTimestamp;
use async_trait::async_trait;
use http::HeaderMap;
use percent_encoding::percent_decode_str;
use serde::ser::{Serialize, SerializeMap};
use serde_json::Value;
use std::any::{Any, TypeId};
use std::collections::{HashMap, HashSet};

/// String-keyed metadata attached to a request, a stream session, or their
/// transaction summaries.
///
/// Keyed with `ahash`'s randomly seeded hasher rather than std's SipHash-1-3:
/// mesh telemetry stamps and reads a few dozen of these keys on every request,
/// and SipHash was about 5% of a mesh sidecar's CPU. The per-process random
/// seed keeps keys a peer can influence from being turned into collision
/// floods, as for the UDP session maps.
pub type MetadataMap = HashMap<String, String, ahash::RandomState>;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::LazyLock;
use std::sync::OnceLock;
use std::time::Duration;

use self::utils::runtime_bool_gate::GatePolicyStamp;
use crate::config::types::{
    BackendScheme, BackendTlsConfig, Consumer, DispatchKind, HttpFlavor, HttpWireTransport, Proxy,
    ResolvedPortOverride, RetryConfig, Upstream, UpstreamTarget,
};
use crate::consumer_index::ConsumerIndex;
use crate::modes::mesh::MeshTrafficDirection;
use crate::proxy::grpc_proxy::{
    GATEWAY_DEADLINE_EXCEEDED_MESSAGE, GATEWAY_DEADLINE_EXCEEDED_STATUS_HEADER,
};

/// Metadata key that holds the buffered request body for plugins that read it
/// as text.
pub(crate) const REQUEST_BODY_METADATA_KEY: &str = "request_body";

/// `metadata.clone()` without the buffered request body, which can be megabytes.
pub(crate) fn clone_metadata_without_request_body(metadata: &MetadataMap) -> MetadataMap {
    if !metadata.contains_key(REQUEST_BODY_METADATA_KEY) {
        return metadata.clone();
    }
    let mut cloned =
        MetadataMap::with_capacity_and_hasher(metadata.len(), metadata.hasher().clone());
    cloned.extend(
        metadata
            .iter()
            .filter(|(key, _)| key.as_str() != REQUEST_BODY_METADATA_KEY)
            .map(|(key, value)| (key.clone(), value.clone())),
    );
    cloned
}

/// Internal provenance marker set after a request-phase plugin has issued an
/// external operation whose result must not be replayed from an ambiguous
/// synthetic-response pipeline.
pub(crate) const EXTERNAL_OPERATION_COMPLETED_METADATA_KEY: &str =
    "ferrum:external_operation_completed";

/// Internal marker set when a request is committed to a synthetic rejection
/// before any external operation or backend dispatch could have started.
/// Ownership plugins consume it from `on_response_committed` to release this
/// request's exact local/distributed in-flight token safely.
pub(crate) const RELEASE_INFLIGHT_ON_COMMIT_METADATA_KEY: &str =
    "ferrum:release_dedup_inflight_on_commit";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JwtAuthAttributeValue {
    Scalar(String),
    StringList(Vec<String>),
}

/// Protocol categories that plugins can declare support for.
///
/// TLS/DTLS are transport-layer concerns — a plugin that works on TCP also
/// works on TCP+TLS, and similarly for UDP+DTLS. So we use 5 variants, not 7.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProxyProtocol {
    /// HTTP/1.1, HTTP/2, HTTP/3 (includes HTTPS — TLS is transport-layer)
    Http,
    /// gRPC / gRPCs (HTTP/2-based RPC)
    Grpc,
    /// WebSocket / WSS
    WebSocket,
    /// Raw TCP stream proxy (includes TLS termination/origination)
    Tcp,
    /// Raw UDP datagram proxy (includes DTLS termination/origination)
    Udp,
}

/// Client-facing transport that accepted a stream connection.
///
/// This is deliberately independent of [`BackendScheme`]: a DTLS frontend may
/// forward to a plain UDP backend, and a plain UDP frontend may originate DTLS
/// to its backend. Request triggers match this frontend fact, never the selected
/// backend transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StreamFrontendTransport {
    Tcp,
    Udp,
    Dtls,
}

/// All protocol variants, for plugins that support every protocol.
pub const ALL_PROTOCOLS: &[ProxyProtocol] = &[
    ProxyProtocol::Http,
    ProxyProtocol::Grpc,
    ProxyProtocol::WebSocket,
    ProxyProtocol::Tcp,
    ProxyProtocol::Udp,
];

/// HTTP-family protocols (HTTP, gRPC, WebSocket) — no raw stream support.
pub const HTTP_FAMILY_PROTOCOLS: &[ProxyProtocol] = &[
    ProxyProtocol::Http,
    ProxyProtocol::Grpc,
    ProxyProtocol::WebSocket,
];

/// HTTP + gRPC only (plugins that modify HTTP headers/body but not WebSocket frames).
pub const HTTP_GRPC_PROTOCOLS: &[ProxyProtocol] = &[ProxyProtocol::Http, ProxyProtocol::Grpc];

/// HTTP family + all stream protocols (TCP + UDP/DTLS). Used by plugins that
/// authenticate via TLS/DTLS client certificates across all transport types.
pub const HTTP_FAMILY_AND_STREAM_PROTOCOLS: &[ProxyProtocol] = &[
    ProxyProtocol::Http,
    ProxyProtocol::Grpc,
    ProxyProtocol::WebSocket,
    ProxyProtocol::Tcp,
    ProxyProtocol::Udp,
];

/// HTTP-only (single protocol).
pub const HTTP_ONLY_PROTOCOLS: &[ProxyProtocol] = &[ProxyProtocol::Http];

/// WebSocket-only (plugins that operate on WebSocket frames, not HTTP request/response).
pub const WS_ONLY_PROTOCOLS: &[ProxyProtocol] = &[ProxyProtocol::WebSocket];

/// Canonical metadata key for the request ID selected by the first configured
/// correlation-ID instance in lifecycle order.
///
/// Later instances retain their independently resolved values in
/// header-scoped slots and must not overwrite this consumer-facing key. The
/// first correlation instance claims ownership independently of any generic
/// metadata value an earlier custom plugin may have stored under this key.
pub const REQUEST_ID_METADATA_KEY: &str = "request_id";

/// Transaction-log metadata key set when the matched route rule's total
/// request deadline (`mesh_route_dispatch` `request_timeout_ms`, Gateway API
/// `HTTPRoute.rules[].timeouts.request`) produced the gateway-authored `504`.
/// Its value is a fixed phase literal: `before_dispatch` (the attempt had not
/// yet been handed to a backend — health-neutral), `dispatch` (the backend
/// held the cancelled attempt — charged to it), or `retry_backoff`
/// (health-neutral).
pub const ROUTE_REQUEST_TIMEOUT_METADATA_KEY: &str = "route_request_timeout";

/// Parser-level limits for one WebSocket relay direction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebSocketDirectionSizeLimits {
    /// Maximum payload bytes accepted in any one wire frame.
    pub max_frame_bytes: usize,
    /// Maximum payload bytes accepted after continuation reassembly.
    pub max_message_bytes: usize,
    /// RFC 6455 Close reason paired with code 1009 on either violation.
    pub close_reason: Arc<str>,
}

/// Parser-level limits contributed by a WebSocket size-policy plugin.
///
/// The relay combines every applicable instance before either peer is read,
/// so the strictest frame and reassembled-message ceilings are enforced by
/// tungstenite itself rather than by a post-reassembly `on_ws_frame` hook.
/// Each direction is combined independently: `client_to_backend` bounds the
/// client-side framer (frames the client sends), `backend_to_client` bounds
/// the backend-side framer (frames the backend sends).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebSocketSizeLimits {
    /// Limits applied to frames read from the client.
    pub client_to_backend: WebSocketDirectionSizeLimits,
    /// Limits applied to frames read from the backend.
    pub backend_to_client: WebSocketDirectionSizeLimits,
}

impl WebSocketSizeLimits {
    /// The limits that bound frames travelling in `direction`.
    pub fn for_direction(
        &self,
        direction: WebSocketFrameDirection,
    ) -> &WebSocketDirectionSizeLimits {
        match direction {
            WebSocketFrameDirection::ClientToBackend => &self.client_to_backend,
            WebSocketFrameDirection::BackendToClient => &self.backend_to_client,
        }
    }
}

/// gRPC-only (single protocol).
pub const GRPC_ONLY_PROTOCOLS: &[ProxyProtocol] = &[ProxyProtocol::Grpc];

/// TCP-only (raw stream plugins that do not apply to UDP/DTLS).
pub const TCP_ONLY_PROTOCOLS: &[ProxyProtocol] = &[ProxyProtocol::Tcp];

/// UDP-only (datagram-level plugins that do not apply to TCP or HTTP).
pub const UDP_ONLY_PROTOCOLS: &[ProxyProtocol] = &[ProxyProtocol::Udp];

/// Apply the pre-filtered initial-response header policy chain in configured
/// priority order.
///
/// The plugin cache builds this list once per proxy/protocol generation. Callers
/// at protocol-specific client boundaries (notably WebSocket handshakes) can
/// therefore enforce deterministic response policy without filtering or
/// allocating on the request path. Ordinary HTTP responses continue to use the
/// full `after_proxy` lifecycle.
pub fn apply_initial_response_header_policies(
    policy_plugins: &[Arc<dyn Plugin>],
    response_headers: &mut HashMap<String, String>,
) {
    for plugin in policy_plugins {
        plugin.apply_initial_response_header_policy(response_headers);
    }
}

/// Representation metadata that becomes invalid whenever a buffered response
/// transform replaces the client-visible bytes.
pub(crate) const TRANSFORM_INVALIDATED_RESPONSE_HEADERS: &[&str] = &[
    "accept-ranges",
    "content-range",
    "content-md5",
    "digest",
    "content-digest",
    "repr-digest",
    "etag",
    "last-modified",
    "delta-base",
    "im",
    "variant-key",
    "signature",
    "signature-input",
    "content-signature",
    "content-signature-input",
    "content-checksum",
    "x-goog-hash",
    "x-ms-content-crc64",
];

/// Open-ended response-header families invalidated by a representation rewrite.
///
/// Kept beside [`TRANSFORM_INVALIDATED_RESPONSE_HEADERS`] so response
/// transformers and trailer-policy declarations consume the same inventory.
pub(crate) const TRANSFORM_INVALIDATED_RESPONSE_HEADER_PREFIXES: &[&str] =
    &["x-amz-checksum-", "x-checksum-"];

fn starts_with_ascii_case_insensitive(value: &str, prefix: &str) -> bool {
    value
        .as_bytes()
        .get(..prefix.len())
        .is_some_and(|candidate| candidate.eq_ignore_ascii_case(prefix.as_bytes()))
}

fn is_transform_invalidated_response_header(name: &str) -> bool {
    TRANSFORM_INVALIDATED_RESPONSE_HEADERS
        .iter()
        .any(|header| name.eq_ignore_ascii_case(header))
        || TRANSFORM_INVALIDATED_RESPONSE_HEADER_PREFIXES
            .iter()
            .any(|prefix| starts_with_ascii_case_insensitive(name, prefix))
}

/// Whether buffered response bytes may be rewritten while preserving the
/// response status semantics.
///
/// A `206 Partial Content` body is only the selected range, not a complete
/// representation. A `226 IM Used` body is a delta whose interpretation
/// depends on `IM` and `Delta-Base`. Rewriting either body while removing its
/// representation metadata would leave the unchanged status incoherent. Keep
/// both response forms untouched.
///
/// # Layering
///
/// This is the *presentation* rule, and it is the second half of one decision,
/// not a competing one. The shared representation gate
/// ([`response_representation`]) runs first on every buffered path and answers
/// the security question — whether a configured body policy claims these bytes:
///
/// * A claimed fragment never reaches this predicate. The gate rejects it
///   ([`response_representation::RepresentationRejection::PartialRepresentation`]),
///   because the gateway cannot reconstruct the complete resource and must not
///   present a rewritten slice as one.
/// * An unclaimed fragment reaches this predicate, which keeps it untouched so
///   presentation transforms (compression, gRPC-Web framing) cannot rewrite a
///   body the unchanged status no longer describes.
///
/// So a `206` is never both silently forwarded past a configured redaction and
/// never relabeled as a complete `200`. Plugins additionally consult this
/// predicate for their own behavior on fragments; that use is unchanged.
pub(crate) fn response_body_rewrite_allowed(response_status: u16) -> bool {
    !matches!(response_status, 206 | 226)
}

/// Drop every response header that describes the *previous* bytes.
///
/// Validators (`ETag`, `Last-Modified`), digests/checksums (`Digest`,
/// `Content-Digest`, `Content-MD5`, vendor checksum families), content-bound
/// signatures, and range/delta metadata are all bound to a specific octet
/// sequence. Once the gateway changes the client-visible bytes, keeping them
/// would hand the client a validator for a representation it never receives —
/// corrupting cache revalidation and integrity checks.
///
/// This is deliberately shared rather than inlined: **every** point that changes
/// the client-visible bytes must invalidate identically. Today that is a
/// permitted body rewrite ([`finalize_response_body_transformation`]) and a
/// representation decode
/// ([`response_representation::install_decoded_response_body`]) — including a
/// decode whose transform phase then matches no rule, which still replaces
/// encoded bytes with identity bytes and so still invalidates.
pub(crate) fn invalidate_content_bound_response_headers(
    response_headers: &mut HashMap<String, String>,
) {
    response_headers.retain(|name, _| !is_transform_invalidated_response_header(name));
}

/// Finalize one successful buffered response-body transformation.
///
/// Every protocol path calls this immediately after replacing the bytes and
/// recomputing `Content-Length`. The lifecycle owns invalidation of upstream
/// validators, range metadata, integrity digests, and content-bound signatures
/// so an individual transformer cannot accidentally leave stale metadata. The
/// plugin-specific hook runs afterward and may attach metadata it recomputed
/// for the new representation. Returning `None` from the transform skips this
/// function, preserving untouched response semantics — except that a
/// representation *decode* invalidates at the decode itself (see
/// [`invalidate_content_bound_response_headers`]), because it has already
/// changed the client-visible octets whether or not a rule then matches.
pub(crate) fn finalize_response_body_transformation(
    plugin: &dyn Plugin,
    ctx: &mut RequestContext,
    response_headers: &mut HashMap<String, String>,
) {
    invalidate_content_bound_response_headers(response_headers);
    plugin.on_response_body_transformed(ctx, response_headers);
}

/// Ordered outcome of deterministic initial-response policy for a buffered
/// response whose hook-visible map also contains trailer compatibility fields.
///
/// `desired_headers` starts from genuine backend initial HEADERS, while
/// `observed_headers` starts from the merged header+trailer view passed to
/// `after_proxy`. After each hook, [`Self::record_after_proxy_plugin`] advances
/// the desired map: policy plugins apply directly to genuine initial-header
/// state, while any mutation made by another (including custom) plugin is
/// copied from the already-ordered real hook result. This preserves priority
/// overrides and multiple-instance ordering without rerunning hooks or scanning
/// the plugin chain at the client boundary.
#[derive(Debug, Clone)]
pub struct BufferedInitialResponseHeaderPolicyState {
    header_names: Arc<Vec<String>>,
    desired_headers: HashMap<String, String>,
    observed_headers: HashMap<String, String>,
    /// Application-trailer outcomes immediately before initial-header policy
    /// first changed each name. A later non-policy hook clears the entry and
    /// owns both visible copies. Otherwise a final policy set/override restores
    /// this pre-policy outcome on the trailer channel, while a final policy
    /// removal suppresses both compatibility-view copies.
    pre_policy_application_trailers: HashMap<String, Option<String>>,
}

/// Header provenance for an uncommitted response that may be replaced by the
/// request's absolute gRPC deadline.
///
/// The pristine map is captured before response hooks run. Completed gateway
/// hooks then advance `observed_headers` and record only fields they added or
/// changed. Deadline replacement rebuilds from that gateway-owned output rather
/// than trusting a backend value merely because its name resembles a known
/// decorator. This state exists only for deadline-bound buffered responses.
#[derive(Debug, Clone)]
struct BufferedDeadlineResponseHeaderProvenance {
    observed_headers: HashMap<String, String>,
    gateway_headers: HashMap<String, String>,
    /// The backend response's original `Set-Cookie` lines (newline-separated,
    /// captured before any trusted hook runs). `Set-Cookie` provenance is
    /// line-granular: a trusted hook (sticky-affinity injection,
    /// `oidc_relying_party`'s rolling session, ...) commonly APPENDS its cookie
    /// onto the backend's existing `Set-Cookie` value, which mutation tracking
    /// would otherwise record wholesale — dragging the backend cookie across a
    /// synthesized DEADLINE_EXCEEDED response. Only lines absent from this
    /// backend baseline are gateway-authored and may cross. Empty for gateway
    /// rejections (no backend contributed the response).
    backend_set_cookie_lines: Vec<String>,
    /// The pristine BACKEND header snapshot, captured before any trusted hook
    /// runs. `Set-Cookie` is not the only field a trusted hook APPENDS to: a
    /// route-level response `add` rule appends onto an existing backend value
    /// with a comma (`apply_route_header_transforms`), so a backend
    /// `x-meta: secret` plus a route `add` of `public` yields
    /// `x-meta: secret,public`. Mutation tracking sees only "the field changed"
    /// and would record the whole post-hook value, crediting the backend
    /// portion as gateway-authored and crossing it onto a synthesized
    /// DEADLINE_EXCEEDED response. This baseline lets
    /// [`Self::gateway_appended_value`] partition such a value and keep only the
    /// appended elements. Empty for gateway rejections, and retired per field
    /// once a trusted hook declares authoritative ownership of it (see
    /// [`Self::record_gateway_mutations`]).
    backend_headers: HashMap<String, String>,
}

/// Case-insensitive membership test for a borrowed owned-header-name slice.
/// Written as a loop rather than an iterator chain so no temporary is built on
/// the deadline-provenance path.
fn header_name_is_declared(declared: &[&str], name: &str) -> bool {
    for candidate in declared {
        if candidate.eq_ignore_ascii_case(name) {
            return true;
        }
    }
    false
}

impl BufferedDeadlineResponseHeaderProvenance {
    fn backend_response(headers: &HashMap<String, String>) -> Self {
        let observed_headers = Self::canonical_snapshot(headers);
        let backend_set_cookie_lines = Self::set_cookie_lines(observed_headers.get("set-cookie"));
        Self {
            backend_headers: observed_headers.clone(),
            observed_headers,
            gateway_headers: HashMap::new(),
            backend_set_cookie_lines,
        }
    }

    /// Rejection headers are gateway/plugin output rather than backend
    /// metadata. Their provenance is already known; later non-replacing hooks
    /// are tracked by mutation like buffered responses.
    fn gateway_rejection(headers: &HashMap<String, String>) -> Self {
        let observed_headers = Self::canonical_snapshot(headers);
        let gateway_headers = observed_headers.clone();
        Self {
            observed_headers,
            gateway_headers,
            // A gateway rejection has no backend contribution, so every
            // `Set-Cookie` line — and every element of every other field — is
            // gateway-authored.
            backend_set_cookie_lines: Vec::new(),
            backend_headers: HashMap::new(),
        }
    }

    /// Split a `Set-Cookie` header value into its individual cookie lines. The
    /// gateway stores multiple `Set-Cookie` values newline-joined (RFC 6265
    /// requires separate header lines downstream); this recovers each line so
    /// backend-vs-gateway provenance can be tracked per cookie.
    fn set_cookie_lines(value: Option<&String>) -> Vec<String> {
        value
            .map(|value| value.split('\n').map(str::to_string).collect())
            .unwrap_or_default()
    }

    /// Reduce a live `Set-Cookie` value to only its gateway-authored lines by
    /// dropping every line the backend originally supplied. Returns `None` when
    /// nothing gateway-authored remains, so the caller drops the header entirely
    /// rather than crossing a backend cookie onto the deadline response.
    ///
    /// Matching is by OCCURRENCE, not by value membership: each backend line is
    /// consumed at most once. A trusted hook may author a cookie line that is
    /// byte-for-byte identical to one the backend already sent (a deterministic
    /// affinity cookie, or a session refresh that reproduces the upstream
    /// value). Value-only filtering would drop every copy including the
    /// gateway's, leaving the client with no cookie at all on a deadline
    /// rebuild.
    ///
    /// The exact invariant this enforces is therefore: a line survives only to
    /// the extent the live value carries MORE occurrences of it than the backend
    /// baseline did. Every backend-supplied occurrence is always dropped; only
    /// the surplus a trusted hook added crosses onto the deadline response. A
    /// hook that re-appends a byte-identical copy of a backend line is
    /// consequently indistinguishable from having authored it — that copy is
    /// treated as gateway-authored, which is the deliberate trade for not
    /// silently destroying deterministic gateway cookies.
    ///
    /// Implemented by [`Self::gateway_surplus_value`], which partitions by
    /// per-line occurrence count in a single linear pass (cookie-line counts are
    /// tiny, and the whole path runs only for a deadline-tracked response).
    ///
    /// Surplus filtering is the APPEND defence, so it is deliberately NOT
    /// consulted for a field a trusted hook authoritatively OWNS. Ownership is
    /// declared only for whole-value REPLACEMENT writes, which leave no backend
    /// line underneath; [`Self::record_gateway_mutations`] credits those
    /// directly and retires this baseline instead of calling here, so a
    /// replacement followed by a gateway append cannot be mistaken for a bare
    /// append and lose the operator-configured cookie.
    fn gateway_set_cookie_value(&self, value: &str) -> Option<String> {
        if self.backend_set_cookie_lines.is_empty() {
            // No backend contributed to this response (a gateway rejection), so
            // every line is gateway-authored. Skips the partition below entirely.
            return Some(value.to_string());
        }
        Self::gateway_surplus_value(
            value,
            "\n",
            self.backend_set_cookie_lines.iter().map(String::as_str),
        )
    }

    /// The ordinary-header counterpart of [`Self::gateway_set_cookie_value`]:
    /// reduce a changed list-valued header to only the elements a trusted hook
    /// APPENDED beyond the backend baseline, comma being the RFC 9110 list
    /// separator that route-level `add` rules use.
    ///
    /// Without this partition, a route override adding `x-meta: public` on top
    /// of a backend `x-meta: secret` produced `secret,public`, and mutation
    /// tracking recorded that whole value as gateway-authored — so a gRPC
    /// deadline rebuild emitted the backend's `secret` even though the backend
    /// response itself was discarded.
    ///
    /// Occurrence semantics, the trade they make, and the reason surplus (not
    /// value membership) is the test are identical to
    /// [`Self::gateway_set_cookie_value`]; see that docstring. A pure
    /// replacement is unaffected: none of its elements match the baseline, so
    /// the entire new value is surplus. A header with no backend baseline (a
    /// field the gateway introduced, or a gateway rejection) is wholly
    /// gateway-authored.
    fn gateway_appended_value(&self, name: &str, value: &str) -> Option<String> {
        let Some(backend_value) = self.backend_headers.get(name) else {
            return Some(value.to_string());
        };
        Self::gateway_surplus_value(value, ",", backend_value.split(','))
    }

    /// Occurrence-surplus partition shared by the `Set-Cookie` (newline-joined
    /// lines) and ordinary list-valued (comma-joined elements) paths.
    ///
    /// An element survives only to the extent the live value carries MORE
    /// occurrences of it than the backend baseline supplied. Returns `None` when
    /// nothing gateway-authored remains, so the caller drops the field rather
    /// than crossing backend data onto the deadline response.
    ///
    /// Runs in a single linear pass over both sides. The backend baseline is
    /// folded into an occurrence BUDGET keyed by element, and each live element
    /// either consumes one unit of that budget (a backend-supplied occurrence,
    /// dropped) or is surplus (gateway-authored, kept). The earlier formulation
    /// re-split the live value once per element to recount how often the element
    /// appeared before it, which is O(n^2) in the element count — and the
    /// element count is backend-controlled, since a backend can return a
    /// comma-list header with arbitrarily many elements and any gateway append
    /// to that field then forces the scan. The budget is exactly equivalent:
    /// consuming one unit per occurrence drops the first `k` copies for a
    /// baseline count of `k` and keeps the rest, which is what the recount's
    /// `seen_before >= k` test computed.
    fn gateway_surplus_value<'a>(
        value: &str,
        separator: &str,
        backend_elements: impl Iterator<Item = &'a str>,
    ) -> Option<String> {
        let mut backend_budget: HashMap<&str, usize> = HashMap::new();
        for element in backend_elements {
            *backend_budget.entry(element).or_insert(0) += 1;
        }
        let mut gateway_elements = Vec::new();
        for element in value.split(separator) {
            match backend_budget.get_mut(element) {
                // Still covered by the backend baseline: this occurrence came
                // from the backend and must not cross onto the deadline response.
                Some(remaining) if *remaining > 0 => *remaining -= 1,
                _ => gateway_elements.push(element),
            }
        }
        (!gateway_elements.is_empty()).then(|| gateway_elements.join(separator))
    }

    /// Retire, from a list-valued field's backend baseline, ONE occurrence of
    /// each element a completed trusted hook authored itself.
    ///
    /// This is the element-granular counterpart of the whole-field baseline
    /// retirement performed by the owned branch of
    /// [`Self::record_gateway_mutations`], for hooks that APPEND a known,
    /// gateway-configured element set onto a value the backend may also have
    /// supplied (`grpc_web` writing `access-control-expose-headers` from its
    /// configured `expose_headers`).
    ///
    /// Such a hook cannot declare whole-field ownership: that would credit the
    /// backend-only tokens sharing the field. Nor can it rely on mutation
    /// tracking alone: a backend that pre-populates the identical combined list
    /// makes the write invisible, and the deadline rebuild then drops the
    /// operator-configured tokens. Reducing the BASELINE instead keeps the
    /// ordinary occurrence partition in charge — the authored elements become
    /// surplus and are credited, backend-only elements keep their baseline
    /// occurrence and are dropped — and it stays correct for every later append,
    /// which continues to partition against a baseline that still describes the
    /// backend-only remainder.
    ///
    /// One occurrence per authored element is retired, never all of them, so a
    /// backend that repeated a token cannot launder the extra copies. Comparison
    /// is trimmed and, for ordinary headers, ASCII-case-insensitive per RFC 9110
    /// token rules; `set-cookie` lines are compared exactly (cookie values are
    /// case-sensitive). Retiring an element the backend also sent is safe: the
    /// gateway writes that element on this request regardless, so it is
    /// gateway-authored output either way.
    fn retire_backend_authored_elements(&mut self, name: &str, authored: &[&str]) {
        if name == "set-cookie" {
            for element in authored {
                let element = element.trim();
                if let Some(index) = self
                    .backend_set_cookie_lines
                    .iter()
                    .position(|line| line.trim() == element)
                {
                    self.backend_set_cookie_lines.remove(index);
                }
            }
        }
        let separator = if name == "set-cookie" { "\n" } else { "," };
        // Scoped so the baseline borrow ends before `backend_headers` is mutated.
        let rebuilt = {
            let Some(baseline) = self.backend_headers.get(name) else {
                return;
            };
            let mut remaining = baseline.split(separator).collect::<Vec<_>>();
            for element in authored {
                let element = element.trim();
                let found = remaining.iter().position(|candidate| {
                    let candidate = candidate.trim();
                    if name == "set-cookie" {
                        candidate == element
                    } else {
                        candidate.eq_ignore_ascii_case(element)
                    }
                });
                if let Some(index) = found {
                    remaining.remove(index);
                }
            }
            (!remaining.is_empty()).then(|| remaining.join(separator))
        };
        match rebuilt {
            Some(baseline) => {
                self.backend_headers.insert(name.to_string(), baseline);
            }
            None => {
                self.backend_headers.remove(name);
            }
        }
    }

    fn canonical_snapshot(headers: &HashMap<String, String>) -> HashMap<String, String> {
        let mut entries = headers.iter().collect::<Vec<_>>();
        entries.sort_unstable_by_key(|(left, _)| *left);
        let mut canonical = HashMap::with_capacity(entries.len());
        for (name, value) in entries {
            let lowercase = name.to_ascii_lowercase();
            if name == &lowercase || !canonical.contains_key(&lowercase) {
                canonical.insert(lowercase, value.clone());
            }
        }
        canonical
    }

    /// `is_owned` is consulted per canonical (lowercase) field name and reports
    /// whether the completed hook authoritatively wrote that field. It is a
    /// predicate rather than a name slice so callers can answer from data they
    /// already hold — no owned-name `Vec`/`String` is materialized on the hot
    /// path (see [`RequestContext::record_deadline_owned_response_headers`]).
    fn record_gateway_mutations(
        &mut self,
        is_owned: impl Fn(&str) -> bool,
        headers: &HashMap<String, String>,
    ) {
        self.record_gateway_mutations_with_repartition(is_owned, |_| false, headers);
    }

    /// As [`Self::record_gateway_mutations`], plus `needs_repartition`: fields
    /// whose backend baseline this same recording just narrowed
    /// ([`Self::retire_backend_authored_elements`]) and which therefore must be
    /// re-partitioned even though their live value is byte-identical to what was
    /// last observed.
    ///
    /// The plain net-diff short-circuit is exactly the case the element
    /// recorder exists to defend: a backend that pre-populates the identical
    /// combined list leaves the gateway's write invisible, so without this the
    /// retired baseline is never consulted and the configured elements are
    /// dropped from the synthesized deadline response. A repartitioned field
    /// takes the occurrence-partition branch, never the owned branch, so
    /// backend-only elements sharing the field still cannot cross over.
    fn record_gateway_mutations_with_repartition(
        &mut self,
        is_owned: impl Fn(&str) -> bool,
        needs_repartition: impl Fn(&str) -> bool,
        headers: &HashMap<String, String>,
    ) {
        let current = Self::canonical_snapshot(headers);
        for (name, value) in &current {
            let owned = is_owned(name.as_str());
            let changed = self.observed_headers.get(name) != Some(value)
                || owned
                || needs_repartition(name.as_str());
            if !changed {
                continue;
            }
            if name == "set-cookie" && owned {
                // Ownership is declared ONLY for whole-value REPLACEMENT writes
                // (`response_transformer` `update` to `set-cookie`, a `rename`
                // whose destination is `set-cookie`, or an `add` that
                // re-inserted `set-cookie` into a slot a `remove` had cleared).
                // Appending sites — sticky-affinity injection — deliberately do
                // NOT declare ownership; they record through
                // `record_deadline_response_header_mutations` and stay on the
                // occurrence-partition branch below, so the backend's cookie can
                // never ride an append into gateway output.
                //
                // A replacement overwrites the entire field, so NO backend line
                // survives underneath it: the replacement's own value plus any
                // gateway append that follows it is wholly gateway-authored.
                // The baseline must therefore be retired unconditionally rather
                // than only when the surplus happens to be empty. Gating on
                // "zero surplus" inferred replacement-ness from the value shape,
                // which misreads a replacement FOLLOWED BY an append recorded
                // under one provenance record: the surplus branch credited only
                // the appended line, dropped the operator-configured replacement
                // cookie, and left a stale backend baseline that then filtered
                // later gateway appends matching the overwritten backend value.
                // Same rationale as `adopt_gateway_rejection`: once the backend
                // bytes are gone from the tracked map, the baseline no longer
                // describes it.
                self.gateway_headers.insert(name.clone(), value.clone());
                self.backend_set_cookie_lines = Vec::new();
                self.backend_headers.remove(name);
            } else if name == "set-cookie" {
                // `Set-Cookie` is line-granular: record only the gateway-authored
                // cookie lines so a hook that appends its cookie onto the
                // backend's existing value never drags the backend cookie into
                // gateway-owned output. When only backend lines remain, drop the
                // header from gateway output entirely.
                match self.gateway_set_cookie_value(value) {
                    Some(gateway_value) => {
                        self.gateway_headers.insert(name.clone(), gateway_value);
                    }
                    None => {
                        self.gateway_headers.remove(name);
                    }
                }
            } else if owned {
                // Ownership of an ordinary header is only ever declared for
                // WHOLE-VALUE gateway writes: unconditional replacements
                // (`update` rules and fired `rename` destinations) and `add`
                // rules that actually INSERTED into an absent slot (the
                // add-after-remove sequence, where the final map can be
                // byte-identical to the backend's). An `add` that appended onto
                // an existing value is deliberately NOT declared owned — it
                // stays on the append-partition branch below. So the whole
                // configured value is gateway output. Retire this field's
                // backend baseline for the same reason as the `set-cookie`
                // branch above — the backend value was overwritten, and leaving
                // a stale baseline would make a later append partition against
                // data no longer in the response.
                self.gateway_headers.insert(name.clone(), value.clone());
                self.backend_headers.remove(name);
            } else {
                // A mutation-detected change may be an append rather than a
                // replacement (a route-level `add` rule appends onto the
                // existing backend value with a comma). Credit only the
                // appended elements so the backend portion never crosses onto a
                // synthesized DEADLINE_EXCEEDED response.
                match self.gateway_appended_value(name, value) {
                    Some(gateway_value) => {
                        self.gateway_headers.insert(name.clone(), gateway_value);
                    }
                    None => {
                        self.gateway_headers.remove(name);
                    }
                }
            }
        }
        for name in self.observed_headers.keys() {
            if !current.contains_key(name) {
                self.gateway_headers.remove(name);
            }
        }
        self.observed_headers = current;
    }

    fn retain_gateway_output(&mut self, headers: &mut HashMap<String, String>) {
        let preserve_origin_vary = headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("vary")
                && value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("origin"))
        });

        // `gateway_headers` already holds only gateway-authored output, so this
        // strip governs gateway-produced values, not backend leakage. It removes
        // transport/framing fields and stale cache/representation metadata that
        // must never ride a synthesized DEADLINE_EXCEEDED response. `set-cookie`
        // is deliberately absent: a trusted hook (e.g. `oidc_relying_party`'s
        // refreshed session cookie or sticky-affinity injection) authors it
        // precisely so the client applies the update. Every backend-supplied
        // cookie OCCURRENCE is dropped before a value reaches `gateway_headers`,
        // even when a hook APPENDS its cookie onto the backend value —
        // `record_gateway_mutations` keeps only the surplus beyond the backend
        // baseline (see `gateway_set_cookie_value`) — so retaining
        // gateway-authored `set-cookie` cannot re-open backend cookie leakage.
        // The one deliberate exception is documented there: a trusted hook that
        // re-appends a byte-identical copy of a backend line is credited with
        // authoring that copy, because the alternative destroys deterministic
        // gateway cookies. The other way a cookie reaches `gateway_headers` is an
        // owned whole-value REPLACEMENT, which by definition left no backend line
        // underneath and retires the baseline; the appending proxy-core sites do
        // not declare ownership, so they cannot reach that branch.
        // Ordinary list-valued headers get the same treatment through
        // `gateway_appended_value`: a route-level `add` rule appends onto the
        // backend value with a comma, so only the appended elements reach
        // `gateway_headers` and the backend portion never crosses here either.
        // `x-grpc-web` is gRPC-Web framing regenerated by the deadline error
        // response; a completed hook must not overwrite the canonical
        // `x-grpc-web: 1` (the buffered replacement extends the generated error
        // headers with this retained map before finalization captures the
        // value), so it is stripped here like the other framing fields.
        *headers = self.gateway_headers.clone();
        headers.retain(|name, _| {
            ![
                "accept-ranges",
                "age",
                "authorization",
                "cache-control",
                "cdn-cache-control",
                "connection",
                "content-digest",
                "content-encoding",
                "content-language",
                "content-length",
                "content-location",
                "content-md5",
                "content-range",
                "content-type",
                "cookie",
                "digest",
                "etag",
                "expires",
                "grpc-accept-encoding",
                "grpc-encoding",
                "grpc-message",
                "grpc-previous-rpc-attempts",
                "grpc-retry-pushback-ms",
                "grpc-status",
                "grpc-status-details-bin",
                "keep-alive",
                "last-modified",
                "pragma",
                "proxy-authenticate",
                "proxy-authorization",
                "proxy-connection",
                "proxy-status",
                "repr-digest",
                "retry-after",
                "surrogate-control",
                "te",
                "trailer",
                "transfer-encoding",
                "upgrade",
                "www-authenticate",
                "x-grpc-web",
                "vary",
                "warning",
            ]
            .contains(&name.as_str())
        });
        if preserve_origin_vary {
            headers.insert("vary".to_string(), "Origin".to_string());
        }
        self.observed_headers = Self::canonical_snapshot(headers);
    }

    /// Transition an in-flight buffered-response provenance into a gateway
    /// rejection without discarding decorations that completed hooks already
    /// recorded. The rejection headers are freshly generated gateway output, so
    /// they join `gateway_headers`, while previously recorded gateway output
    /// (correlation, CORS, ...) is preserved for a terminal deadline rebuild.
    /// The observed baseline resets to the rejection headers so any non-replacing
    /// reject hook that runs next is tracked by mutation. When no gateway output
    /// was recorded yet, `gateway_headers` is empty and this is identical to
    /// starting a fresh [`Self::gateway_rejection`].
    ///
    /// # Why the backend baselines are retired here
    ///
    /// (The reasoning below is written for `backend_set_cookie_lines`; it
    /// applies verbatim to the `backend_headers` append baseline, which is
    /// captured from the same discarded backend map.)
    ///
    /// `headers` is a gateway-authored REPLACEMENT map, never the mutated
    /// backend response map. Every caller of
    /// [`RequestContext::begin_rejection_deadline_response_header_provenance`]
    /// reaches it with either a freshly constructed map, a
    /// `PluginResult::Reject{,Binary}` header map lifted out by
    /// `plugin_result_into_reject_parts`, or gateway-synthesized error headers.
    /// The two sites whose caller-supplied map has backend lineage
    /// (`apply_plugin_rejection_response` and
    /// `apply_reject_after_proxy_and_synthetic_body_hooks`) both run
    /// `rebuild_plugin_rejection_response_headers` first, which does
    /// `response_headers.clear()` before re-populating from the rejection parts.
    /// So no backend-sent header survives into this transition.
    ///
    /// That makes `backend_set_cookie_lines` — the baseline captured from the
    /// BACKEND response map in [`Self::backend_response`] — no longer a
    /// description of the map being tracked. Continuing to filter against it
    /// misattributed authorship: a rejection that intentionally sets
    /// `Set-Cookie: X` while the discarded backend response happened to have
    /// sent a byte-identical `Set-Cookie: X` scored zero surplus occurrences and
    /// was dropped, so a later gRPC-deadline rebuild silently discarded an
    /// authored rejection/session cookie.
    ///
    /// Retiring the baseline does not weaken the leak boundary. It is the
    /// buffered path's [`Self::record_gateway_mutations`] that defends against
    /// backend cookies, and it still holds the baseline for as long as the
    /// backend map is the response. A backend-only `Set-Cookie` can only reach a
    /// deadline response by being present in some map, and after this transition
    /// the backend map is gone — the response is rebuilt from the rejection.
    /// Keeping a stale baseline could therefore only produce further false
    /// drops, never prevent a real leak.
    fn adopt_gateway_rejection(&mut self, headers: &HashMap<String, String>) {
        let rejection = Self::canonical_snapshot(headers);
        for (name, value) in &rejection {
            self.gateway_headers.insert(name.clone(), value.clone());
        }
        // The backend response map has been replaced wholesale by gateway
        // output, so neither the backend cookie baseline nor the backend
        // header baseline describes what is being tracked. Retire both,
        // matching [`Self::gateway_rejection`], so hooks that run after this
        // transition are credited for what they actually author on the
        // rejection map.
        self.backend_set_cookie_lines = Vec::new();
        self.backend_headers = HashMap::new();
        self.observed_headers = rejection;
    }

    fn sync_terminal_headers(&mut self, headers: &HashMap<String, String>) {
        self.observed_headers = Self::canonical_snapshot(headers);
    }
}

impl BufferedInitialResponseHeaderPolicyState {
    /// Build state from cache-prefiltered policy names. Returns `None` when no
    /// initial-response policy is configured, leaving ordinary buffered paths
    /// allocation-free.
    pub fn new(
        header_names: Arc<Vec<String>>,
        initial_headers: &HashMap<String, String>,
        merged_headers: &HashMap<String, String>,
    ) -> Option<Self> {
        if header_names.is_empty() {
            return None;
        }
        Some(Self {
            desired_headers: Self::select_headers(&header_names, initial_headers),
            observed_headers: Self::select_headers(&header_names, merged_headers),
            pre_policy_application_trailers: HashMap::new(),
            header_names,
        })
    }

    fn select_headers(
        header_names: &[String],
        source: &HashMap<String, String>,
    ) -> HashMap<String, String> {
        let mut selected = HashMap::with_capacity(header_names.len());
        for name in header_names {
            if let Some(value) = Self::header_value_ci(source, name) {
                selected.insert(name.clone(), value.clone());
            }
        }
        selected
    }

    fn header_value_ci<'a>(headers: &'a HashMap<String, String>, name: &str) -> Option<&'a String> {
        headers.get(name).or_else(|| {
            headers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value)
        })
    }

    fn remove_header_ci(headers: &mut HashMap<String, String>, name: &str) {
        headers.retain(|key, _| !key.eq_ignore_ascii_case(name));
    }

    /// Select the effective value after one hook and canonicalize every
    /// case-insensitive spelling to the cache-owned lowercase name. If a later
    /// plugin inserted a differently-cased duplicate alongside the previously
    /// observed canonical entry, the changed value is the mutation that wins.
    fn canonicalize_header_after_mutation(
        headers: &mut HashMap<String, String>,
        name: &str,
        observed: Option<&str>,
    ) -> Option<String> {
        let current = headers
            .get(name)
            .filter(|value| observed != Some(value.as_str()))
            .cloned()
            .or_else(|| {
                headers
                    .iter()
                    .filter(|(key, value)| {
                        key.as_str() != name
                            && key.eq_ignore_ascii_case(name)
                            && observed != Some(value.as_str())
                    })
                    .min_by(|(left, _), (right, _)| left.cmp(right))
                    .map(|(_, value)| value.clone())
            })
            .or_else(|| Self::header_value_ci(headers, name).cloned());

        Self::remove_header_ci(headers, name);
        if let Some(value) = current.as_ref() {
            headers.insert(name.to_string(), value.clone());
        }
        current
    }

    /// Advance the genuine-initial-header outcome after one real hook has run.
    /// Values are cloned only when a hook actually changes a policy-owned name.
    pub fn record_after_proxy_plugin(
        &mut self,
        plugin: &dyn Plugin,
        response_headers: &mut HashMap<String, String>,
    ) {
        if plugin.is_initial_response_header_policy() {
            plugin.apply_initial_response_header_policy(&mut self.desired_headers);
            for name in self.header_names.iter() {
                let previous_value = self.observed_headers.get(name).cloned();
                let desired_value = self.desired_headers.get(name).cloned();
                if previous_value != desired_value {
                    self.pre_policy_application_trailers
                        .entry(name.clone())
                        .or_insert(previous_value.clone());
                    Self::remove_header_ci(response_headers, name);
                    if let Some(value) = desired_value.as_ref() {
                        response_headers.insert(name.clone(), value.clone());
                    }
                }
                let current = Self::canonicalize_header_after_mutation(
                    response_headers,
                    name,
                    previous_value.as_deref(),
                );
                match current {
                    Some(value) => {
                        self.observed_headers.insert(name.clone(), value);
                    }
                    None => {
                        self.observed_headers.remove(name);
                    }
                }
            }
            return;
        }

        self.record_later_response_header_mutations(response_headers);
    }

    /// Advance policy-owned initial-header state after a later response phase
    /// changes representation metadata. Body transforms run after the ordered
    /// `after_proxy` chain, so their final edits and removals must remain
    /// authoritative when the buffered response is split back onto the wire.
    pub fn record_later_response_header_mutations(
        &mut self,
        response_headers: &mut HashMap<String, String>,
    ) {
        for name in self.header_names.iter() {
            let observed = self.observed_headers.get(name).cloned();
            let current = Self::canonicalize_header_after_mutation(
                response_headers,
                name,
                observed.as_deref(),
            );
            if observed == current {
                continue;
            }
            match current {
                Some(value) => {
                    self.desired_headers.insert(name.clone(), value.clone());
                    self.observed_headers.insert(name.clone(), value);
                    self.pre_policy_application_trailers.remove(name);
                }
                None => {
                    self.desired_headers.remove(name);
                    self.observed_headers.remove(name);
                    self.pre_policy_application_trailers.remove(name);
                }
            }
        }
    }

    /// Return the pre-policy application-trailer outcome and whether the final
    /// policy keeps this name in genuine initial headers. Reconciliation uses
    /// the presence flag to distinguish a final set/override from a removal;
    /// `None` leaves the ordinary merged-view outcome authoritative.
    pub fn application_trailer_initial_response_policy_outcome(
        &self,
        name: &str,
    ) -> Option<(Option<&str>, bool)> {
        let pre_policy_value = self.pre_policy_application_trailers.get(name)?;
        Some((
            pre_policy_value.as_deref(),
            self.desired_headers.contains_key(name),
        ))
    }

    /// Apply the final ordered policy-owned fields to genuine initial HEADERS.
    pub fn apply_to_initial_headers(&self, response_headers: &mut HashMap<String, String>) {
        for name in self.header_names.iter() {
            Self::remove_header_ci(response_headers, name);
            if let Some(value) = self.desired_headers.get(name) {
                response_headers.insert(name.clone(), value.clone());
            }
        }
    }
}

/// Whether a plugin can replace a buffered response body, and under what
/// allocation contract (GHSA-pwcm-6rh8-f2gh).
///
/// A replacement body is allocated by the plugin, not by the gateway, so the
/// buffered phases reserve a covering window before invoking a producer and the
/// producer must build inside a ceiling-bounded sink. Both of those cost
/// something — a window is a whole per-response ceiling held for the length of
/// the phase — so a chain that cannot produce should pay neither. This is that
/// declaration, and its default is fail-closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseBodyProduction {
    /// This plugin never returns `Some` from `normalize_response_body_with_context`
    /// or `transform_response_body[_with_context]`. No window is reserved on its
    /// account; if it nevertheless returns bytes, the phase fails closed rather
    /// than installing an allocation nothing reserved for.
    Never,
    /// This plugin can replace the body and constructs every replacement through
    /// a materialisation bounded by the per-response retained ceiling
    /// (`BoundedResponseBodySink` / `bounded_json_vec`), so an over-ceiling
    /// output is refused while it is being written.
    BoundedByRetainedCeiling,
    /// The gateway cannot prove either of the above — an out-of-tree plugin. It
    /// is treated as potentially rewriting AND potentially unbounded: a window
    /// is reserved for it, and the phase refuses to invoke it, because invoking
    /// it is what would let it allocate without a bound.
    Undeclared,
}

impl ResponseBodyProduction {
    /// Whether a window must be reserved on this plugin's account.
    pub fn may_replace_response_body(self) -> bool {
        !matches!(self, Self::Never)
    }
}

/// How far a plugin's response-header policy binds the response TRAILER
/// section.
///
/// `after_proxy` and every buffered response-header phase see only the INITIAL
/// header map. On protocol paths that forward backend trailers after those
/// phases (buffered and streaming native HTTP/3), a backend trailer carrying a
/// governed field name re-opens the policy those phases applied — the classic
/// case is a `security_headers` removal that was a no-op on the initial map
/// because the backend only ever sent the field as a trailer, so no
/// observed-mutation diff can see it.
///
/// This is a config-time declaration: the plugin cache unions it once per
/// reload so the request path reads a precomputed name list instead of scanning
/// the chain.
#[derive(Debug, Clone, Copy)]
pub enum ResponseTrailerPolicy<'a> {
    /// This plugin applies no response-header policy a backend trailer could
    /// re-open. Correct for observers (logging), authentication, and
    /// authorization plugins — and the default, because realized response-header
    /// mutations are reconciled per request regardless of this declaration.
    None,
    /// Policy is limited to these canonical lowercase field names. Backend
    /// trailers carrying one of them are dropped; every other trailer field is
    /// forwarded unchanged.
    Names(&'a [String]),
    /// Exact names plus case-insensitive ASCII prefixes. Use when the sanitizer
    /// owns an open-ended family together with discrete fields outside it —
    /// CORS removes every `access-control-*` response header and also rewrites
    /// `vary`. A trailer whose name equals any `names` entry or starts with any
    /// `prefixes` entry is dropped; every other trailer field is forwarded.
    NamesAndPrefixes {
        names: &'a [String],
        prefixes: &'a [String],
    },
    /// The governed field set is not enumerable at config time. The built-in
    /// example is `response_transformer`, whose route-override rules are
    /// published at request time. Trailer-forwarding paths fail closed and drop
    /// the whole backend trailer section.
    Unbounded,
    /// Same non-enumerable governed field set as [`Self::Unbounded`], but the
    /// plugin only *applies* it to some requests. The plugin cache keeps these
    /// instances in a small per-proxy list instead of folding them into the
    /// unconditional capability bit, and trailer-forwarding paths ask
    /// [`Plugin::request_applies_unbounded_response_trailer_policy`] once the
    /// request context is fully populated.
    ///
    /// The built-in example is `waf`: an enforcing response-header
    /// configuration governs trailers it cannot inspect, but a request matched
    /// by `global_exemptions` never reaches a WAF response-header scan at all,
    /// so dropping its trailers would be enforcement the operator disabled.
    /// Whether a request is exempt can depend on the authenticated consumer, so
    /// this arm must never be resolved before authentication.
    RequestConditionalUnbounded,
}

/// Shared one-element declaration for the plugins whose `after_proxy` echoes
/// the gateway-authored `traceparent` (`otel_tracing`, and `workload_metrics`
/// when it is the mesh tracing plugin). Built once per process so both can hand
/// out a bounded slice with no per-request allocation.
pub(crate) static TRACEPARENT_RESPONSE_POLICY_NAMES: std::sync::LazyLock<Vec<String>> =
    std::sync::LazyLock::new(|| vec!["traceparent".to_string()]);

/// How plugin construction or validation failures affect cache publication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PluginFailurePolicy {
    /// Reject startup/reload instead of serving without the configured plugin.
    FailClosed,
    /// Reject reload publication so callers continue serving the last cache.
    /// Startup also rejects because there is no previous cache to keep.
    KeepLastKnownGood,
    /// Log the construction failure and omit the plugin from the published cache.
    OptionalFailOpen,
}

/// Cold-path plugin registration metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PluginRegistration {
    pub name: &'static str,
    pub failure_policy: PluginFailurePolicy,
}

const fn builtin_plugin(
    name: &'static str,
    failure_policy: PluginFailurePolicy,
) -> PluginRegistration {
    PluginRegistration {
        name,
        failure_policy,
    }
}

/// Direction of a UDP datagram being proxied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpDatagramDirection {
    ClientToBackend,
    BackendToClient,
}

/// Context for per-datagram UDP plugin hooks.
///
/// Passed to `on_udp_datagram` for every datagram when at least one plugin
/// on the proxy opts in via `requires_udp_datagram_hooks()`. Fired in both
/// directions: client→backend (before forwarding) and backend→client (before
/// relaying the response to the client).
pub struct UdpDatagramContext<'a> {
    /// Canonical client IP identity. IPv4-mapped IPv6 is normalized once when
    /// the UDP/DTLS session is created so per-datagram hooks only clone this Arc.
    pub client_ip: Arc<str>,
    /// The same canonical client identity as a typed address, computed once
    /// per session alongside [`Self::client_ip`], so a hook that keys or masks
    /// by address (for example `udp_rate_limiting`'s IPv6 prefix grouping)
    /// never re-parses or re-allocates per datagram.
    pub client_ip_addr: std::net::IpAddr,
    pub proxy_id: Arc<str>,
    pub proxy_name: Option<Arc<str>>,
    pub listen_port: u16,
    pub datagram_size: usize,
    pub direction: UdpDatagramDirection,
    /// Datagram payload bytes, borrowed for the duration of the hook call so
    /// there is no per-datagram allocation. For plain UDP these are the raw
    /// wire bytes; for DTLS-terminated sessions they are the decrypted
    /// application plaintext; for passthrough they are the encrypted wire
    /// bytes. `payload_kind` disambiguates so content-inspecting plugins know
    /// whether L7 scanning is meaningful.
    pub payload: &'a [u8],
    /// Nature of `payload`.
    pub payload_kind: StreamBytesKind,
    /// Optional sink for recording session-scoped metadata (e.g. WAF signature
    /// hits) onto the UDP/DTLS stream transaction summary. The per-datagram
    /// context is immutable and short-lived, so a plugin that wants its findings
    /// logged writes them here; the proxy backs it with the session metadata map
    /// that `build_udp_stream_summary` / `build_dtls_stream_summary` read at
    /// disconnect. `None` when there is no session map to attach to (or in tests).
    pub metadata_sink: Option<UdpMetadataSink<'a>>,
    /// `true` only for the first client→backend datagram of a session whose
    /// `on_stream_connect` admission chain already ran for it: the packet that
    /// opened a plain-UDP session (the proxy runs this hook on it during
    /// session setup, after admission evaluated the same packet), and the first
    /// decrypted application datagram of a terminating-DTLS session (admitted
    /// at handshake accept). A plugin that makes one first-contact decision in
    /// both hooks (for example a fault-injection abort roll) must not decide it
    /// a second time here. `false` for every later datagram and for every
    /// backend→client datagram.
    pub admission_datagram: bool,
}

/// Sink for recording session-scoped metadata from the per-datagram UDP/DTLS
/// hook (see [`UdpDatagramContext::metadata_sink`]).
///
/// `on_udp_datagram` receives an immutable, per-datagram context, so unlike the
/// TCP `on_stream_connect` path it cannot mutate a `StreamConnectionContext` to
/// attach `waf.*` fields. This sink bridges that gap: the proxy backs it with the
/// session's metadata map, so a recorded field rides the stream transaction
/// summary out to every logging sink at disconnect — independent of
/// `log_to_stdout`, matching the TCP behavior.
#[derive(Clone, Copy)]
pub struct UdpMetadataSink<'a> {
    map: &'a std::sync::Mutex<MetadataMap>,
}

impl<'a> UdpMetadataSink<'a> {
    /// Wrap a session metadata map as a sink.
    pub fn new(map: &'a std::sync::Mutex<MetadataMap>) -> Self {
        Self { map }
    }

    /// Atomically read-modify-write the session metadata map under one lock.
    ///
    /// Inspecting plugins use this to *merge* per-datagram findings across a
    /// session rather than overwrite them — e.g. union the matched rule ids and
    /// keep the highest severity seen — so a later, lower-severity datagram
    /// cannot erase earlier hits (last-write-wins). Holding the lock across the
    /// whole read-modify-write also keeps the concurrent bidirectional datagram
    /// tasks from racing on the same key.
    pub fn update<F: FnOnce(&mut MetadataMap)>(&self, f: F) {
        let mut map = self
            .map
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        f(&mut map);
    }
}

/// Verdict from a per-datagram UDP plugin hook.
///
/// Unlike HTTP plugins which return status codes and bodies, UDP datagrams
/// are silently dropped when rate limited — standard UDP behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpDatagramVerdict {
    /// Forward the datagram to its destination.
    Forward,
    /// Silently drop the datagram (standard UDP flood mitigation).
    Drop,
}

/// Nature of the opening stream bytes (TCP) or datagram payload (UDP) handed to
/// a stream-aware inspection plugin such as the WAF.
///
/// Content inspection (L7 signature scanning) is only meaningful on plaintext
/// application bytes — either raw plaintext on the wire, or bytes the proxy
/// recovered after terminating TLS/DTLS. Passthrough proxies forward ciphertext
/// the gateway never decrypts, so only transport-shape checks (e.g. validating a
/// TLS ClientHello) are possible there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamBytesKind {
    /// Plaintext application bytes observed directly on the wire (plain TCP /
    /// plain UDP). Both L7-inspectable and representative of the raw client
    /// bytes, so transport-shape checks also apply.
    PlaintextWire,
    /// Encrypted wire bytes from a passthrough (non-terminating) proxy. Suitable
    /// only for transport-shape checks (e.g. TLS/DTLS ClientHello), never L7.
    EncryptedWire,
    /// Application bytes recovered after the proxy terminated TLS/DTLS. These are
    /// L7-inspectable; the transport was already proven to be TLS/DTLS by the
    /// completed handshake.
    DecryptedApp,
}

impl StreamBytesKind {
    /// Whether L7 signature scanning of these bytes is meaningful.
    pub fn is_l7_inspectable(self) -> bool {
        matches!(self, Self::PlaintextWire | Self::DecryptedApp)
    }
}

/// Direction of a WebSocket frame being proxied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebSocketFrameDirection {
    ClientToBackend,
    BackendToClient,
}

/// Precomputed, allocation-light observation for a frame that will be emitted
/// only after the destination sink accepts the final post-plugin message.
///
/// The shared H1/H2/H3 relay prepares these **before** `send()` moves the
/// message (so large payloads are never cloned solely for logging) and emits
/// them only on the same success boundary as the per-direction frame/byte
/// counters. Cancelled or failed sends discard the prepared observation.
#[derive(Debug, Clone)]
pub struct WsFrameDeliveryObservation {
    /// Stable frame-type label (`text`, `binary`, `ping`, `pong`, `close`, `frame`).
    pub frame_type: &'static str,
    /// Operator-visible size. For Close frames with a status code this is
    /// `2 + reason.len()` (status code bytes plus reason); Close without a
    /// code is `0`. Application Close reasons are never logged in the clear.
    pub size_bytes: usize,
    /// Optional keyed payload fingerprint for Text/Binary only.
    pub preview: Option<String>,
    /// RFC 6455 close status code when `frame_type == "close"` and a code was
    /// present. Never accompanied by the raw reason string.
    pub close_code: Option<u16>,
    /// UTF-8 reason byte length when a Close code was present.
    pub close_reason_len: Option<usize>,
}

/// Context passed to `on_ws_disconnect` when a WebSocket session ends.
///
/// Mirrors the information made available on `StreamTransactionSummary`
/// for TCP/UDP streams so logging/metrics plugins have parity across all
/// three protocols. `direction` identifies which half of the frame relay
/// terminated first and `io_side` identifies whether that half failed while
/// reading from its source or writing to its destination. `None` for both
/// indicates a clean close initiated by either peer or an upgrade that never
/// established frame flow.
///
/// Populated once per accepted WebSocket upgrade, including H2 Extended
/// CONNECT (RFC 8441) sessions. The frame relay code should construct
/// this at session teardown and dispatch it to any admitted plugin whose
/// `requires_ws_disconnect_hooks()` returns true.
#[derive(Debug, Clone)]
pub struct WsDisconnectContext {
    pub namespace: String,
    pub proxy_id: String,
    pub proxy_name: Option<String>,
    pub client_ip: String,
    /// Backend target URL (scheme://host:port/path) — matches the
    /// `backend_target` field from the original upgrade request.
    /// Query strings are stripped (`strip_query_params`) at capture time.
    pub backend_target: String,
    /// Frontend HTTP method that admitted the upgrade: `GET` for HTTP/1.1,
    /// `CONNECT` for HTTP/2 Extended CONNECT (RFC 8441) and HTTP/3 Extended
    /// CONNECT (RFC 9220). Captured at upgrade admission; never inferred from
    /// the backend target.
    pub http_method: String,
    /// Original client request path captured at upgrade admission. Matches the
    /// handshake `TransactionSummary.request_path` (not a VirtualService-
    /// rewritten backend path).
    pub request_path: String,
    /// Successful handshake status captured at upgrade admission: `101` for
    /// HTTP/1.1 Switching Protocols, `200` for RFC 8441/9220 Extended CONNECT.
    pub handshake_status_code: u16,
    /// Listener port on the gateway that accepted the upgrade.
    pub listen_port: u16,
    /// Process-local accepted WebSocket session ID allocated at upgrade
    /// admission (`ProxyState.ws_connection_counter`).
    ///
    /// Identical to the `connection_id` passed to every `on_ws_frame` call for
    /// this session, including H1/H2/H3 relay teardown, peer close/error,
    /// plugin cancellation, idle/drain timeout, and H1/H2 upgrade-handoff
    /// failure. The value is **not** globally unique across gateway processes;
    /// operators aggregating logs from multiple instances must join on
    /// `(gateway_instance_id, proxy_id, connection_id)` (or an equivalent
    /// host/process identity + `proxy_id` + `connection_id` tuple).
    pub connection_id: u64,
    /// Total session lifetime in milliseconds (upgrade → close).
    pub duration_ms: f64,
    /// Number of frames proxied from client toward backend.
    /// Success-only: incremented after the destination sink accepts a forward
    /// (including successfully forwarded peer Close frames). Cancelled or
    /// failed writes and plugin policy Closes that never complete a counted
    /// forward are omitted.
    pub frames_client_to_backend: u64,
    /// Number of frames proxied from backend toward client.
    /// Success-only; see [`Self::frames_client_to_backend`].
    pub frames_backend_to_client: u64,
    /// Total payload bytes proxied from client toward backend over the
    /// lifetime of this WebSocket session.
    /// Success-only and aligned with `ws_frame_logging` `size_bytes` (Close
    /// frames with a status code contribute `2 + reason.len()`).
    pub bytes_client_to_backend: u64,
    /// Total payload bytes proxied from backend toward client over the
    /// lifetime of this WebSocket session.
    /// Success-only; see [`Self::bytes_client_to_backend`].
    pub bytes_backend_to_client: u64,
    /// Wall-clock session start (RFC3339). Captured at upgrade and carried
    /// through delayed `ws_logging` delivery so collectors do not depend on
    /// receipt time for event ordering.
    pub timestamp_connected: String,
    /// Wall-clock session end (RFC3339). Sampled once at teardown alongside
    /// `duration_ms` so disconnect records remain self-contained under batch
    /// flush, retry, and reconnect delay.
    pub timestamp_disconnected: String,
    /// Which direction observed the first terminating error. `None` for
    /// clean close initiated by either peer.
    pub direction: Option<Direction>,
    /// Which I/O side inside the failing direction observed the error. This
    /// disambiguates `BackendToClient` reads from the backend versus writes to
    /// a disconnected client.
    pub io_side: Option<crate::proxy::tcp_proxy::StreamIoSide>,
    /// Classification of the terminating error, if any.
    pub error_class: Option<crate::retry::ErrorClass>,
    /// Consumer identity associated with the upgrade (copied from
    /// the originating `RequestContext`).
    pub consumer_username: Option<String>,
    /// Namespace (mapped Consumer or external principal and its realm) of
    /// `consumer_username`, from the originating `RequestContext`. Billing
    /// keys on it rather than on the display string (GHSA-q9vj-rf66-3j58).
    #[doc(hidden)]
    pub principal_origin: Option<utils::principal::PrincipalOrigin>,
    /// Authentication mechanism that succeeded for the upgrade request.
    pub auth_method: Option<&'static str>,
    /// Correlation ID / tracing metadata inherited from the upgrade request.
    pub metadata: MetadataMap,
    /// Ownership generation captured at WebSocket upgrade admission. Not
    /// serialized; used by `proxy_alerts` to reject stale disconnect samples
    /// after delete→recreate of the same proxy ID.
    #[doc(hidden)]
    pub proxy_lifecycle_generation: Option<u64>,
}

/// Metadata key the projected WebSocket session-end record carries so the
/// record is locatable at the time the session ended, not only when it was
/// admitted.
pub const WS_SESSION_END_TIMESTAMP_METADATA_KEY: &str = "websocket.timestamp_disconnected";

impl WsDisconnectContext {
    /// Project a WebSocket session end into the HTTP-family access-log record
    /// (`TransactionSummary`).
    ///
    /// This is the one session-end record shape every `TransactionSummary`
    /// log sink (`stdout_logging`, `http_logging`, `tcp_logging`,
    /// `udp_logging`, `kafka_logging`, `loki_logging`) emits from
    /// `on_ws_disconnect` (issue #7144), so a sink choice never decides whether
    /// in-session WebSocket failures are visible.
    ///
    /// The handshake `log()` already emitted the upgrade row (usually without
    /// `error_class`). In-session faults live on this context; the projection
    /// lets operators grep the same `error_class` key. Method, path, and status
    /// are the values captured at upgrade admission (`GET`/`101` for HTTP/1.1,
    /// `CONNECT`/`200` for RFC 8441/9220 Extended CONNECT) so a rewritten
    /// backend target cannot corrupt those fields. BASE schema only — this is
    /// not the `websocket_disconnect` capability family `ws_logging` emits.
    ///
    /// `timestamp_received` stays the admission time and `latency_total_ms` the
    /// session duration. A session has no request/response phase split, so
    /// every other latency is the [`LATENCY_UNKNOWN_MS`] "not observed"
    /// sentinel rather than a fabricated `0.0` or the session duration
    /// relabelled as gateway processing; the end of the session is carried in
    /// [`WS_SESSION_END_TIMESTAMP_METADATA_KEY`].
    pub fn session_end_summary(&self) -> TransactionSummary {
        let mut metadata = self.metadata.clone();
        metadata.insert(
            WS_SESSION_END_TIMESTAMP_METADATA_KEY.to_string(),
            self.timestamp_disconnected.clone(),
        );
        TransactionSummary {
            namespace: self.namespace.clone(),
            timestamp_received: self.timestamp_connected.clone(),
            client_ip: self.client_ip.clone(),
            consumer_username: self.consumer_username.clone(),
            principal_origin: self.principal_origin,
            auth_method: self.auth_method,
            http_method: self.http_method.clone(),
            request_path: self.request_path.clone(),
            proxy_id: Some(self.proxy_id.clone()),
            proxy_name: self.proxy_name.clone(),
            backend_target: Some(self.backend_target.clone()),
            response_status_code: self.handshake_status_code,
            latency_total_ms: self.duration_ms,
            latency_gateway_processing_ms: LATENCY_UNKNOWN_MS,
            latency_backend_ttfb_ms: LATENCY_UNKNOWN_MS,
            latency_backend_total_ms: LATENCY_UNKNOWN_MS,
            latency_plugin_execution_ms: LATENCY_UNKNOWN_MS,
            latency_plugin_external_io_ms: LATENCY_UNKNOWN_MS,
            latency_gateway_overhead_ms: LATENCY_UNKNOWN_MS,
            bytes_sent: self.bytes_client_to_backend,
            bytes_received: self.bytes_backend_to_client,
            error_class: self.error_class,
            metadata,
            proxy_lifecycle_generation: self.proxy_lifecycle_generation,
            ..TransactionSummary::default()
        }
    }
}

/// One-request/session cache for the authoritative, canonical client IP.
///
/// Client-IP resolution is complete before policy hooks run. The first policy
/// that needs a typed address parses that final string, canonicalizes
/// IPv4-mapped IPv6, and publishes the result here. Every later plugin instance
/// performs only the lock-free `OnceLock::get_or_init` fast path. `None` is
/// cached as well, preserving fail-closed behavior for malformed identities.
/// When embedded privately in [`RequestContext`], the same typed state also
/// retains authoritative HTTP correlation values and which of those values
/// were gateway-minted. Stream contexts keep their correlation lifecycle
/// state separately so replacing this public cache to reparse a changed
/// client IP cannot erase stream correlation ownership.
#[derive(Debug, Clone, Default)]
pub struct CanonicalClientIpCache {
    value: OnceLock<Option<IpAddr>>,
    correlation_ids: CorrelationIdState,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct CorrelationIdState {
    canonical: Option<String>,
    instances: HashMap<String, String>,
    /// Gateway-minted correlation headers for this request: `(header name,
    /// generated value)`. Bounded by the number of admitted `correlation_id`
    /// instances on the chain (typically one). Not projected into public
    /// metadata, logs, or response headers.
    generated_headers: Vec<(String, String)>,
}

impl CorrelationIdState {
    fn publish_correlation_id(
        &mut self,
        instance_key: &str,
        header_name: &str,
        request_id: String,
        generated: bool,
    ) -> bool {
        let publish_canonical = self.canonical.is_none();
        self.generated_headers
            .retain(|(existing, _)| !existing.eq_ignore_ascii_case(header_name));
        if generated {
            self.generated_headers
                .push((header_name.to_string(), request_id.clone()));
        }
        if publish_canonical {
            self.canonical = Some(request_id.clone());
        }
        // The instance slot takes ownership of the caller's value, so only the
        // canonical and generated-provenance copies allocate.
        self.instances.insert(instance_key.to_string(), request_id);
        publish_canonical
    }

    fn correlation_id(&self, instance_key: &str) -> Option<&str> {
        self.instances.get(instance_key).map(String::as_str)
    }

    fn canonical_correlation_id(&self) -> Option<&str> {
        self.canonical.as_deref()
    }

    fn is_generated_header(&self, name: &str, value: &str) -> bool {
        self.generated_headers
            .iter()
            .any(|(header, generated)| header.eq_ignore_ascii_case(name) && generated == value)
    }

    fn is_correlation_header(&self, name: &str) -> bool {
        self.instances.keys().any(|key| {
            key.strip_prefix(correlation_id::INSTANCE_METADATA_PREFIX)
                .is_some_and(|header| header.eq_ignore_ascii_case(name))
        })
    }

    pub(crate) fn project_correlation_ids<MS: std::hash::BuildHasher>(
        &self,
        metadata: &mut HashMap<String, String, MS>,
    ) {
        for (key, value) in &self.instances {
            metadata.insert(key.clone(), value.clone());
        }
        if let Some(request_id) = &self.canonical {
            metadata.insert(REQUEST_ID_METADATA_KEY.to_string(), request_id.clone());
        }
    }
}

impl CanonicalClientIpCache {
    /// Ingress already folded IPv4-mapped IPv6 identities to native IPv4
    /// (GHSA-vjwj-657f-5w9g). The shared helper is applied once more here so a
    /// context built outside the gateway accept paths — a custom plugin, an
    /// external test — still resolves one principal per host.
    fn get_or_parse(&self, client_ip: &str) -> Option<IpAddr> {
        *self
            .value
            .get_or_init(|| crate::util::client_identity::parse_canonical_client_ip(client_ip))
    }

    /// Whether a policy has already resolved the typed address.
    ///
    /// This is exposed for external regression tests that verify multiple
    /// plugin instances share one parse. Runtime policy should call the context
    /// accessors instead.
    #[doc(hidden)]
    pub fn is_initialized(&self) -> bool {
        self.value.get().is_some()
    }

    fn publish_correlation_id(
        &mut self,
        instance_key: &str,
        header_name: &str,
        request_id: String,
        generated: bool,
    ) -> bool {
        self.correlation_ids.publish_correlation_id(
            instance_key,
            header_name,
            request_id,
            generated,
        )
    }

    fn correlation_id(&self, instance_key: &str) -> Option<&str> {
        self.correlation_ids.correlation_id(instance_key)
    }

    fn canonical_correlation_id(&self) -> Option<&str> {
        self.correlation_ids.canonical_correlation_id()
    }

    fn is_generated_header(&self, name: &str, value: &str) -> bool {
        self.correlation_ids.is_generated_header(name, value)
    }

    fn is_correlation_header(&self, name: &str) -> bool {
        self.correlation_ids.is_correlation_header(name)
    }

    fn project_correlation_ids<MS: std::hash::BuildHasher>(
        &self,
        metadata: &mut HashMap<String, String, MS>,
    ) {
        self.correlation_ids.project_correlation_ids(metadata);
    }
}

/// AI usage that was produced by a built-in accounting path.
///
/// This is deliberately carried outside [`RequestContext::metadata`]. Backend
/// responses and operator-configured metadata writers can populate arbitrary
/// public metadata keys, so those keys are not authoritative provenance for
/// Prometheus token or cost export.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiCost {
    /// Whole micro-units of configured currency.
    pub microunits: u64,
    /// Fractional micro-units at 10^-12 precision. Kept separate so the full
    /// supported whole-cost range still fits in `u64`.
    pub submicrounits: u64,
}

/// Number of fixed-point remainder units in one micro-unit.
pub(crate) const AI_COST_SUBMICRO_SCALE: u64 = 1_000_000_000_000;

impl AiCost {
    pub(crate) fn from_currency_units(value: f64) -> Option<Self> {
        if !value.is_finite() || value < 0.0 {
            return None;
        }

        let scaled = value * 1_000_000.0;
        if !scaled.is_finite() || scaled > u64::MAX as f64 {
            return None;
        }

        let whole_microunits = scaled.floor();
        let mut microunits = whole_microunits as u64;
        let mut submicrounits =
            ((scaled - whole_microunits) * AI_COST_SUBMICRO_SCALE as f64).round() as u64;
        if submicrounits >= AI_COST_SUBMICRO_SCALE {
            microunits = microunits.checked_add(1)?;
            submicrounits -= AI_COST_SUBMICRO_SCALE;
        }
        Some(Self {
            microunits,
            submicrounits,
        })
    }
}

#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiUsageExport {
    pub prefix: Arc<str>,
    pub provider: &'static str,
    pub prompt_tokens: Option<u64>,
    pub completion_tokens: Option<u64>,
    pub total_tokens: Option<u64>,
    pub cost: Option<AiCost>,
}

impl AiUsageExport {
    fn token_completeness(&self) -> usize {
        usize::from(self.prompt_tokens.is_some())
            + usize::from(self.completion_tokens.is_some())
            + usize::from(self.total_tokens.is_some())
    }

    fn completeness(&self) -> usize {
        self.token_completeness() + usize::from(self.cost.is_some())
    }
}

/// Which WAF scan phase a score contribution came from.
///
/// Most phases run exactly once per request, so their contributions simply
/// accumulate into one instance score. The two FINAL client-visible phases are
/// different: the response pipeline can run them a SECOND time over a revised
/// representation of the same response. `mcp_gateway` re-frames a JSON-RPC
/// answer as a POST-attached `text/event-stream` body inside the legacy
/// final-body hook, and the proxy then re-closes both authoritative phases over
/// that representation, which neither of them had seen (issue #5441). Scoring
/// the same response-phase evidence twice would carry an instance over its own
/// block threshold for a response that legitimately passed — a `6` under a
/// threshold of `10` becomes `12` purely because the bytes were re-wrapped.
///
/// So a re-run of a replaceable phase REPLACES that phase's previous
/// contribution instead of adding to it. Request-phase scores are independent
/// and untouched, and a representation that genuinely trips more (or heavier)
/// rules scores higher than its predecessor and still blocks, which is what
/// keeps the late pass fail-closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WafScorePhase {
    /// A phase that runs exactly once per request: the cheap request scan, the
    /// request body scan, and the `after_proxy` response-header scan.
    Accumulating,
    /// The authoritative final client-visible response HEADER policy.
    FinalResponseHeaders,
    /// The authoritative final client-visible response BODY policy.
    FinalResponseBody,
}

/// Number of replaceable final-response phases tracked per instance.
const WAF_REPLACEABLE_SCORE_PHASES: usize = 2;

impl WafScorePhase {
    /// Index of the replaceable slot this phase owns, if it owns one.
    fn replaceable_slot(self) -> Option<usize> {
        match self {
            Self::Accumulating => None,
            Self::FinalResponseHeaders => Some(0),
            Self::FinalResponseBody => Some(1),
        }
    }

    pub(crate) fn is_replaceable(self) -> bool {
        self.replaceable_slot().is_some()
    }
}

/// Per-instance WAF anomaly accumulator for one request.
///
/// `identity` is the stable validated plugin-config id used in transaction
/// metadata. The total is only ever that instance's own rule contributions;
/// sibling WAF instances never share an accumulator.
#[derive(Debug, Clone)]
pub(crate) struct WafInstanceScoreState {
    pub(crate) identity: std::sync::Arc<str>,
    /// Contributions from phases that run exactly once. Only ever grows.
    accumulated: u32,
    /// The LATEST contribution from each replaceable final-response phase, so a
    /// phase re-run over a revised representation supersedes its own previous
    /// verdict rather than being added to it.
    replaceable: [u32; WAF_REPLACEABLE_SCORE_PHASES],
}

impl WafInstanceScoreState {
    /// This instance's anomaly score for the request as it currently stands.
    pub(crate) fn total(&self) -> u32 {
        self.replaceable
            .iter()
            .fold(self.accumulated, |total, phase| {
                total.saturating_add(*phase)
            })
    }
}

/// Exclusive compression response-buffer permit held on a request context.
///
/// Clones are empty so `RequestContext`'s derived `Clone` stays valid: the
/// permit is unique and must be transferred with `take()` / `mem::take` when a
/// compatibility clone needs to own the reserved slot.
#[derive(Default)]
struct HeldResponseBufferPermit(Option<tokio::sync::OwnedSemaphorePermit>);

impl std::fmt::Debug for HeldResponseBufferPermit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("HeldResponseBufferPermit")
            .field(&self.0.is_some())
            .finish()
    }
}

impl Clone for HeldResponseBufferPermit {
    fn clone(&self) -> Self {
        Self(None)
    }
}

impl HeldResponseBufferPermit {
    fn set(&mut self, permit: tokio::sync::OwnedSemaphorePermit) {
        self.0 = Some(permit);
    }

    fn take(&mut self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.0.take()
    }
}

/// Complete provenance of the response-side presentation policy a finalized
/// replay (`RequestContext::finalized_response_replay`) intentionally skips.
///
/// A retained representation may replay only while it is provably compatible
/// with *every* such policy, which needs two independent halves:
///
/// - `gate` — content digest of the published RTDS response-side gate map.
///   Gates flip at any moment with no config reload and no new plugin instance,
///   so nothing else can witness them. Being content-derived rather than a
///   pointer identity, it means the same thing in every process, which is what
///   a representation retained in a shared store has to be compared against.
/// - `presentation` — content digest of the effective *static* rules of every
///   plugin whose response-body transform the replay skips, folded in
///   configured execution order (see [`Plugin::response_presentation_policy`]
///   for the enrolled set and the audited exclusions). Static rules cannot
///   change under one live instance, but a representation persisted to Redis
///   outlives the instance, the generation, and the process, so an unchanged
///   gate map says nothing about whether the redaction/header/body rules still
///   match. `None` means the effective presentation policy could not be
///   established for this request — either no plugin-cache view was attached,
///   or the proxy carries a plugin whose response-body rewrite is derived from
///   live runtime state that no construction-time digest can describe
///   ([`ResponsePresentationPolicy::Dynamic`]). Both are "unprovable", never
///   "no policy".
///
/// Provability, then equality, is the whole security decision: replay is
/// admitted only when both sides are complete *and* equal, so a change to
/// either half — or the inability to establish either half — retires every
/// representation captured under the old policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ResponsePolicyProvenance {
    gate: [u8; 32],
    presentation: Option<[u8; 32]>,
}

impl ResponsePolicyProvenance {
    /// The two halves, or `None` when the presentation policy could not be
    /// established and the provenance is therefore incomplete.
    ///
    /// Only a complete value may be retained for replay at all — in Redis,
    /// which outlives this process, or in the local map, where a later request
    /// under the same live policy would otherwise be served bytes whose
    /// producing policy was never witnessed.
    pub(crate) fn complete(&self) -> Option<([u8; 32], [u8; 32])> {
        let presentation = self.presentation?;
        Some((self.gate, presentation))
    }

    /// Whether this (live) provenance admits replaying a representation stored
    /// under `stored`.
    ///
    /// An incomplete value matches nothing — including another incomplete
    /// value. Two requests that both failed to establish the presentation
    /// policy have not thereby proven they share one: "unknown" is not
    /// evidence, and deriving `PartialEq` alone would have made
    /// `None == None` silently admit exactly the replay this guard exists to
    /// stop.
    pub(crate) fn admits_replay_of(&self, stored: &Self) -> bool {
        match (self.complete(), stored.complete()) {
            (Some(live), Some(stored)) => live == stored,
            _ => false,
        }
    }

    /// Rebuild a value from a persisted record. Both halves are required, so a
    /// payload that carried no provenance cannot be reconstructed at all.
    pub(crate) fn from_persisted(gate: [u8; 32], presentation: [u8; 32]) -> Self {
        Self {
            gate,
            presentation: Some(presentation),
        }
    }
}

/// How completely a plugin's response-side *presentation* policy can be
/// described to a representation that will be replayed later.
///
/// See [`Plugin::response_presentation_policy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponsePresentationPolicy {
    /// The client-visible rewrite is a pure function of accepted static
    /// configuration, captured by this content digest. Two processes loading
    /// equivalent configuration derive the same value, so a retained
    /// representation can be proven compatible anywhere.
    Static([u8; 32]),
    /// The client-visible rewrite depends on state a construction-time digest
    /// and the finalized-replay partition do not prove. This includes live data
    /// the gateway refreshes after construction and a per-request execution
    /// trigger whose pristine inputs are not all bound by replay keys.
    ///
    /// A proxy carrying such a plugin has no provable presentation policy at
    /// all: the per-proxy fold collapses to `None` and every consumer that
    /// would retain a finalized representation must fail closed. Config
    /// admission rejects known intrinsically dynamic compositions outright
    /// (`request_deduplication::validate_composition`); this variant is also the
    /// runtime fail-closed path for request-dependent wrapper policy.
    Dynamic,
}

/// Frontend-supplied watch on the client transport carrying a request.
///
/// Implementations must be observable **without** reading or polling the
/// request body: the request stream stays owned by the proxy path, and no
/// detached watcher may race it for bytes. A QUIC connection-close watch
/// qualifies; draining a socket to "check liveness" does not.
pub trait PeerConnectionWatch: Send + Sync {
    /// Resolve once the client transport is known to be gone.
    ///
    /// Must be cancel-safe: callers place it in a `select!` and drop it when
    /// another branch wins.
    fn closed(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;

    /// Non-blocking check for an already-closed transport.
    fn is_closed(&self) -> bool;

    /// Whether an already-closed transport was ended by the client (a close it
    /// sent, or a stateless reset) rather than by the gateway. An idle-timeout
    /// expiry is local and never counts.
    /// Only this proves a client abort (issue #6772); the default, for a
    /// transport that cannot tell, is `false`.
    fn closed_by_peer(&self) -> bool {
        false
    }
}

/// Cloneable handle to a [`PeerConnectionWatch`].
#[derive(Clone)]
pub struct PeerConnectionSignal(Arc<dyn PeerConnectionWatch>);

impl PeerConnectionSignal {
    pub fn new(watch: Arc<dyn PeerConnectionWatch>) -> Self {
        Self(watch)
    }

    /// See [`PeerConnectionWatch::closed`].
    pub fn closed(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        self.0.closed()
    }

    /// See [`PeerConnectionWatch::is_closed`].
    pub fn is_closed(&self) -> bool {
        self.0.is_closed()
    }

    /// See [`PeerConnectionWatch::closed_by_peer`].
    pub fn closed_by_peer(&self) -> bool {
        self.0.closed_by_peer()
    }
}

impl std::fmt::Debug for PeerConnectionSignal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Opaque on purpose: the underlying handle carries transport state
        // that has no business in a `RequestContext` debug dump.
        f.write_str("PeerConnectionSignal")
    }
}

/// The complete native-gRPC unary representation a validated
/// `serverless_function` terminate invocation authored.
///
/// `frame` is the exact uncompressed unary DATA frame and `trailers` is the
/// terminal metadata the plugin's fail-closed contract validation produced
/// (`grpc-status`, optional `grpc-message` / `grpc-status-details-bin`, and the
/// operator's custom trailers). Terminal trailers are taken from here rather
/// than promoted out of the reject header map, so gateway-managed response
/// headers a decorator added — CORS, header policy, internal bridge fields —
/// stay in the initial HEADERS block and can never surface as client-visible
/// custom trailers.
///
/// `http_status` is the HTTP status the plugin authored alongside the frame
/// (always 200 for a native gRPC terminate). Authorization checks it as well as
/// the frame bytes so a *later, unrelated* rejection on the same request cannot
/// inherit the original successful trailers just because its body happens to
/// match: a replacement rejection carries its own status, and a rejection that
/// matched on bytes alone would otherwise present as the original success.
///
/// An EMPTY `frame` is the status-only contract shape — the function asked for
/// a trailers-only reply and authored no message at all. That representation can
/// never authorize DATA (`FramedGrpcUnaryProvenance::authorized_trailers`
/// refuses an empty frame), but recording it is what lets the normalizer tell an
/// unchanged status-only reply from one a response-body policy rewrote or
/// re-statused: unchanged keeps the contract's own terminal metadata, changed
/// fails closed instead of falling back to a possibly-successful `grpc-status`
/// read out of the mutable reject header map.
#[derive(Debug, Clone)]
pub(crate) struct ServerlessGrpcTerminateFrame {
    pub(crate) http_status: u16,
    pub(crate) frame: bytes::Bytes,
    pub(crate) trailers: HashMap<String, String>,
}

/// What a direct-backend route override intends for the selected proxy's
/// inherited `Proxy.dns_override` pin.
///
/// Narrow and reusable: any plugin that repoints a request at an endpoint it
/// resolved itself (rather than at the operator's configured backend) can state
/// `ClearInherited` so the pin cannot follow the request to a destination the
/// operator never pinned. Default behavior is unchanged
/// (`InheritProxy`), so ordinary same-host route rewrites keep their semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum RouteOverrideDnsPolicy {
    /// Keep the proxy's `dns_override` unless the override changed the backend
    /// host text. The historical behavior and the default for every route
    /// rewriter that stays inside the operator's own backend.
    #[default]
    InheritProxy,
    /// Drop the proxy's `dns_override` for this request even when the override
    /// host text is byte-identical to the configured `backend_host`.
    ///
    /// Only meaningful alongside a DIRECT backend override (host / scheme /
    /// port), which is the only shape that repoints the request away from the
    /// operator's configured backend. On its own it is a no-op, so setting it
    /// never changes an upstream-id route or a plain path/authority rewrite.
    ClearInherited,
}

/// Outcome of a claimed, ceiling-bounded response-body construction.
///
/// Context-aware production hooks map this back to `Option<Vec<u8>>` while
/// recording [`RequestContext::mark_buffered_response_capacity_refusal_pending`] on
/// [`BoundedResponseBodyConstruction::CapacityRefused`]. Ordinary unclaimed /
/// ineligible / malformed / semantic no-op paths stay
/// [`BoundedResponseBodyConstruction::Unchanged`] so the shared transform loop
/// continues to treat them as no-ops.
#[derive(Debug)]
pub(crate) enum BoundedResponseBodyConstruction {
    /// Replacement bytes constructed under the retained ceiling.
    Replaced(Vec<u8>),
    /// Ordinary no-op: not claimed, ineligible, malformed, or semantically
    /// unchanged.
    Unchanged,
    /// The producer claimed a rewrite, but the ceiling-bounded sink refused.
    CapacityRefused,
    /// JSON output reached this length before the bounded sink stopped writing.
    SizeLimitExceeded(usize),
}

impl BoundedResponseBodyConstruction {
    /// Map a private bounded-construction outcome onto the public
    /// `Option<Vec<u8>>` Plugin surface, marking a pending capacity refusal
    /// when construction was refused.
    #[must_use]
    pub(crate) fn into_transform_option(self, ctx: &mut RequestContext) -> Option<Vec<u8>> {
        match self {
            Self::Replaced(bytes) => Some(bytes),
            Self::Unchanged => None,
            Self::CapacityRefused => {
                ctx.mark_buffered_response_capacity_refusal_pending();
                None
            }
            Self::SizeLimitExceeded(produced_bytes) => {
                ctx.response_transform_size_refusal_pending = Some(produced_bytes);
                ctx.mark_buffered_response_capacity_refusal_pending();
                None
            }
        }
    }

    /// Context-free compatibility mapping: capacity refusals collapse to
    /// `None` without a request-scoped signal (no `RequestContext` to mark).
    #[must_use]
    pub(crate) fn into_option(self) -> Option<Vec<u8>> {
        match self {
            Self::Replaced(bytes) => Some(bytes),
            Self::Unchanged | Self::CapacityRefused | Self::SizeLimitExceeded(_) => None,
        }
    }
}

/// One `a2a_gateway` instance's private claim over a request (`GHSA-593v-25wm-37mw`).
///
/// Endpoint, discovery, and gRPC-service scopes are per instance, but the
/// detection facts a response hook needs are per request. Storing them as loose
/// context fields made them shared: a second instance whose own scope did not
/// match the request still saw an earlier instance's `detected` flag and applied
/// ITS `observability` and `discovery` settings — including verbatim payload
/// capture — to a response it never claimed.
///
/// So the claim carries the owning instance id and is handed out only to that
/// owner ([`RequestContext::a2a_gateway_claim`] /
/// [`RequestContext::a2a_gateway_claim_mut`]). Claiming is first-wins: at most
/// one instance owns the A2A interpretation of a request, which is also the only
/// coherent answer for Agent Card rewriting — two instances rewriting one card
/// would fight over the published origin. Request-phase method policy is
/// unaffected and still runs independently in every instance.
#[derive(Debug, Clone)]
pub(crate) struct A2aGatewayClaim {
    /// Process-unique id of the `a2a_gateway` instance that detected this
    /// request. Every response-phase read is gated on matching it.
    pub(crate) owner: u64,
    /// Detected binding (`jsonrpc`, `rest`, or `grpc`).
    pub(crate) binding: &'static str,
    pub(crate) is_agent_card: bool,
    /// Whether the owning instance rewrites Agent Card URLs
    /// (`discovery.rewrite_agent_card_urls`). A sibling instance that rewrites
    /// cards refuses a card call this owner would answer un-rewritten, because
    /// first-wins ownership means only the owner's response handling applies
    /// (GHSA-q25c-76f4-fp7h).
    pub(crate) rewrites_agent_card: bool,
    pub(crate) streaming: bool,
    /// `AgentCard` wire layout the matched gRPC service is CONFIGURED to carry,
    /// resolved once at detection so the response path never re-derives a
    /// service identity from a `ctx.path` a route override may have rebased —
    /// see [`A2aGrpcCardSchema`].
    pub(crate) grpc_card_schema: Option<A2aGrpcCardSchema>,
    /// Public origin admitted for this request in `before_proxy`, resolved from
    /// the hook's own header map.
    ///
    /// Retaining the admitted RESULT is what makes Agent Card rewriting
    /// independent of `detection.strip_accept_encoding`: a proxy on which no
    /// plugin mutates request headers moves them out of the context entirely, so
    /// a response hook that re-derived the origin from `ctx.headers` saw an empty
    /// map and failed a request the allowlist had already admitted.
    pub(crate) public_base: Option<String>,
    /// Lifecycle of an Agent Card rewrite this instance admitted. Consumed by
    /// `on_final_response_body`, which fails closed unless a completed outcome
    /// was reported — see [`A2aGrpcCardRewriteState`].
    pub(crate) card_rewrite: Option<A2aGrpcCardRewriteState>,
    /// Set when the normalize phase actually installed replacement card bytes.
    ///
    /// That phase recomputes only `Content-Length`, so the plugin has to
    /// invalidate the upstream validators itself in the next hook that holds a
    /// mutable header map. The ordinary transform path needs no such flag: the
    /// core already runs the shared invalidation for it.
    pub(crate) card_body_replaced: bool,
    /// The exact JSON-RPC request bytes the arrival-time classification above
    /// was decided over, when the context held them as [`bytes::Bytes`].
    ///
    /// A refcounted handle, not a copy. The final backend-visible request-body
    /// hook compares the finalized body against it: byte-identical bytes are
    /// provably classified exactly as they were at arrival, so the hook skips
    /// re-parsing them, while any difference re-runs the full classification
    /// and refuses a change of response-shaping operation class the response
    /// phase above was not set up for.
    pub(crate) classified_request_body: Option<bytes::Bytes>,
    /// Whether the configured A2A version header was present when that
    /// JSON-RPC classification was decided. An unknown method is classifiable
    /// only with it, so the byte-identity shortcut above also requires the
    /// finalized headers to still carry it when it was present at arrival
    /// (GHSA-q25c-76f4-fp7h).
    pub(crate) classified_with_version_header: bool,
}

/// Lifecycle of an Agent Card rewrite `a2a_gateway` claimed on the response path
/// (issue #3297).
///
/// The point of a typed state rather than a bare error slot is that "the
/// producing phase reported success", "it refused", and "it never ran" are three
/// different facts, and only the first may publish the backend's bytes. An
/// admission phase claims a card by setting `Staged`; the producing phase must
/// replace it; `on_final_response_body` refuses anything still `Staged`.
///
/// Shared by both card representations. The unary gRPC frame and the HTTP JSON
/// document are admitted and produced by the same two-phase contract, so a
/// staged rewrite that silently fails to run fails closed the same way on either
/// binding (`GHSA-r423-f5mr-83x2`).
///
/// Kept private to the crate and out of metadata: a plugin-writable marker could
/// otherwise suppress the fail-closed terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum A2aGrpcCardRewriteState {
    /// Admitted by an earlier phase; the producing phase has not reported.
    Staged,
    /// The producing phase completed — the card was rewritten, or provably
    /// needed no rewrite.
    Applied,
    /// The producing phase refused with this fixed diagnostic.
    Failed(&'static str),
    /// The rewrite did not fit the per-response retained ceiling. The shared
    /// capacity terminal owns the client-visible outcome.
    CapacityRefused,
}

/// The `AgentCard` protobuf wire layout the gRPC service a request was detected
/// on is declared to carry (issue #3297).
///
/// A gRPC service NAME and an `AgentCard` wire LAYOUT are two different facts,
/// and the A2A project has already published two of each: v0.3 defines package
/// `a2a.v1` (service `a2a.v1.A2AService`) with `AgentCard` fields 1..17, while
/// A2A 1.0 defines package `lf.a2a.v1` (service `lf.a2a.v1.A2AService`) with a
/// RENUMBERED `AgentCard`. Nothing on the wire of a unary reply distinguishes
/// them reliably, so the layout is resolved from the configured service entry
/// rather than guessed from the bytes — `a2a_gateway`'s protobuf rewriter
/// implements the 0.3 layout only, and every other value refuses.
///
/// Kept out of metadata for the same reason as [`A2aGrpcCardRewriteState`]: a
/// plugin-writable marker could otherwise select a decoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum A2aGrpcCardSchema {
    /// Official A2A 0.3.x `AgentCard` layout (`a2a.v1` package). The only
    /// layout this gateway decodes and rewrites.
    A2a03,
    /// A2A 1.0 `AgentCard` layout (`lf.a2a.v1` package). Recognized so 1.0
    /// traffic can be detected and policed, never decoded as 0.3.
    A2a10,
    /// The configured service declares no Agent Card layout. Detection, method
    /// policy, and metadata still apply; card rewriting fails closed.
    Undeclared,
}

/// Trusted dispatch provenance, separate from plugin-writable metadata and
/// HTTP status. A real backend 502 is a response; a gateway 502 is not.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum BackendDispatchState {
    #[default]
    NotDispatched,
    BackendResponse,
    PreWireFailure,
    AmbiguousFailure,
}

/// Listener facts used to classify an admitted HBONE CONNECT for inner reuse.
/// Captured once at admission and retained unchanged for later fence sweeps.
/// Classification must be pure: it may inspect these facts and plugin config,
/// but must not run request hooks, consume a budget, or consult an external service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HboneReuseContext {
    pub mesh_direction: Option<MeshTrafficDirection>,
    pub frontend_listen_port: Option<u16>,
}

impl From<&RequestContext> for HboneReuseContext {
    fn from(ctx: &RequestContext) -> Self {
        Self {
            mesh_direction: ctx.mesh_direction,
            frontend_listen_port: ctx.frontend_listen_port,
        }
    }
}

/// Lazily-allocated shared handle (`OnceLock<T>`).
///
/// Hot-path requests that never touch an `Arc`-backed latch pay zero heap
/// allocations, while cloning initializes the cell on `&self` first so both
/// the original and every clone share the exact same handle (preserving
/// `T::clone` sharing semantics).
#[derive(Debug)]
pub(crate) struct LazyShared<T>(std::sync::OnceLock<T>);

impl<T> LazyShared<T> {
    #[inline]
    pub(crate) const fn new() -> Self {
        Self(std::sync::OnceLock::new())
    }

    #[inline]
    pub(crate) fn get(&self) -> Option<&T> {
        self.0.get()
    }

    #[inline]
    pub(crate) fn get_or_init(&self, f: impl FnOnce() -> T) -> &T {
        self.0.get_or_init(f)
    }
}

impl<T: Clone + Default> Clone for LazyShared<T> {
    fn clone(&self) -> Self {
        let value = self.0.get_or_init(T::default).clone();
        let out = std::sync::OnceLock::new();
        let _ = out.set(value);
        Self(out)
    }
}

/// The authentication phase's memo of query credential ambiguity scans,
/// keyed by the address and length of the configured name scanned (no copy
/// of the name).
///
/// An address identifies its text only while the storage is alive and
/// unchanged, so entries are recorded only by built-in plugins' redaction
/// discovery while [`crate::proxy::run_authentication_phase_with_envelope`]
/// iterates them, for names owned by that plugin's own config (immutable
/// through `&self`), and each entry holds a reference to that plugin. The
/// name's storage therefore outlives the entry whatever happens to the
/// dispatcher call or the caller's plugin list (a cancelled phase, a
/// retained context), so a key can never match different text. The
/// dispatcher clears the memo when it starts and before it returns, a clone
/// starts empty, and a name nothing recorded (a custom plugin's, or any read
/// outside the phase) is always scanned fresh.
#[derive(Default)]
pub(crate) struct QueryCredentialScans {
    /// The built-in plugin whose discovery is running, while recording.
    recording: Option<Arc<dyn Plugin>>,
    /// The first recorded scan, held inline in the boxed memo: a route with
    /// one configured query name (the common case) needs no further
    /// allocation beyond the memo itself, which exists only while a built-in
    /// plugin's discovery records during an authentication phase.
    first: Option<((usize, usize), QueryCredentialScan)>,
    /// Every further distinct recorded scan. The map (and its hasher seed)
    /// is created only when a second distinct name is recorded, so building
    /// or cloning a context never constructs it.
    overflow: Option<HashMap<(usize, usize), QueryCredentialScan>>,
}

/// One recorded scan and the plugin that owns the scanned name.
struct QueryCredentialScan {
    semicolon_alias: bool,
    repeated: bool,
    _owner: Arc<dyn Plugin>,
}

impl QueryCredentialScans {
    fn key(name: &str) -> (usize, usize) {
        (name.as_ptr() as usize, name.len())
    }

    fn scan(&self, name: &str) -> Option<(bool, bool)> {
        let (first_key, first) = self.first.as_ref()?;
        let key = Self::key(name);
        let scan = if *first_key == key {
            first
        } else {
            self.overflow.as_ref()?.get(&key)?
        };
        Some((scan.semicolon_alias, scan.repeated))
    }

    fn insert(&mut self, key: (usize, usize), scan: QueryCredentialScan) {
        match &mut self.first {
            None => self.first = Some((key, scan)),
            Some((first_key, first)) if *first_key == key => *first = scan,
            Some(_) => {
                self.overflow
                    .get_or_insert_with(HashMap::new)
                    .insert(key, scan);
            }
        }
    }

    fn len(&self) -> usize {
        usize::from(self.first.is_some()) + self.overflow.as_ref().map_or(0, HashMap::len)
    }

    /// Forget every recorded scan, releasing any overflow storage.
    fn clear_entries(&mut self) {
        self.first = None;
        self.overflow = None;
    }
}

impl Clone for QueryCredentialScans {
    /// Starts empty and not recording: reads on a clone rescan.
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl std::fmt::Debug for QueryCredentialScans {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("QueryCredentialScans")
            .field("recording", &self.recording.is_some())
            .field("scans", &self.len())
            .finish()
    }
}

/// Per-request `FERRUM_REAL_IP_HEADER` policy state, allocated only when a
/// configured real-IP header is set or rejected (issue #7547). Keeping both
/// names behind one `Option<Box<_>>` avoids adding 48 inline bytes to every
/// `RequestContext` on the default path where `FERRUM_REAL_IP_HEADER` is
/// unset.
#[derive(Debug, Clone, Default)]
struct RealIpHeaderPolicy {
    /// Lowercase configured `FERRUM_REAL_IP_HEADER` name (if any), stripped
    /// from late request trailers on every protocol path.
    configured: Option<String>,
    /// Lowercase configured `FERRUM_REAL_IP_HEADER` name when ingress rejected
    /// it (untrusted peer, empty trust list, duplicate/non-UTF-8/malformed
    /// lines). Preserved through final egress so a plugin (such as
    /// `request_transformer`) cannot reintroduce it.
    rejected: Option<String>,
}

/// Context passed through the plugin pipeline for a single request.
///
/// Headers and query parameters are lazily materialized to avoid per-request
/// allocations on the hot path. The raw `http::HeaderMap` and query string are
/// stored at request init time; the `HashMap<String, String>` representations
/// are only built when a plugin phase actually needs them (via
/// `materialize_headers()` / `materialize_query_params()`). Query
/// materialization preserves the raw query string so security plugins can still
/// inspect duplicate pairs that collapse in the parsed `HashMap`.
#[derive(Debug, Clone)]
pub struct RequestContext {
    /// Gateway-resolved client IP used for request accounting and legacy
    /// plugins. This may be rewritten from trusted forwarding headers after
    /// the context is created.
    pub client_ip: String,
    /// Immediate downstream socket peer IP captured before trusted-proxy
    /// resolution. Mesh authz uses this for Istio `source.ip` so forwarded
    /// `remote.ip` cannot masquerade as the direct peer.
    pub direct_client_ip: String,
    /// Whether the immediate downstream socket peer is in
    /// `FERRUM_TRUSTED_PROXIES`, latched once by the HTTP frontends before any
    /// plugin phase runs. This is the SAME verdict
    /// `crate::proxy::forwarding_peer_is_trusted` produces for the primary
    /// backend builders at dispatch; carrying it lets plugin phases that build
    /// their own outbound request (`request_mirror`, `load_testing`) apply the
    /// identical client-identity strip through
    /// [`crate::proxy::headers::filter_secondary_request_headers`].
    ///
    /// Fails closed: `false` unless a frontend proved the peer is trusted, so
    /// the default empty trust list, an unparseable peer address, and every
    /// non-HTTP or synthetic context all treat the client as untrusted.
    pub forwarding_peer_trusted: bool,
    canonical_client_ip: CanonicalClientIpCache,
    pub method: String,
    /// Canonical policy path (`crate::policy_path`). Every security decision —
    /// routing, WAF, `openapi_validator`, `request_termination`, authorization,
    /// cache/replay keys, rewrites, and the assembled backend request line —
    /// must read this field so none of them can act on a different semantic
    /// path than the backend executes (advisory `GHSA-69xf-42xm-4w4f`).
    pub path: String,
    /// The client's request target exactly as received, retained only when
    /// canonicalization changed it. This private field is accessible only to
    /// the descendant `hmac_auth` module through an opaque, debug-redacted
    /// wrapper. Its wire signature binds the literal bytes the client signed.
    /// Never route, authorize, or log this value.
    raw_path: Option<hmac_auth::HmacWirePath>,
    /// The client's wire method, retained only when a frontend rewrote
    /// [`Self::method`] (HTTP/2 and HTTP/3 WebSocket Extended CONNECT become
    /// `GET`). Private to `hmac_auth`'s RFC 9421 `@method` derivation; route,
    /// policy, and backend semantics keep reading [`Self::method`].
    hmac_wire_method: Option<String>,
    /// The client's request-target, retained only when it cannot be
    /// reconstructed from the path and query (an HTTP/1.1 absolute-form
    /// target, an authority-form CONNECT, or a present-but-empty query).
    /// Private to `hmac_auth`'s RFC 9421 `@request-target` derivation through
    /// the debug-redacted wrapper.
    hmac_wire_request_target: Option<hmac_auth::HmacWirePath>,
    /// Canonical client-request authority for authentication mechanisms that
    /// bind signatures to the selected virtual host. Hostnames are
    /// ASCII-lowercased with a trailing DNS dot removed; an explicit
    /// non-default port is retained. HTTP frontends populate this after
    /// Host/`:authority` validation and before authentication.
    pub request_authority: Option<String>,
    /// Whether the browser-facing request used a cryptographic transport.
    /// HTTP/1.1, HTTP/2, and HTTP/3 initialize this from the accepted frontend
    /// transport, then a direct peer in `FERRUM_TRUSTED_PROXIES` may override it
    /// with a valid singleton overwrite or XFF-correlated appended
    /// `X-Forwarded-Proto: http` or `https` value. Cookie storage checks combine
    /// this with `request_authority` because browsers also trust HTTP localhost
    /// and loopback origins.
    pub request_is_secure: bool,
    /// Gateway-owned `X-Ferrum-Hops` count the frontend stamped for this
    /// request (`received + 1`, issue #6109), or `None` when
    /// `FERRUM_MAX_PROXY_HOPS=0` disables the hop limit. The frontend stamps
    /// it on the raw header block; the dispatch ladder and every later
    /// gateway-assertion refresh re-assert
    /// `proxy::hop_limit::effective_outbound_proxy_hops` on the outbound map
    /// (the received count for a mesh inbound hop to the local workload).
    /// Plugins must not rely on it.
    pub outbound_proxy_hops: Option<u8>,
    /// Frontend listener port that accepted this HTTP-family request.
    /// HTTP proxy resources do not carry `listen_port`, so mesh authorization
    /// uses this to evaluate Istio `to.ports` matches for HTTP traffic.
    pub frontend_listen_port: Option<u16>,
    /// SNI hostname from the frontend TLS/QUIC handshake for HTTP-family
    /// requests. Populated only when the downstream client supplied SNI.
    pub frontend_sni_hostname: Option<String>,
    /// Load-balancer snapshot generation pinned by this request. Backend
    /// admission uses it to reject a retired service-discovery target view
    /// after a structural target-set publication.
    pub lb_generation: u64,
    /// Configuration generation pinned with this request's route and policy
    /// snapshot. Transport admission uses it to prevent a late request from a
    /// retired configuration from re-publishing stale connection limits.
    pub(crate) config_generation: u64,
    /// Per-proxy lifecycle ownership generation captured at routing/admission
    /// from the published plugin-cache generation. Carried into transaction
    /// summaries so `proxy_alerts` can reject samples from a prior
    /// delete→recreate incarnation of the same proxy ID. `None` when no proxy
    /// matched.
    pub proxy_lifecycle_generation: Option<u64>,
    /// Raw HTTP headers from the request. Stored at init time and retained
    /// after `materialize_headers()` so security plugins can evaluate
    /// multi-value / non-UTF-8 field lines without the lossy folded map.
    /// Core proxy lookups (IP resolution, host extraction) read from this
    /// directly via `raw_header_get()` to avoid eagerly converting every
    /// header to an owned `String`.
    ///
    /// Held behind an `Arc` so the lightweight final-request-body hook context
    /// ([`Self::clone_for_final_request_body_hooks`]) can carry the pristine
    /// wire view — replay-partition keying reads it to distinguish a caller
    /// whose credential an earlier plugin consumed — without cloning a whole
    /// `HeaderMap` per buffered request.
    raw_headers: Option<Arc<HeaderMap>>,
    /// Materialized headers HashMap. Empty until `materialize_headers()` is
    /// called. Plugin code and backend dispatch read from this field.
    pub headers: HashMap<String, String>,
    /// Whether [`Self::materialize_headers`] has already populated `headers`
    /// from `raw_headers`. Keeps materialization one-shot while preserving the
    /// raw map for policy evaluation (mirrors query-param materialization).
    headers_materialized: bool,
    /// Request-header passthrough state (issue #6671). `Some` only on a routed
    /// request no plugin can observe, whose wire block projects 1:1 onto the
    /// materialized map: `headers` then stays empty and unmaterialized, and
    /// backend dispatch reads [`Self::request_headers_view`] instead.
    /// [`Self::materialize_headers`] ends passthrough and builds the exact map
    /// the eager path would have held.
    request_header_passthrough: Option<crate::proxy::request_headers::RequestHeaderPassthrough>,
    /// Raw query string stored for lazy parsing. `None` when empty. Preserved
    /// after query-param materialization so security plugins can inspect raw
    /// duplicate pairs. Unmodified when no query mutation/strip applies.
    raw_query_string: Option<String>,
    /// Query credential ambiguity scans that built-in redaction discovery ran
    /// during the current authentication phase; see
    /// [`QueryCredentialScans`]. Lock-free, cleared when the raw query
    /// changes, and never carried into a clone. Boxed and created only when
    /// discovery starts recording, so every other request's context stays one
    /// pointer wider rather than carrying the memo inline: H3 request futures
    /// hold the context in a stack-budgeted frame at `opt-level = 0`, and the
    /// inline memo overflowed the 2 MiB test worker in the H3 bridge tests.
    query_credential_scans: Option<Box<QueryCredentialScans>>,
    /// Backend-bound query after `request_transformer` ordered mutations.
    /// `None` means "use [`Self::raw_query_string`] unchanged" (ordinary
    /// no-transform hot path). `Some("")` is an explicit empty outbound query
    /// after a transform removed every pair. Authentication-owned strips are
    /// removed from the transformer input before query rules run, and the
    /// proxy applies [`crate::proxy::query_string_after_plugin_strips`] again
    /// as defense in depth when composing the canonical backend-visible query.
    outbound_query_string: Option<String>,
    /// Whether the proxy has observed the complete request-body stream and
    /// proven that the final pre-`before_proxy` representation is empty.
    ///
    /// Header heuristics cannot establish this for HTTP/2 or HTTP/3: a
    /// GET/HEAD request may omit `Content-Length` and still carry DATA. Replay
    /// plugins that select a retained response before final body hooks must
    /// require this private transport-owned proof rather than trusting method
    /// or framing headers. Kept out of public metadata so a client or plugin
    /// cannot forge cache eligibility.
    replay_request_body_empty_proven: bool,
    /// The `content-length` an HTTP/3 client declared on the wire, read once at
    /// admission before any plugin can rewrite request headers (issue #7679).
    /// Every native-H3 request-body reader checks the DATA it receives against
    /// it (RFC 9114 §4.1.2). `None` when no usable length was declared or the
    /// request is not HTTP/3; HTTP/1.1 framing and h2 enforce their own.
    h3_wire_request_content_length: Option<u64>,
    /// Whether query-param materialization has already populated
    /// `query_params`. Keeps materialization one-shot while preserving
    /// `raw_query_string` for inspection.
    query_params_materialized: bool,
    /// Parsed query parameters. Empty until `materialize_query_params()` is
    /// called.
    ///
    /// HTTP/1.1, HTTP/2, and HTTP/3 all materialize percent-decoded query
    /// params, so a plugin sees the same map on every frontend (#6580).
    /// After a query transform, this map is rebuilt from the ordered outbound
    /// representation (last occurrence wins) so later plugins see coherent
    /// state without re-parsing the wire query.
    pub query_params: HashMap<String, String>,
    pub matched_proxy: Option<Arc<Proxy>>,
    /// Router offset in the current dispatch path; reset when a rewrite replaces it.
    pub(crate) matched_path_strip_len: usize,
    pub identified_consumer: Option<Arc<Consumer>>,
    /// Identity string set by external auth plugins (e.g., `jwks_auth`) when no
    /// matching `Consumer` exists in the gateway. Used as the rate-limit key and
    /// for `consumer_username` in transaction logs.
    pub authenticated_identity: Option<String>,
    /// Unverified display identity requested by the authentication provider.
    /// This is forwarded separately from the gateway-owned Consumer username.
    pub authenticated_identity_header: Option<String>,
    /// Verified security realm of [`Self::authenticated_identity`]: the
    /// mechanism and verifying authority (issuer, key source, directory) that
    /// vouched for it. Committed atomically with the identity by
    /// [`utils::auth_flow::commit_authentication_attempt`] and `None` whenever
    /// no external identity was committed through that boundary.
    ///
    /// A subject string only names a user inside the authority that verified
    /// it, so a decision that authorizes on the external identity must compare
    /// this realm too. Private so a plugin that can only write the public
    /// identity string cannot also claim a realm.
    pub(crate) authenticated_identity_realm: Option<utils::auth_flow::ExternalIdentityRealm>,
    /// Authoritative GeoIP country assertion staged by `geo_restriction` for
    /// backend dispatch. Kept outside the mutable plugin header map and public
    /// metadata so later request hooks cannot replace or log a forged value.
    backend_geo_country: Option<[u8; 2]>,
    /// Authentication mechanism that succeeded (e.g., `"jwt_auth"`, `"key_auth"`).
    /// `&'static str` because every `AuthMechanism::mechanism_name()` returns a
    /// compiled-in literal — zero allocation on the hot path.
    pub auth_method: Option<&'static str>,
    /// Monotonic validity deadline supplied by the accepted authentication
    /// attempt. Contains no token, claim set, subject, or issuer material.
    pub(crate) credential_deadline_at: Option<tokio::time::Instant>,
    /// Bounded authorization-lifetime termination class latched by the relay
    /// that actually terminated this request's stream because the accepted
    /// credential's deadline (or the finite authenticated-stream maximum)
    /// elapsed (issue #3815).
    ///
    /// Used by the native-H3 and H3 cross-protocol relays, which own the QUIC
    /// request/response halves directly and therefore cannot go through the
    /// `ProxyBody` wrapper that carries this class on the H1/H2 funnel. Private
    /// and latch-once: the first terminating relay wins, so a later completion
    /// site cannot restate or overwrite it. A compiled-in literal from a closed
    /// set — never a token, claim, identity, provider name, or absolute expiry.
    authorization_termination: Option<crate::proxy::auth_lifetime::StreamAuthTermination>,
    /// Shared once-only authorization-lifetime termination latch for this
    /// request (issue #3815).
    ///
    /// Unlike `authorization_termination` (which the request path owns and
    /// mutates), this handle is cloned into detached body adapters — the
    /// client request-body upload and the client-visible response body — that
    /// can both be racing the same absolute plan on a bidirectional stream.
    /// The first to fire records the single fixed-cardinality termination; the
    /// request path reads it back to decide the pre-commitment terminal.
    /// Carries the bounded class only, never credential material.
    pub(crate) authorization_termination_latch:
        LazyShared<crate::proxy::auth_lifetime::StreamAuthTerminationLatch>,
    /// Transport-level close signal for the client connection this request
    /// arrived on (issue #3815).
    ///
    /// Captured with the accepted connection, exactly like
    /// `websocket_shutdown_rx`. The response-body watchdog uses it as the last
    /// resort when the downstream refuses to drain the authorization terminal:
    /// hyper does not poll a response body while its HTTP/2 pipe is parked on
    /// send capacity or its HTTP/1.1 connection is parked on socket
    /// writability, so without a lever on the transport the request/session
    /// accounting `ProxyBody` holds could not be released at all.
    ///
    /// `None` on frontends that own their own downstream writes and bound each
    /// one directly (the native HTTP/3 relays). Carries no credential material.
    pub(crate) authorization_connection_closer:
        Option<crate::proxy::auth_lifetime::AuthorizationConnectionCloser>,
    /// Listener-scoped shutdown signal captured with the accepted connection.
    /// WebSocket takeover retains it so listener replacement/drain terminates
    /// upgraded sessions instead of only stopping new accepts.
    pub(crate) websocket_shutdown_rx: Option<tokio::sync::watch::Receiver<bool>>,
    /// Frontend client-certificate trust session for the accepted connection
    /// (issue #3857). Present only when the peer authenticated with a client
    /// certificate on a listener whose trust domain has accepted material.
    /// WebSocket takeover retains it so a CRL / client-CA withdrawal terminates
    /// an already-upgraded session instead of only fencing new requests.
    /// Carries no certificate field — only a scope, a generation, and a
    /// cancellation latch.
    pub(crate) client_trust_session: Option<crate::tls::ClientTrustSession>,
    /// SHA-256 of the exact SOAP representation accepted by an
    /// identity-establishing `soap_ws_security` policy. The final request-body
    /// hook compares this private proof with the bytes dispatched to the
    /// backend, so a later/custom plugin cannot forge it through public
    /// metadata. Keeping a credential/body-derived digest here also prevents
    /// transaction-log serialization.
    soap_ws_security_authenticated_body_digest: Option<[u8; 32]>,
    /// The validated request trailer block the `grpc_web` translation owner
    /// split off a gRPC-Web request body. Request-private typed state rather
    /// than `metadata`: the trailer frame is already gone from the body, so a
    /// plugin deleting or rewriting a metadata entry must not be able to make
    /// dispatch silently drop (or forge) these trailers. Only `grpc_web` can
    /// populate it; every gRPC dispatch path (H1/H2, H3, retry replay) reads it,
    /// and the H1/H2 body-hook context hands it back to the live context in
    /// [`Self::adopt_final_request_body_hook_terminals`].
    pub(crate) grpc_web_request_trailers: grpc_web::StagedRequestTrailers,
    pub timestamp_received: UtcTimestamp,
    /// Whether the request's gRPC deadline state has been initialized from the
    /// inbound `grpc-timeout` value. Initialization happens once, immediately
    /// after routing and before any request-plugin or body-buffering await.
    pub(crate) grpc_deadline_initialized: bool,
    /// Whether the inbound request supplied a valid positive `grpc-timeout`.
    /// Keep this source fact separate from the effective budget so an earlier
    /// default policy cannot satisfy a later `reject_no_deadline` policy.
    pub(crate) grpc_deadline_had_valid_client_timeout: bool,
    /// Set by every enabled `request_transformer` with body rules that ran
    /// `before_proxy` for this request. Proxy core then inspects the FINAL
    /// outbound headers for content-integrity fields (`Content-Digest`,
    /// `Repr-Digest`, `Digest`, `Content-MD5`) and retires them when the body
    /// rules may rewrite the request
    /// (`crate::proxy::retire_stale_request_integrity_headers`). A plain bool
    /// so the enrollment itself never allocates.
    pub(crate) request_body_integrity_retirement: bool,
    /// Monotonic receipt instant captured with the request context. Effective
    /// budgets are added to this exact anchor, independent of wall-clock jumps.
    pub(crate) grpc_deadline_received_at: tokio::time::Instant,
    /// Effective receipt-anchored gRPC budget after every `grpc_deadline`
    /// policy has applied its default/cap decision. Kept separate from the
    /// relative header forwarded upstream so retries never re-arm the budget.
    pub(crate) grpc_deadline_budget_ms: Option<u64>,
    /// The policy budget BEFORE any `headroom_ms` reservation: the client
    /// deadline (or injected default) after every cap applied so far. Each
    /// `grpc_deadline` instance recomputes from this value, so the headroom is
    /// reserved exactly once and composition does not depend on instance order.
    pub(crate) grpc_deadline_policy_budget_ms: Option<u64>,
    /// The tightest `max_deadline_ms` any `grpc_deadline` instance has applied
    /// to this request. Kept in typed state so a default injected by a LATER
    /// instance is still clamped by an earlier instance's ceiling.
    pub(crate) grpc_deadline_ceiling_ms: Option<u64>,
    /// The largest `headroom_ms` any `grpc_deadline` instance requested for
    /// this request. Reserved once from a client-supplied deadline.
    pub(crate) grpc_deadline_headroom_ms: u64,
    /// Single monotonic absolute deadline shared by request phases, backend
    /// attempts, retry backoff, and streaming response bodies.
    pub(crate) grpc_deadline_at: Option<tokio::time::Instant>,
    /// Explicit compiled-in diagnostic rejection phase staged by an H3
    /// plain-bridge request-side upload terminal (e.g., `408` upload timeout or
    /// `413` upload oversize) and consumed by `write_plain_gateway_error_terminal`
    /// right before the wire write.
    pub(crate) pending_h3_terminal_rejection_phase: Option<&'static str>,
    /// Route-scoped total request deadline for a NON-gRPC request, armed once
    /// by [`Self::arm_route_request_deadline`] from the matched rule's
    /// [`Self::route_override_request_timeout_ms`] and anchored to the same
    /// receipt instant as `grpc_deadline_at`. gRPC-flavored requests never set
    /// this: their route deadline is folded into `grpc_deadline_at` instead, so
    /// the existing absolute-deadline machinery owns their terminals.
    pub(crate) route_request_deadline_at: Option<tokio::time::Instant>,
    /// Route-scoped per-attempt TOTAL budget for a NON-gRPC request, armed by
    /// [`Self::arm_route_request_deadline`] from the matched rule's
    /// [`Self::route_override_attempt_timeout_ms`]. Proxy core starts a fresh
    /// budget for every backend attempt once that attempt is handed to the
    /// backend. gRPC-flavored requests never set this: they fold the budget
    /// into `grpc_deadline_at` instead (see
    /// [`Self::grpc_route_attempt_timeout`]).
    pub(crate) route_attempt_timeout: Option<Duration>,
    /// The same per-attempt budget for a gRPC-flavored request. While it is
    /// set, `grpc_deadline_at` is the earlier of the receipt-anchored total
    /// budget and the current attempt's budget, so the existing RPC deadline
    /// machinery owns its terminals and the backend is told the attempt's
    /// remaining budget in `grpc-timeout`.
    pub(crate) grpc_route_attempt_timeout: Option<Duration>,
    /// The current gRPC attempt's budget instant while it is the BINDING RPC
    /// deadline (strictly earlier than the receipt-anchored total), set by
    /// [`Self::begin_grpc_route_attempt`] and cleared by
    /// [`Self::end_grpc_route_attempt`]. An RPC-deadline expiry after the
    /// request was sent is then the rule's per-attempt backend bound, charged
    /// to the backend, not the client's deadline
    /// ([`Self::grpc_deadline_is_route_attempt_budget`]).
    pub(crate) grpc_route_attempt_deadline_at: Option<tokio::time::Instant>,
    /// The mesh attempt whose outcome the handler is waiting for, so that the
    /// terminal record of a request that is aborted meanwhile can name its
    /// destination. Empty between attempts. Not visible to plugins and not
    /// serialized.
    pub(crate) mesh_attempt: crate::proxy::mesh_egress_observability::MeshAttempt,
    /// Once any `grpc_deadline` instance requests gateway-time subtraction,
    /// every later instance forwards the same remaining budget instead of
    /// subtracting receipt-to-hook elapsed time again.
    pub(crate) grpc_deadline_header_is_remaining: bool,
    /// Whether the gateway selected the canonical client-visible deadline
    /// response for this request. Keep this typed provenance out of metadata:
    /// backend or plugin-controlled `grpc-status`/`grpc-message` text must not
    /// unlock the write-biased terminal H3 completion path.
    gateway_deadline_response_selected: bool,
    /// Whether the response in hand is proxy core's charged backend deadline
    /// terminal (`Backend deadline exceeded`, #5744): a gRPC attempt budget
    /// expiry charged to the backend after the request was sent. It is written
    /// after that deadline passed, so the post-dispatch response phases bound
    /// every hook as over the gateway's own deadline terminal while keeping the
    /// charged wording. Set only by trusted proxy code; cleared when the attempt
    /// ends for retry backoff or a new attempt starts.
    charged_backend_deadline_terminal: bool,
    /// Phase of the matched route rule's total request deadline that produced
    /// this request's gateway-authored `504`, or `None` when none did. Any
    /// phase other than `dispatch` means no backend held the request, which
    /// selects the `request_timeout` `X-Gateway-Error` token instead of
    /// `backend_timeout`. Set only by
    /// [`Self::mark_route_request_timeout_exceeded`]; typed so a plugin-written
    /// `route_request_timeout` metadata value can neither select the token nor
    /// make the gateway believe a phase is already recorded.
    route_request_timeout_phase: Option<&'static str>,
    /// Latest dispatch outcome, retaining possible execution across retries.
    /// Only trusted transport code may set this; it is not serialized.
    backend_dispatch_state: BackendDispatchState,
    /// Error class of the LATEST dispatch attempt (`None` when it produced a
    /// backend response or nothing was dispatched). Written beside
    /// `backend_dispatch_state` by the same trusted transport call, so a
    /// response-phase plugin can tell a gateway-authored transport-failure
    /// response (timeout, reset, refused) from a real origin status without
    /// reading plugin-writable metadata. Not serialized.
    last_backend_dispatch_error_class: Option<crate::retry::ErrorClass>,
    /// Diagnostic-reference slot of this request (issue #5767). `None` unless
    /// `FERRUM_DIAGNOSTIC_REFS` enabled the store. Set only by the HTTP
    /// frontends; the terminal transaction log records the request's detail
    /// into it. Not visible to plugins and not serialized.
    diagnostic_slot: Option<Arc<crate::diagnostic_ref::DiagnosticSlot>>,
    /// `otel_tracing` per-attempt CLIENT span recorder (issue #5864). `None`
    /// unless an exporting `otel_tracing` instance sampled this request. Not
    /// visible to plugins and not serialized.
    backend_attempt_trace: Option<Arc<crate::plugins::otel_tracing::BackendAttemptTrace>>,
    /// The tracing plugin that established this request's gateway `SERVER`
    /// span (`trace_id` / `span_id` / `traceparent` in `metadata`). First
    /// claim wins; a sibling tracing plugin then reuses that identity instead
    /// of re-deriving it. Typed so a plugin-written metadata value can neither
    /// claim nor release it. Not serialized.
    gateway_trace_owner: Option<crate::plugins::otel_tracing::GatewayTraceOwner>,
    /// Whether the gateway selected the health-neutral retained-response
    /// capacity terminal (`503` / gRPC `RESOURCE_EXHAUSTED`) or its deterministic
    /// JSON output-policy counterpart (`502`) for this request.
    /// Once set, later body hooks, transforms, final validators, cache stores,
    /// and trailer reframes must preserve that terminal rather than treating
    /// normalize's rewrite bool as an ordinary body rewrite
    /// (GHSA-pwcm-6rh8-f2gh).
    gateway_capacity_response_selected: bool,
    /// Whether the gateway selected the fixed request-representation terminal
    /// (`400`) because a claimed backend-visible request body could not be
    /// reduced to plaintext (`GHSA-3973-47g5-4mcx`).
    ///
    /// Same role as `gateway_capacity_response_selected`, for the other terminal
    /// the request gate can author: once set, the response-body policy pipeline
    /// that finalizes the rejection must publish the gateway's error payload as
    /// written instead of re-deciding it against operator rules meant for
    /// application responses. Typed and private, because the metadata reason
    /// beside it is plugin-writable and can authorize nothing.
    gateway_representation_response_selected: bool,
    /// One-shot record that a trusted hook authored a complete final
    /// gateway/protocol terminal while replacing an uncommitted rejection from
    /// the deliberately-late reject-path `after_proxy` chain.
    ///
    /// The synthetic lifecycle re-decides its final client-visible body policy
    /// after that chain, because the chain can relabel a BACKEND or synthetic
    /// producer's representation. Only a replacement whose plugin explicitly
    /// declares `rejection_replacement_is_final_body_policy_terminal` is a
    /// different thing: it is the gateway's own final answer for a request that
    /// was already refused. Ordinary fail-closed/custom replacements remain
    /// subject to re-decision when they change status or representation scope.
    /// Scoped to that one trusted path and taken exactly once.
    final_body_policy_terminal_replacement: bool,
    /// One-shot signal that a response-body inspector could not reserve a
    /// retained-response transform window and needs the enclosing
    /// `on_response_body` loop to install the shared capacity terminal.
    /// Marked by inspection paths (for example `ai_response_guard` residual /
    /// preflight scans); taken when the shared installer runs so it cannot
    /// leak into another phase or retry generation (GHSA-pwcm-6rh8-f2gh).
    buffered_response_capacity_refusal_pending: bool,
    /// Size evidence from the bounded JSON writer; consumed before the generic
    /// pending bit so deterministic policy and aggregate capacity stay distinct.
    response_transform_size_refusal_pending: Option<usize>,
    /// Refines the shared terminal fence with gateway output-policy provenance.
    response_transform_size_refusal_selected: bool,
    /// Monotonic request-global proof that at least one response-caching
    /// instance served a HIT or REVALIDATED response. Kept outside public
    /// metadata so sibling/custom plugins cannot clear or forge the signal
    /// consumed by fail-closed response negotiation.
    response_cache_hit: bool,
    /// Genuine HTTP status from the origin/backend response, recorded once by
    /// proxy core at the start of `run_after_proxy_hooks` before any
    /// `after_proxy` hook can reject and replace the client-visible response.
    /// `None` when no origin response was received (pre-dispatch rejects,
    /// transport failures that never yield headers, gateway-only synthetics).
    /// Kept private so request metadata cannot forge origin success for
    /// invalidation or similar origin-success boundaries.
    origin_http_response_status: Option<u16>,
    /// Whether the backend answered a request the client declared as gRPC or
    /// gRPC-Web in gRPC, decided from the backend's own response head before
    /// any response hook ran. `None` for every other request, and whenever no
    /// backend head was received or the gateway answered in gRPC itself.
    ///
    /// The request's flavor is only what the client asked for: a backend that
    /// ignores the media type answers with an ordinary HTTP document. Kept
    /// private so request metadata cannot forge it.
    origin_response_is_grpc: Option<bool>,
    /// Client-visible HTTP wire transport stamped once at frontend intake
    /// (H1/H2 in `crate::proxy`, H3 in `crate::http3::server`).
    ///
    /// Private: it is authoritative transport provenance for declarative plugin
    /// execution triggers, so a plugin or a client header must never be able to
    /// restate it. `None` for direct plugin callers and tests that never went
    /// through a frontend.
    request_wire_transport: Option<HttpWireTransport>,
    /// Whether the frontend classified this request as recognized gRPC-Web.
    /// Stamped beside `request_wire_transport` from the same pre-routing
    /// classification the dispatchers already computed.
    request_is_grpc_web: bool,
    /// Whether that recognized gRPC-Web request declared text (base64)
    /// framing in its own `Content-Type`. Decided from the immutable inbound
    /// field at frontend intake, because the negotiated response type can name
    /// the other mode and a request hook can rewrite the header.
    request_is_grpc_web_text: bool,
    /// Memoized per-instance execution-trigger decisions, keyed by the opaque
    /// process-local token the plugin cache assigned to each triggered
    /// instance.
    ///
    /// One request evaluates a given instance's trigger at most once, so every
    /// phase of that instance agrees even after a later plugin rewrites the
    /// path, headers, or query. Empty (and non-allocating) unless some
    /// effective instance actually carries a trigger; bounded by the number of
    /// triggered instances on the published chain.
    plugin_trigger_decisions: Vec<(u64, bool)>,
    /// Extra metadata plugins can attach
    pub metadata: MetadataMap,
    /// Most complete built-in AI usage snapshot for Prometheus export.
    /// Kept outside public metadata so backend/operator metadata cannot mint or
    /// overwrite trusted token and cost series.
    pub(crate) ai_usage_export: Option<AiUsageExport>,
    /// Prefix that supplied the selected token fields. Cost is selected
    /// independently, so its provenance cannot distort later token tie-breaks.
    ai_usage_export_token_prefix: Option<Arc<str>>,
    /// Prefix that supplied the selected trusted cost. This remains private so
    /// public metadata cannot influence deterministic multi-instance pricing.
    ai_usage_export_cost_prefix: Option<Arc<str>>,
    /// Aggregate CORS policy state staged across every attached CORS instance
    /// and consumed by the cache-inserted CORS finalizer. Kept outside public
    /// metadata so policy details never enter transaction logs.
    pub(crate) cors_state: cors::CorsRequestState,
    /// Per-plugin request-scoped working state, allocated on first use.
    ///
    /// Every collection a plugin family stages for its own later phases lives
    /// in [`PluginRequestState`] behind one `Option<Box<..>>` rather than as
    /// two dozen inline maps and sets. A request whose proxy configures none of
    /// those families — the common edge proxy — therefore constructs, moves,
    /// clones, and drops a single null pointer instead of building and tearing
    /// down every collection's hasher state per request, and `RequestContext`
    /// itself (which lives across every await in the handler future) shrinks by
    /// the same amount. Read through [`RequestContext::plugin_state`], mutate
    /// through [`RequestContext::plugin_state_mut`] (which materializes) or
    /// [`RequestContext::plugin_state_opt_mut`] (which does not).
    plugin_state: Option<Box<PluginRequestState>>,
    /// Credential header names precomputed by the plugin cache for safe
    /// diagnostics and policy calls. Kept outside public metadata so plugin
    /// configuration details do not enter transaction logs.
    request_headers_to_redact: Option<Arc<Vec<String>>>,
    /// Names every late request-trailer boundary strips for this route: the
    /// credential locations above plus every owned gateway-assertion header
    /// (`claim_headers` destinations), precomputed by the plugin cache.
    request_trailer_strip_headers: Option<Arc<Vec<String>>>,
    /// Per-request `FERRUM_REAL_IP_HEADER` policy state (configured and/or
    /// rejected name, issue #7547). Boxed and `None` whenever
    /// `FERRUM_REAL_IP_HEADER` is unset so ordinary requests carry one null
    /// pointer instead of two inline `Option<String>` slots.
    real_ip_header_policy: Option<Box<RealIpHeaderPolicy>>,
    /// Every gateway-assertion request header a plugin on the matched route
    /// owns, whatever any trigger decides (plugin cache view). `None` when the
    /// route owns none.
    route_owned_request_assertion_headers: Option<Arc<Vec<String>>>,
    /// Buffered response policy provenance, present only while the ordered
    /// `after_proxy` chain is processing a merged gRPC header+trailer view.
    /// Shared through `Arc` so the rare hook-preflight context clone remains
    /// cheap; the live request uses `Arc::make_mut` after the clone is dropped.
    buffered_initial_response_header_policy_state:
        Option<Arc<BufferedInitialResponseHeaderPolicyState>>,
    /// Backend/gateway response-header provenance used only when an absolute
    /// gRPC deadline can replace an uncommitted buffered response.
    buffered_deadline_response_header_provenance:
        Option<Arc<BufferedDeadlineResponseHeaderProvenance>>,
    /// Client-visible HTTP flavor classified before any plugin hook can mutate
    /// request headers. Fault rejection shaping consults this fixed value so a
    /// transformer cannot add or remove native-gRPC semantics mid-pipeline.
    request_http_flavor: HttpFlavor,
    /// H3 routing outcome retained outside plugin/log metadata until response commitment.
    pub(crate) h3_response_upstream_is_fallback: bool,
    /// The client's original `Accept-Encoding` field value, captured with the
    /// raw wire headers before any `before_proxy` hook runs.
    ///
    /// The representation gate decides whether it may publish decoded identity
    /// bytes from what the CLIENT negotiated, and by the time it runs the
    /// header map no longer describes that: `request_transformer` (priority
    /// 3000) can remove or rewrite `Accept-Encoding` before `compression`
    /// (priority 4050) ever takes its own snapshot, and `compression` itself
    /// strips the header for the backend request. Both would erase an explicit
    /// `identity;q=0` and let a protected encoded response be decoded and served
    /// as a representation the client refused.
    ///
    /// Kept as a private write-once field rather than in `ctx.metadata` so no
    /// plugin can rewrite or delete the evidence it records. Set exactly once,
    /// at request init, by [`crate::proxy::stamp_original_request_metadata`].
    original_accept_encoding: Option<String>,
    /// Whether client-visible rejection responses for this request cross a
    /// WebSocket handshake boundary. Set once after request-flavor detection so
    /// the shared reject finalizer can remove transport-owned handshake fields
    /// after every ordered response hook without reclassifying or allocating.
    websocket_response_boundary: bool,
    /// Set by the process-global `prometheus_metrics` request hook when it
    /// observed this transaction. Gates the gRPC message scanners (see
    /// [`crate::plugins::mesh::prometheus_helpers::request_observes_grpc_messages`]).
    ///
    /// A typed bit rather than a `metadata` marker so the per-request hook
    /// allocates nothing; it never reaches transaction logs.
    prometheus_metrics_observed: bool,
    /// Per-request memo of duplicate-object-member screens over governed JSON
    /// bodies (advisory `GHSA-c78j-5w9p-cpq6`). `openapi_validator`,
    /// `body_validator`, and `ai_tool_governor` can all inspect the same
    /// buffered body in one hook stage; the first screen's verdict is staged
    /// here so the chain scans it once.
    ///
    /// Entries are keyed on the body's SHA-256 digest and length — never on an
    /// assertion a client, a backend, or `ctx.metadata` can write — so a
    /// transform that rewrites the body is re-screened rather than inheriting a
    /// stale verdict. Private for the same reason as the digest ledgers above: a
    /// body digest must not reach transaction logs.
    pub(crate) json_scan_memo: crate::util::json_dup_keys::JsonScanMemo,
    /// Bounded plaintext view of the backend-visible request body, staged by the
    /// shared request representation gate
    /// ([`crate::plugins::request_representation`]) immediately before the final
    /// request-body hooks run, and only when the finalized bytes carry a
    /// non-identity `Content-Encoding` that a configured policy claims
    /// (`GHSA-3973-47g5-4mcx`).
    ///
    /// `None` is the ordinary case and means "the finalized bytes ARE the
    /// plaintext" — never "no proof available": the gate rejects every governed
    /// representation it could not decode, so a claiming hook that reads through
    /// [`RequestContext::inspectable_final_request_body`] is guaranteed
    /// plaintext or no request at all.
    ///
    /// Typed and outside `metadata` deliberately: this is decoded client body
    /// content, so it must never reach a transaction log, and no plugin may
    /// fabricate or clear it.
    ///
    /// [`bytes::Bytes`] rather than `Vec<u8>` because the allocation OWNS its
    /// share of the aggregate request-decode budget
    /// ([`crate::proxy::response_buffer_budget`], `GHSA-pwcm-6rh8-f2gh`). Three
    /// properties follow from that and all three are load-bearing:
    ///
    /// * the charge is released exactly when the last handle drops, so
    ///   completion, rejection, deadline, cancellation, and re-finalization are
    ///   all just drops and no path has to remember to release;
    /// * `RequestContext` derives `Clone`, and a `Vec` clone would duplicate an
    ///   attacker-amplified allocation with no second charge behind it. A
    ///   `Bytes` clone shares the one owner, so the plaintext is charged exactly
    ///   once however many contexts reference it;
    /// * a claiming hook can take a cheap owned handle
    ///   ([`RequestContext::inspectable_final_request_body_owned`]) instead of
    ///   copying the plaintext out to escape a borrow of `ctx`.
    governed_request_body_plaintext: Option<bytes::Bytes>,
    /// Whether this request is replaying an already-finalized client
    /// representation — a `response_caching` HIT/REVALIDATED or a
    /// `request_deduplication` idempotent replay. The shared synthetic
    /// rejection path must not run ordinary presentation transforms (body or
    /// response-header rewrite rules) over it again. Inspection and final-body
    /// validation still run over the replayed client representation, and a
    /// current redaction decision can require its own transform or fail closed.
    /// Kept private so request metadata cannot suppress transforms or inspection,
    /// and unrelated synthetic short-circuits cannot opt into the skip.
    pub(crate) finalized_response_replay: bool,
    /// Set by a `response_caching` HIT that replays a `HEAD` response stored
    /// without `Content-Length`. The representation length is unknown, so the
    /// shared synthetic finalizer must not advertise the empty replay body's
    /// `0` (#7652). Private, like `finalized_response_replay`.
    pub(crate) head_replay_length_unknown: bool,
    /// A semantic-cache hit contains decoded JSON, so its transport encoding
    /// must be planned after the synthetic response's final header rules.
    /// Private provenance keeps ordinary rejection responses out of this path.
    pub(crate) semantic_cache_response_replay: bool,
    /// Response-side runtime-overlay gate provenance, pinned once for this
    /// request (see [`GatePolicyStamp`]).
    ///
    /// Plugins that persist a client-visible representation across requests
    /// (today `response_caching`) stamp this value onto the stored entry and
    /// refuse to replay an entry stamped with a different policy, so a
    /// representation produced under one runtime-overlay policy can never be
    /// replayed under another. Pinning once per request — rather than reading
    /// the gates again at storage time — is what makes the stamp provenance
    /// rather than a guess. Kept private so request metadata cannot forge one.
    pub(crate) response_policy_stamp: Option<GatePolicyStamp>,
    /// Content digest of the effective *static* response-side presentation
    /// policy for this request's proxy and protocol: every enrolled instance's
    /// accepted config ([`Plugin::response_presentation_policy`]), folded in
    /// configured execution order.
    ///
    /// Copied once from the request's plugin-cache view, so it describes
    /// exactly the instances that will run on this request's response path.
    /// `None` means the effective policy could not be established — either no
    /// view was attached, or the proxy carries a
    /// [`ResponsePresentationPolicy::Dynamic`] plugin whose rewrite comes from
    /// live runtime state. A plugin that retains a representation for later
    /// replay must fail closed on `None` rather than claim provenance it cannot
    /// substantiate. Kept private so request metadata cannot forge one.
    pub(crate) response_presentation_policy_digest: Option<[u8; 32]>,
    /// Whether a successful terminate-mode serverless invocation produced the
    /// current synthetic response. Unlike ordinary plugin rejections, every
    /// final 2xx-5xx function response is application-owned content and must run
    /// through the buffered response-body lifecycle when configured. Kept out
    /// of public metadata so a custom plugin cannot opt an unrelated rejection
    /// into that contract.
    pub(crate) serverless_terminate_response: bool,
    /// Set when a plugin whose short-circuit is an origin-authored
    /// representation ([`Plugin::rejects_with_origin_response`]) rejected
    /// this request. Noted through `&self` by the rejection funnel. Gateway
    /// response repairs that apply only to gateway-authored errors — the
    /// `WWW-Authenticate` challenge guarantee (issue #6774) — skip such a
    /// response. Kept private so request metadata cannot forge it.
    pub(crate) origin_rejection: std::sync::OnceLock<()>,
    /// Set when a backend dispatcher released this request's unfinished
    /// streaming upload because it left the attempt before the backend
    /// answered (issue #8062). The gateway will not read the rest of the
    /// body, so the HTTP/1.1 frontend marks its response `Connection: close`
    /// (RFC 9112 §9.6) and the connection ends after it. Noted through
    /// `&self` by the dispatcher.
    pub(crate) client_upload_released: std::sync::OnceLock<()>,
    /// Set when gateway policy replaced the response this request was about
    /// to send — a body-policy, size, representation, header-policy, or
    /// `after_proxy` rejection — so an origin short-circuit that was replaced
    /// is no longer treated as origin-authored (issue #6774).
    pub(crate) gateway_response_replacement: std::sync::OnceLock<()>,
    /// `WWW-Authenticate` challenge for re-authenticating the committed
    /// principal, recorded by the committing mechanism when the mechanism name
    /// alone does not decide it — a `jwks_auth` principal authenticated with a
    /// DPoP-bound token answers `DPoP error="invalid_token"` (RFC 9449 §7.1).
    /// Read by the authorization-expiry terminals (issue #6774).
    pub(crate) reauthentication_challenge: Option<&'static str>,
    /// The framed unary DATA payload and terminal trailers a validated
    /// `serverless_function` terminate invocation authored for this request.
    ///
    /// This is the ONLY provenance that authorizes native-gRPC reject
    /// normalization to emit DATA + terminal trailers instead of the
    /// trailers-only error contract. Reject body shape and reject
    /// `content-type`/`grpc-status` headers are reachable by any plugin, so they
    /// are never treated as provenance. Authorization is byte-exact
    /// (`FramedGrpcUnaryProvenance`), which keeps an `after_proxy` decorator
    /// that rewrites the reject body — and any later unrelated rejection on the
    /// same request — on the trailers-only path. Kept out of public metadata so
    /// a custom plugin cannot mint it.
    pub(crate) serverless_grpc_terminate_frame: Option<Arc<ServerlessGrpcTerminateFrame>>,
    /// Deduplication instance currently publishing an owned terminal response
    /// from the observe-only committed hook. This transient private marker lets
    /// the ordinary publication path retain in-flight protection when no replay
    /// can be stored. Committed hooks run sequentially, so at most one instance
    /// occupies the slot.
    pub(crate) serverless_owned_dedup_publication: Option<u64>,
    /// Incoming request path captured once by the first auto-family compressor
    /// before backend routing can rewrite `path`. All compressor instances share
    /// this single bounded snapshot, and public metadata cannot spoof it.
    pub(crate) ai_prompt_compressor_classification_path: Option<String>,
    /// Whether the authoritative wire transform has reset provisional
    /// `before_proxy` compressor counters for this request.
    pub(crate) ai_prompt_compressor_wire_stats_started: bool,
    /// Final-hook rejection staged when configured preserve-marker sanitation
    /// cannot safely produce bounded provider-visible bytes. Kept private so
    /// request metadata cannot spoof or clear the fail-closed decision.
    pub(crate) ai_prompt_compressor_marker_reject_status: Option<u16>,
    /// Final-hook rejection staged by `request_transformer` when its JSON body
    /// rules met a document they cannot evaluate faithfully (duplicate object
    /// member names, an invalid surrogate escape, an exhausted duplicate-key
    /// screen budget, or a well-formed document `serde_json` could not
    /// materialize; GHSA-pq95-952r-2x32). `transform_request_body*` has no
    /// rejection channel, so it records the PRODUCING instance's private id
    /// here and only that instance's `on_final_request_body_with_context`
    /// consumes it and refuses the request: a header-only or disabled sibling
    /// can neither issue nor swallow another instance's refusal. The first
    /// producer owns it. Kept private so request metadata cannot spoof or clear
    /// the fail-closed decision.
    pub(crate) request_transformer_ambiguous_body_refusal: Option<u64>,
    /// Response counterpart of `request_transformer_ambiguous_body_refusal`:
    /// the producing `response_transformer` instance's id, recorded by its body
    /// transform and consumed (and turned into a `502`) by the same instance's
    /// `finalize_client_visible_response_body`, so the ambiguous backend bytes
    /// are never published (GHSA-pq95-952r-2x32).
    pub(crate) response_transformer_ambiguous_body_refusal: Option<u64>,
    /// Encoding selected by the built-in compression plugin for the response it
    /// will create at the gateway. This is authoritative ownership state for
    /// distinguishing planned gateway compression from an already-encoded
    /// origin response; public plugin metadata is not trusted for that security
    /// decision.
    gateway_response_compression_algorithm: Option<&'static str>,
    /// Process-local compression instance that owns the one-shot request-body
    /// decode. Kept out of public metadata so sibling/custom plugins cannot
    /// spoof ownership, and stored as a scalar to avoid a per-request String
    /// allocation on the body-transform hot path.
    compression_request_decode_owner: Option<u64>,
    /// Process-local compression instance that owns the one-shot response-body
    /// encode. This remains private for the same ownership and allocation
    /// reasons as `compression_request_decode_owner`.
    compression_response_encode_owner: Option<u64>,
    /// Process-local compression instance that reserved response-buffer admission
    /// in `before_proxy`, before the response-buffer decision. First-wins across
    /// sibling instances so at most one response permit is held per request. The
    /// reservation is what bounds the population of response bodies admitted onto
    /// the compression-only buffered path; `after_proxy` consumes this instance's
    /// reserved permit rather than acquiring a fresh one on the hot path.
    compression_response_admission_owner: Option<u64>,
    /// Set when `before_proxy` negotiated a compressible coding but could not
    /// obtain bounded response-buffer admission. The response then streams identity (or
    /// fails closed with 406 when identity is prohibited) instead of buffering
    /// for a compression it cannot run; `after_proxy` must not reacquire.
    compression_response_admission_declined: bool,
    /// Effective `compression` instances that registered in `before_proxy` and
    /// have not yet taken their `after_proxy` response decision.
    ///
    /// Content negotiation is a decision about the whole configured chain, not
    /// about one instance: an instance whose `algorithms` or `content_types`
    /// cannot serve this response says nothing about whether a later sibling
    /// can. Counting the outstanding decisions is what lets the fixed `406`
    /// terminal wait until every eligible instance has declined, instead of the
    /// first one refusing on behalf of the rest (issue #5092). `0` — the
    /// `before_proxy` chain never reached compression, as on a short-circuited
    /// `response_caching` HIT — means this instance is the only decider left.
    compression_response_decisions_pending: u32,
    /// Reserved response-buffer admission permit for gateway compression.
    /// Codec CPU admission is acquired separately, immediately before the
    /// blocking transform, and this permit is held across that transform so the
    /// retained-body population never exceeds the response-buffer budget. Drop
    /// releases this slot on cancellation; clones do not duplicate the
    /// exclusive permit.
    compression_response_buffer_permit: HeldResponseBufferPermit,
    /// Validated plaintext staged by the rare buffered request-decode fallback
    /// (headers stripped in `before_proxy` without a mutable body view). The
    /// owning transform must emit these bytes so the backend never sees a
    /// compressed body without `Content-Encoding`.
    compression_staged_request_plaintext: Option<Vec<u8>>,
    /// The request-decode charge that covers the staged plaintext until the
    /// owning transform emits it.
    compression_staged_decode_charge: crate::proxy::response_buffer_budget::DecodeChargeHold,
    /// Set when the response-encode owner cannot produce bytes that match a
    /// previously committed gateway `Content-Encoding`. Shared transform loops
    /// must restore an identity representation (or otherwise fail closed)
    /// instead of forwarding plaintext under a coded header.
    compression_response_encode_aborted: bool,
    /// Process-unique id for an attached response-stream inspector chain.
    /// Assigned only after at least one configured plugin opts into streaming
    /// hooks for the response, and cleared again when every factory returns
    /// `None`. Stateful plugins use it to correlate inspector-owned results
    /// with [`Plugin::on_response_stream_terminated`] without putting internal
    /// correlation keys in transaction metadata.
    pub(crate) response_stream_id: Option<u64>,
    /// Completion signal paired with `response_stream_id`. The detached H1/H2
    /// inspector task may still be finishing an async decision after the
    /// downstream body is dropped; terminal logging waits on this signal before
    /// draining plugin write-back state.
    response_stream_completion: Option<Arc<ResponseStreamCompletion>>,
    /// A2A gateway detection state staged between request and response hooks,
    /// owned by the one `a2a_gateway` instance that claimed the request.
    ///
    /// Kept out of public metadata so Agent Card rewriting can work even when
    /// `observability.emit_metadata` is disabled, and instance-keyed so a
    /// sibling instance with a disjoint endpoint scope cannot apply its own
    /// payload-capture or rewrite policy to a response it never claimed
    /// (`GHSA-593v-25wm-37mw`). Boxed because most requests never touch it.
    pub(crate) a2a_gateway_claim: Option<Box<A2aGatewayClaim>>,
    /// Exact upstream/public resource URI pair used to route an MCP
    /// `resources/read` request. Kept out of public metadata so upstream URI
    /// details cannot enter transaction logs, while the response hook can
    /// preserve the public URI spelling the client actually requested.
    pub(crate) mcp_response_resource_binding: Option<(String, String)>,
    /// Gateway-authenticated public→upstream tool-name rewrite staged by
    /// `mcp_gateway` aggregate routing for a `tools/call`. Kept out of public
    /// metadata so forgeable `mcp.*` keys cannot mint policy identity, while
    /// `ai_tool_governor`'s final-body recheck can evaluate the routed call
    /// under the public name only when the final wire name exactly matches
    /// this trusted upstream alias.
    pub(crate) mcp_trusted_tool_name_rewrite: Option<(String, String)>,
    /// What the owning `mcp_gateway` aggregate router admitted for a request it
    /// routes upstream — message kind and method, selected destination and
    /// upstream session, upstream item identity, and admitted arguments —
    /// re-checked over the FINAL backend-visible request so a later transform
    /// cannot swap the operation after admission. Private for the same reason
    /// as the claims around it: forgeable `mcp.*` metadata must not be able to
    /// mint, alter, or clear it. `Arc` so the final-body hook context clone
    /// shares it.
    pub(crate) mcp_admission: Option<Arc<mcp_gateway::McpAdmissionRecord>>,
    /// Identity of the `mcp_gateway` instance that admitted this request in
    /// `before_proxy`, and therefore the only instance whose response-phase
    /// policies may act on it.
    ///
    /// Admission deliberately permits several `mcp_gateway` instances on one
    /// proxy with disjoint `endpoint.path` scopes, but every configured
    /// instance is invoked on EVERY response phase of every request. Without a
    /// positive owner the private claims below read as "some mcp_gateway set
    /// this", and a sibling — including one whose inner `config.enabled` is
    /// `false` — would consume another instance's validator and apply its own
    /// `validation.max_upstream_response_bytes` to traffic it never routed.
    ///
    /// The owner is recorded rather than re-derived from `ctx.path` because a
    /// route rewrite can rebase that path before the response phases run;
    /// re-deriving would silently DISABLE the owner's own fail-closed result
    /// enforcement. Private for the same reason as the claims it guards: a
    /// forgeable `mcp.*` metadata key must not be able to transfer ownership.
    pub(crate) mcp_owner_instance: Option<u64>,
    /// The exact JSON-RPC `id` wire token of the singleton MCP request this
    /// context admitted, retained so a gateway-authored terminal answer can
    /// name the call the client is still waiting on.
    ///
    /// Response-phase refusals (result validation, an unusable upstream
    /// representation) are authored after the request body is gone, and an
    /// error carrying `id: null` never resolves a pending call. Bounded at
    /// admission by the same reflected-id byte limit the request path uses, so
    /// retaining it cannot become an unbounded per-request allocation. Batch
    /// bodies and genuinely unidentified requests leave this `None` and stay
    /// eligible for `id: null`. Private so no forged key can redirect a
    /// refusal onto another request's id.
    pub(crate) mcp_request_json_rpc_id: Option<String>,
    /// When set, `mcp_gateway` must validate the buffered `tools/call` result
    /// against this exact compiled `outputSchema` validator before any
    /// caller-visible response or audit publication. The `Arc` is pinned from
    /// the routed catalog entry at dispatch so public
    /// `mcp.response_rewrite.*` metadata cannot substitute or clear
    /// enforcement, and a later catalog refresh cannot change the in-flight
    /// snapshot. Kept out of public metadata so forgeable keys cannot opt a
    /// response into or out of enforcement.
    pub(crate) mcp_validate_tool_result: Option<Arc<jsonschema::Validator>>,
    /// Set while `mcp_gateway` dispatches a member of an aggregate JSON-RPC
    /// batch. Routed handlers then validate policy without dialing upstream or
    /// returning `Continue`, because executing a batch member from
    /// `before_proxy` would bypass every later configured plugin phase.
    ///
    /// This is a network-dispatch boundary, so it is deliberately **not** in
    /// `metadata`: that map is public plugin scratch space that inbound
    /// request data and sibling plugins can write. Keeping it private means no
    /// forged `mcp.*` key can either force or clear the guard, and it never
    /// reaches transaction metadata.
    pub(crate) mcp_batch_forbids_upstream: bool,
    /// Aggregate-router multiplexed SSE listener staged by `mcp_gateway` for a
    /// GET attach. Kept out of public `metadata` so a forgeable key cannot
    /// attach to, or steal, a session's event stream.
    ///
    /// This is a Clone-able HANDLE, not the stream itself: the body behind it
    /// is claimed by a one-shot compare-and-swap
    /// (`AggregateSseListener::take_body`), so a `RequestContext` clone shares
    /// the same lease and can never duplicate or divert delivery. If no
    /// transport ever claims it — because a later plugin replaced the
    /// rejection — dropping the last handle releases the session's
    /// single-listener slot instead of stranding it.
    pub(crate) mcp_aggregate_sse: Option<mcp_aggregate_sse::AggregateSseListener>,
    /// Lease for the JSON-RPC request stream identity this request opened,
    /// before any catalog refresh or upstream dispatch began. It governs the
    /// POST's own `text/event-stream` response, per-session concurrency, and
    /// cancellation. Private for the same reason as the listener lease: a
    /// forgeable metadata key must not be able to open, steal, or terminate
    /// another request's stream identity.
    ///
    /// Dropping the context is the exact-once release path for every ending a
    /// request can have — inline answer, backend or body error, policy
    /// replacement, cancellation, transport disconnect — so no cleanup task is
    /// ever spawned and no identity can leak its per-session capacity.
    pub(crate) mcp_sse_stream: Option<mcp_aggregate_sse::AggregateSseStream>,
    /// POST-attached response retained privately until final response policy
    /// and the authoritative authorization gate have accepted it.
    pub(crate) mcp_sse_publication: Option<mcp_aggregate_sse::AggregateSsePublication>,
    /// The backend request an `mcp_gateway` OpenAPI bridge `tools/call` was
    /// committed to, and the backend response it received. Private so no
    /// forgeable metadata key can start, redirect, or skip the conversion of
    /// a bridged call, and so its query and body never reach transaction
    /// metadata. The claim is an `Arc`, shared by the request-body hook clone.
    pub(crate) mcp_bridge: Option<mcp_openapi_bridge::McpBridgeState>,
    /// Backend request method selected by a plugin for this request, or
    /// `None` to forward the client's own method.
    ///
    /// Only `mcp_gateway`'s OpenAPI bridge sets it (a `POST` MCP `tools/call`
    /// becomes, for example, `GET /pets/7`), and only to a static token from a
    /// fixed set that excludes `HEAD`, `OPTIONS`, `TRACE`, and `CONNECT`, so
    /// client response framing never changes. The H1/H2 and native H3
    /// ladders read it once, after every `before_proxy` pass; the common path
    /// pays one `Option` test and no allocation. `ctx.method` keeps the
    /// client's method for policy and logging.
    pub(crate) backend_method_override: Option<&'static str>,
    /// Client-visible HTTP status a response normalizer selected for the
    /// representation it just produced, consumed by
    /// [`normalize_response_body_for_inspection`] only when that same
    /// normalizer's replacement was installed. `mcp_gateway`'s OpenAPI bridge
    /// uses it to answer a converted backend response (any status) as the
    /// JSON-RPC result it now is, which always rides HTTP 200.
    pub(crate) normalized_response_status: Option<u16>,
    /// Whether reserved `waf.*` metadata has been cleared for this request.
    ///
    /// `metadata` is intentionally public plugin scratch space. WAF-owned log
    /// fields are mirrored there for compatibility, but the authoritative
    /// copy lives in `waf_owned_metadata` so other plugins or inbound request
    /// data cannot spoof WAF transaction-log fields.
    pub(crate) waf_metadata_initialized: bool,
    /// JWT audiences emitted by mesh `jwks_auth` for Istio
    /// `request.auth.audiences` conditions. Kept out of `metadata` so JWT
    /// claim material does not flow into transaction logs.
    pub mesh_request_auth_audiences: Vec<String>,
    /// JWT scalar/string-array claims emitted by mesh `jwks_auth` for Istio
    /// `request.auth.claims[...]` conditions. Kept structured so list claims
    /// retain item boundaries and are not serialized into transaction logs.
    pub mesh_request_auth_claims: HashMap<String, JwtAuthAttributeValue>,
    /// DER-encoded client certificate from mTLS handshake (first cert in chain).
    /// Populated when the connection used TLS with client certificate verification.
    /// Shared via Arc to avoid cloning cert bytes for each request on HTTP/2 connections.
    pub tls_client_cert_der: Option<Arc<Vec<u8>>>,
    /// DER-encoded CA/intermediate certificates from the client's TLS certificate chain.
    /// Contains all certificates after the peer cert (index 1+) sent during the handshake.
    /// Used by the mtls_auth plugin for per-proxy CA fingerprint verification.
    pub tls_client_cert_chain_der: Option<Arc<Vec<Vec<u8>>>>,
    /// Connection-local cache of `mtls_auth` certificate-derived decisions.
    /// Shared by all HTTP/2 or HTTP/3 requests on the same TLS connection so
    /// X.509 parsing and issuer-chain cryptography run once per plugin policy.
    #[doc(hidden)]
    pub mtls_auth_connection_cache: Option<Arc<crate::plugins::mtls_auth::MtlsAuthConnectionCache>>,
    /// Connection-local cache of the peer-cert SPIFFE extraction outcome.
    /// Shared by all HTTP/2 or HTTP/3 requests on the same TLS connection so
    /// the `spiffe_identity` plugin parses the peer certificate DER once per
    /// connection rather than once per multiplexed request.
    #[doc(hidden)]
    pub peer_spiffe_extraction_cache:
        Option<Arc<crate::plugins::mesh::spiffe_identity::SpiffeIdentityConnectionCache>>,
    /// Peer SPIFFE identity, populated by the `spiffe_identity` plugin when the
    /// client certificate carries a `spiffe://` URI SAN. `None` for non-mesh
    /// deployments and for clients that present a non-SPIFFE certificate.
    /// Plugins downstream of `spiffe_identity` may read this for identity-aware
    /// authorization (e.g. mesh policy evaluation in Phase C).
    pub peer_spiffe_id: Option<crate::identity::SpiffeId>,
    /// Set when `spiffe_identity` derived [`Self::peer_spiffe_id`] from the
    /// peer's X.509 SVID on this connection (GHSA-qqg9-3r2g-fh44).
    ///
    /// Private and crate-set, through
    /// [`Self::admit_certificate_spiffe_principal`] only, so a certificate-
    /// derived principal is never conflated with a kernel-attested
    /// (node-waypoint eBPF) or HBONE-asserted one: those carry no leaf validity
    /// window, so bounding them by a certificate deadline would be a fiction.
    /// The authorization-lifetime machinery treats a marked request as
    /// authenticated, which is what makes the deadline admitted alongside it
    /// actually enforceable on SPIFFE-only policy chains (`spiffe_identity` +
    /// `mesh_authz`, no `mtls_auth`). Carries no certificate, DN, SAN, serial,
    /// or absolute expiry.
    peer_spiffe_certificate_principal: bool,
    /// Cumulative nanoseconds spent by plugins making external HTTP calls
    /// (via `PluginHttpClient::execute_tracked`). Shared across all plugin
    /// invocations for this request — clone-safe via Arc.
    pub plugin_http_call_ns: Arc<std::sync::atomic::AtomicU64>,
    /// Cumulative nanoseconds spent running the reject-path `after_proxy` and
    /// synthetic response-body hooks inside
    /// `finalize_reject_response_with_after_proxy_hooks` (H1/H2/HBONE reject
    /// path). Those H1/H2/HBONE call sites add their phase `plugin_execution_ns`
    /// *before* invoking the finalizer, so without this the (potentially
    /// expensive — e.g. `ai_response_guard`/`ai_semantic_firewall` over a
    /// synthetic AI body) hook time would be misattributed to gateway overhead.
    /// `log_rejected_request_with_path` folds this into
    /// `latency_plugin_execution_ms`, matching the H3 reject path, which already
    /// times these hooks inline. Clone-safe via Arc; stays 0 on the H3 path
    /// (which never calls the finalizer), so it never double-counts there.
    pub reject_hook_execution_ns: Arc<std::sync::atomic::AtomicU64>,
    /// Set once a sidecar mesh-mTLS, HBONE, or Unix-socket dispatcher proved
    /// the client abandoned its upload before the backend response head
    /// (issue #6776). Read into the terminal summary's `client_disconnected`.
    pub(crate) proven_client_upload_abort: crate::proxy::upload_pump::ProvenClientUploadAbort,
    /// Receivers for mirror response metadata from every dispatched
    /// `request_mirror` instance on this request.
    ///
    /// Each enabled instance that actually selects work (sampling hit, including
    /// saturated concurrency drops) pushes one watch receiver. Sampled-out
    /// instances leave no slot. Bounded by the number of configured instances
    /// that dispatch on this request — never a singleton last-writer slot.
    /// Collected by detached mirror logging so each destination emits its own
    /// `mirror: true` summary.
    pub mirror_result_rxs: Vec<tokio::sync::watch::Receiver<Option<MirrorResponseMeta>>>,
    /// Per-instance `request_mirror` body admission decided during the
    /// `authorize` phase — before any request body is collected.
    ///
    /// Advisory `GHSA-jv66-mq44-m9v3`: sampling and bounded mirror admission
    /// must run ahead of body collection so a percentage-zero, sampled-out, or
    /// saturated request keeps streaming instead of buffering an attacker-sized
    /// body that no shadow request will ever use. An admitted entry owns the
    /// instance's concurrency permit and its reserved slice of the aggregate
    /// retained-byte budget for the whole pre-`before_proxy` buffering window,
    /// and releases both when the context is dropped on any early-return,
    /// cancellation, or body-error path. `before_proxy` takes the entry exactly
    /// once, so the lease is never released twice.
    ///
    /// Private (with `pub(crate)` accessors) so no plugin can forge, clear, or
    /// observe another instance's admission. Its custom `Clone` intentionally
    /// clears the staged value: response-side context clones must not release a
    /// lease the live request still owns.
    request_mirror_admissions: request_mirror::RequestMirrorAdmissions,
    /// One-shot HMAC work staged before request-body collection and consumed
    /// at authentication. This is private rather than transaction metadata so
    /// credential/signature/Consumer secret data cannot be forwarded or
    /// logged. Its custom `Clone` intentionally clears the staged value.
    hmac_prebuffer_state: hmac_auth::HmacPrebufferState,
    /// Binary-safe request body bytes, populated when a plugin requires the
    /// body before `before_proxy` (e.g., `request_mirror`). Unlike the
    /// `"request_body"` metadata key (UTF-8 only), this preserves non-UTF-8
    /// payloads such as gRPC protobuf.
    pub request_body_bytes: Option<bytes::Bytes>,
    /// Precomputed body hashes for integrity-verifying authentication plugins.
    /// Keeping fixed-size hashes avoids retaining a second full body while the
    /// sole buffered representation continues to the backend.
    pub request_body_sha256: Option<[u8; 32]>,
    pub request_body_sha512: Option<[u8; 64]>,
    /// The operator's configured response-body ceiling
    /// (`FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES`), `0` meaning unlimited.
    ///
    /// Carried on the context because the buffered representation gate
    /// ([`crate::plugins::response_representation`]) decompresses on the
    /// response path and must not let a decode exceed the same bound the wire
    /// path enforces: a small compressed body that passes the wire check could
    /// otherwise inflate past the operator's limit and be forwarded as the
    /// larger identity representation. Set from `ProxyState` by the H1/H2 and
    /// H3 request handlers; a default-constructed context leaves it `0`, which
    /// falls back to the gate's own hard ceiling.
    pub max_response_body_size_bytes: usize,
    /// Transport evidence about whether request DATA may follow the head,
    /// recorded once by the frontend that built this context.
    ///
    /// * `Some(false)` — the transport PROVED the request ends with its head:
    ///   an HTTP/1.1 request with no body framing (or `Content-Length: 0`), or
    ///   an HTTP/2 HEADERS frame carrying END_STREAM.
    /// * `Some(true)` — a body may follow: declared HTTP/1.1 framing, an
    ///   HTTP/2 stream left open after HEADERS, and every HTTP/3 request (the
    ///   `h3` request stream exposes no end-of-stream signal before the first
    ///   read).
    /// * `None` — no transport evidence (synthetic and test contexts); body
    ///   governance falls back to the declared `Content-Length` /
    ///   `Transfer-Encoding` framing.
    ///
    /// Read by request-body policies that must not let an omitted
    /// `Content-Length` / `Content-Type` stand in for proof of an empty body.
    pub(crate) inbound_request_body_may_follow: Option<bool>,
    /// Strictest active *route-scoped* request-body ceiling enforced by this
    /// request's matched plugin set (`Plugin::enforced_request_body_limit`),
    /// or `None` when no matched plugin enforces one.
    ///
    /// Deliberately stores the route ceiling alone rather than a pre-folded
    /// effective value: `None` then means "no route policy", and every request
    /// path folds it with the applicable global knob at the point of use via
    /// [`crate::proxy::effective_request_body_limit`]. A default-constructed
    /// context therefore behaves exactly like the pre-fix global-only path
    /// instead of silently reading as "unlimited" and relaxing a real bound
    /// (`GHSA-xrfj-852f-645j`).
    pub route_request_body_limit_bytes: Option<u64>,
    /// Strictest active *route-scoped* response-body ceiling enforced by this
    /// request's matched plugin set (`Plugin::enforced_response_body_limit`),
    /// or `None` when no matched plugin enforces one. Same fold-at-use contract
    /// as [`Self::route_request_body_limit_bytes`].
    pub route_response_body_limit_bytes: Option<u64>,
    /// Whether this request's matched plugin view can attach a streaming
    /// response inspector that rewrites the client-visible bytes after
    /// `after_proxy` (`PluginCapabilities::HAS_RESPONSE_STREAM_HOOKS`, e.g. an
    /// `sse` `retry_ms` prefix or an `ai_*` stream inspector). Precomputed at
    /// plugin-cache build and stamped with the route body ceilings by
    /// `PluginCacheRequestView::stamp_route_body_policy`. `None` means the
    /// context was never stamped and must be read as "may rewrite": a strict
    /// whole-body policy then cannot treat a backend `Content-Length` as a
    /// proof of the final size.
    pub route_may_rewrite_response_stream: Option<bool>,
    /// Shared counter for request body bytes received from the client,
    /// populated by proxy body handlers and read by the summary builders.
    ///
    /// Populated at four points in the request path:
    /// 1. Buffered-collect sites (`Incoming::collect().await`): written once
    ///    with the final `body_bytes.len()` after collection completes.
    /// 2. Streaming forward with size limit (`SizeLimitedIncoming`): updated
    ///    per polled frame through the counter shared at construction
    ///    (`SizeLimitedIncoming::new_with_counter`).
    /// 3. Streaming forward without size limit (`CountingIncoming` wrapping
    ///    the `Incoming` body): same shared-counter pattern
    ///    (`CountingIncoming::new_with_counter`).
    /// 4. Prebuffered bodies (populated earlier by plugins like
    ///    `request_mirror`): copied from the buffered `Bytes::len()`.
    ///
    /// Summary builders read this via `load(Ordering::Acquire)` and populate
    /// `TransactionSummary.bytes_sent`. A zero value is skipped at
    /// serialization time, so empty/GET/HEAD requests do not inflate logs.
    ///
    /// Clone-safe via `Arc` — all proxy paths share one counter per request.
    pub bytes_sent_observed: Arc<std::sync::atomic::AtomicU64>,
    /// Complete gRPC length-prefixed request messages observed while forwarding
    /// the request body. Shared with streaming body adapters; summary builders
    /// load with `Acquire` at log time.
    pub grpc_request_messages_observed: Arc<std::sync::atomic::AtomicU64>,
    /// Complete gRPC length-prefixed response messages observed while streaming
    /// the response body to the client.
    pub grpc_response_messages_observed: Arc<std::sync::atomic::AtomicU64>,
    /// Whether this request arrived via TLS 1.3 0-RTT early data.
    /// Set on HTTP/3 via quinn's `into_0rtt()` detection, and on HTTPS via the
    /// `Early-Data: 1` header (RFC 8470) from upstream proxies/CDNs.
    pub is_early_data: bool,
    /// Optional watch on the *client transport* carrying this request.
    ///
    /// Stamped by frontends that can observe peer departure without polling
    /// (and therefore without competing for ownership of) the request body.
    /// Today that is the HTTP/3 frontend, which watches QUIC connection close.
    /// `None` on HTTP/1.1 and HTTP/2, where hyper owns the connection state and
    /// no such side-channel exists.
    ///
    /// Only deliberately parked work consults this — currently injected fault
    /// delays. It is not a general request-cancellation channel and must not
    /// become one without a hot-path review: awaiting it costs a boxed future.
    #[doc(hidden)]
    pub peer_connection: Option<PeerConnectionSignal>,
    /// Aggregate fail-closed decision staged by cache-managed
    /// `mesh_route_dispatch` instances. The cache inserts a finalizer directly
    /// after the last instance so disjoint rules can all participate before a
    /// 404 is emitted. Kept out of public metadata and transaction logs.
    pub(crate) mesh_route_dispatch_reject_unmatched: bool,
    /// Whether any cache-managed `mesh_route_dispatch` instance matched.
    /// Kept separate from route overrides because rewrite-only and transform-
    /// only rules are successful matches too.
    pub(crate) mesh_route_dispatch_matched: bool,
    /// Plugin-set override for the proxy's `upstream_id`. When `Some`, the
    /// dispatch path uses this instead of `proxy.upstream_id`. Used by
    /// `mesh_route_dispatch` to implement Istio `VirtualService` header/method
    /// route matching without per-match `Proxy` materialization.
    ///
    /// **Pool-key invariant**: every connection-pool key that mentions
    /// upstream identity MUST derive from this override when set. See
    /// `RequestContext::effective_upstream_id`.
    pub route_override_upstream_id: Option<String>,
    /// Plugin-set override for the proxy's `backend_host`. Same contract as
    /// `route_override_upstream_id`; the dispatch path falls back to
    /// `proxy.backend_host` when this is `None`.
    pub route_override_backend_host: Option<String>,
    /// Plugin-set override for the proxy's HTTP-family backend wire scheme.
    ///
    /// Used by body-aware routers such as `mcp_gateway` when a request-selected
    /// direct upstream URL carries a different `http`/`https` scheme than the
    /// placeholder proxy. Stream schemes are intentionally not accepted here.
    pub route_override_backend_scheme: Option<BackendScheme>,
    /// Plugin-set override for the proxy's `backend_port`. Same contract as
    /// `route_override_upstream_id`.
    pub route_override_backend_port: Option<u16>,
    /// Plugin-set override for the proxy's resolved backend TLS identity.
    ///
    /// When `route_override_upstream_id` points at another upstream, dispatch
    /// re-resolves this from the upstream snapshot automatically. Plugins that
    /// override a direct backend host/port can set this field explicitly when
    /// the destination uses different mTLS materials.
    ///
    /// Shared (`Arc`) so a producer that precomputed its TLS policy at config
    /// load (`mesh_route_dispatch` per-rule `backend_tls`) publishes it with a
    /// refcount bump instead of deep-cloning the SAN allow-list and paths on
    /// every matched request. Equality is by value, so claim witnesses that
    /// compare it keep their exact-configuration semantics.
    pub route_override_resolved_tls: Option<Arc<BackendTlsConfig>>,
    /// Plugin-set override for the proxy's backend response/read timeout.
    /// Used by mesh L7 route dispatch so route-local policy follows the
    /// matched predicate even when the hot router selected a later fallback
    /// proxy for the same public path.
    ///
    /// On the reqwest dispatch path this is the header-wait bound around
    /// `send()` plus the idle-between-frames `backend_read_timeout_ms` on
    /// streaming bodies. `Some(0)` deliberately means "no gateway-imposed
    /// idle or header-wait bound" (dispatch only arms a timer when the
    /// effective value is non-zero), which is how a long-running streamed
    /// generation opts out of the placeholder proxy's default.
    pub route_override_backend_read_timeout_ms: Option<u64>,
    /// Plugin-set TOTAL request deadline for the matched rule, in
    /// milliseconds from request receipt (Gateway API
    /// `HTTPRoute.rules[].timeouts.request`).
    ///
    /// Unlike [`Self::route_override_backend_read_timeout_ms`], which bounds
    /// one backend attempt, this spans every attempt, retry backoff, and the
    /// streaming response body. It is request-scoped policy only: it never
    /// changes the effective `Proxy` and is not part of
    /// [`Self::has_route_overrides`]. `None` means no route deadline; a
    /// matching `mesh_route_dispatch` rule replaces it like every other
    /// override field.
    pub route_override_request_timeout_ms: Option<u64>,
    /// Plugin-set TOTAL bound on each backend attempt for the matched rule, in
    /// milliseconds (Gateway API `HTTPRoute.rules[].timeouts.backendRequest`).
    ///
    /// Where [`Self::route_override_backend_read_timeout_ms`] bounds an
    /// attempt's header wait and the idle gap between frames, this bounds the
    /// attempt's whole duration, response body included. Every retry attempt
    /// gets a fresh budget, and [`Self::route_override_request_timeout_ms`]
    /// still bounds the whole transaction. Request-scoped policy only, like
    /// the total deadline: it never changes the effective `Proxy` and is not
    /// part of [`Self::has_route_overrides`].
    pub route_override_attempt_timeout_ms: Option<u64>,
    /// Plugin-set override for the proxy's backend connect timeout.
    ///
    /// Counterpart to [`Self::route_override_backend_read_timeout_ms`] for
    /// plugins that repoint a request at a direct third-party destination whose
    /// operator-configured connect budget differs from the placeholder proxy's.
    /// Without it, a direct provider claim silently inherits the matched proxy's
    /// `backend_connect_timeout_ms` and the plugin's own configured connect
    /// budget is never applied.
    pub route_override_backend_connect_timeout_ms: Option<u64>,
    /// Plugin-set override for the proxy's retry policy. Outer `None` means
    /// no override; `Some(None)` intentionally clears the selected proxy's
    /// retry policy for this route. Shared (`Arc`) so a route-local policy
    /// compiled at config load is published without a per-request deep clone.
    pub route_override_retry: Option<Option<Arc<RetryConfig>>>,
    /// Per-rule request header transforms published by `mesh_route_dispatch`
    /// when a matching rule carries `request_transform` rules (Istio
    /// `VirtualService.http[].headers.request.{set,add,remove}`). Enabled
    /// `request_transformer` instances apply only their static header rules;
    /// proxy core applies this list exactly once after the last eligible
    /// transformer in the chain so route-level writes remain authoritative.
    /// Shared via `Arc` so the dispatch hot path clones a pointer rather than
    /// the rule list.
    pub route_override_request_transform:
        Option<Arc<Vec<utils::route_header_transform::RouteHeaderTransformRule>>>,
    /// Per-rule response header transforms; counterpart to
    /// `route_override_request_transform`. Applied once by proxy core after
    /// every eligible `response_transformer` has run its static header rules.
    pub route_override_response_transform:
        Option<Arc<Vec<utils::route_header_transform::RouteHeaderTransformRule>>>,
    /// Whether the matched `mesh_route_dispatch` rule published a
    /// `route_override_response_transform` for this request.
    ///
    /// Unlike the override slot itself, this survives
    /// `finalize_route_override_response_headers`' `take()`, so response-trailer
    /// governance resolved at any point of the response can still tell that a
    /// route-level response-header policy applied. The rules-free
    /// `response_transformer` consumer keys its request-conditional unbounded
    /// trailer policy on it. Set and cleared together with the override slot
    /// by every matching dispatch instance.
    pub route_override_response_transform_published: bool,
    /// Plugin-set override for the request path forwarded to the backend.
    /// Set by `mesh_route_dispatch` when a matching rule carries an Istio
    /// `VirtualService.http[].rewrite.uri`. The proxy dispatch path rebases the
    /// outgoing request line / backend URL to this value AFTER the
    /// `before_proxy` phase (the original `ctx.path` stays intact for logging
    /// and route selection, which already happened). `None` keeps the
    /// request's own path. Honored on the H1/H2/gRPC/reqwest backend dispatch
    /// path. Replacing the path resets the router strip offset; ordinary
    /// rewrites still compose with the selected backend base path.
    pub route_override_path: Option<String>,
    /// The request path as the client addressed it, kept when
    /// `rebase_route_override_path` first replaces `path` with a route's rewrite.
    /// `None` while `path` is still the client's own. Read through
    /// [`RequestContext::client_request_path`].
    path_before_route_rewrite: Option<String>,
    /// Backend-effective path that successfully passed the final route policy
    /// boundary. Not exposed through the public plugin API, so custom plugins
    /// cannot forge the path consumed by security-sensitive deferred work such
    /// as request mirroring.
    authorized_backend_path: Option<String>,
    /// Treat `route_override_path` as an absolute backend path by disabling
    /// `strip_listen_path` and clearing `backend_path` on the effective proxy.
    /// Used by direct upstream
    /// routers when the override is already the final upstream URL path rather
    /// than a virtual-service rewrite relative to the selected public route.
    pub route_override_path_is_absolute: bool,
    /// Plugin-set override for the `Host` / `:authority` forwarded to the
    /// backend. Set by `mesh_route_dispatch` for an Istio
    /// `VirtualService.http[].rewrite.authority`. The proxy dispatch path
    /// rewrites the forwarded `host` header to this value after `before_proxy`.
    /// `None` preserves the request's own authority.
    pub route_override_authority: Option<String>,
    /// Whether a direct-backend route override also revokes the selected
    /// proxy's inherited `Proxy.dns_override` pin.
    ///
    /// Host-text equality is not destination equality: an operator can pin a
    /// proxy's `backend_host` to a fixed address with `dns_override`, and a
    /// plugin that repoints the request at a THIRD-PARTY endpoint whose
    /// hostname happens to equal that same text would otherwise keep dialing
    /// the operator's pinned address while carrying the third party's
    /// credential (`GHSA-xhp5-hqj8-3mwg`). A direct provider claim therefore
    /// states its DNS intent explicitly instead of relying on host text having
    /// changed.
    ///
    /// Kept `pub(crate)` and typed rather than published through metadata: it is
    /// a routing decision, not observability, and no custom plugin should be
    /// able to forge it.
    pub(crate) route_override_dns_policy: RouteOverrideDnsPolicy,
    /// Private, typed provider claim published by the winning `ai_stream_router`
    /// instance (`GHSA-xhp5-hqj8-3mwg`).
    ///
    /// Holds the opaque owner identity plus the exact model, destination, TLS,
    /// DNS, and backend-visible query this request was committed to at claim
    /// time. It is deliberately NOT metadata: it carries a query string (which
    /// can contain client secrets a transform relocated), the model that
    /// selected the provider, and an ownership token — none of which may be
    /// forgeable from configuration, logs, or a response. The public
    /// `ai_stream_router.*` metadata keys mirror some of it for observability
    /// and are never read back for enforcement. Its lifetime is exactly this
    /// request context.
    pub(crate) ai_stream_router_claim: Option<Box<ai_stream_router::AiStreamRouterClaim>>,
    /// In node-waypoint mesh topology, the Kubernetes pod UID resolved from
    /// the eBPF socket-cookie record at accept time. Set by the connection
    /// admit path alongside `peer_spiffe_id`; `None` for non-mesh
    /// deployments and for mesh topologies other than `NodeWaypoint`.
    ///
    /// Plugins use this to disambiguate source-pod identity when one
    /// listener serves many pods. Pair with `node_waypoint_policy_scope`
    /// for the pre-resolved per-pod scope cache.
    pub node_waypoint_pod_uid: Option<[u8; 16]>,
    /// Pre-resolved per-pod policy scope for node-waypoint mode.
    ///
    /// Populated by the connection admit path by looking up the source
    /// pod's `PolicyScopeCache` from the `NodeWaypointIdentityResolver`.
    /// `mesh_authz` consults this when filtering policies whose
    /// `PolicyScope` is namespace- or workload-selector-bound, because
    /// the shared listener carries no single proxy identity that fits
    /// the slice-level filter that other topologies use.
    pub node_waypoint_policy_scope: Option<Arc<crate::modes::mesh::runtime::PolicyScopeCache>>,
    /// ServiceWaypoint L7 provenance (issue #7501): set ONLY on an inner HTTP
    /// request served inside an L7-terminated ServiceWaypoint HBONE tunnel,
    /// from facts the outer `CONNECT` verified (the bound Service port and the
    /// outer `baggage`). Never set by any outer listener, never derived from
    /// the inner request, never serialized. `mesh_authz` reads a trusted
    /// `source.principal` assertion only from its `outer_baggage`, and the
    /// router resolves the request only inside its bound Service's partition.
    pub service_waypoint_l7:
        Option<Arc<crate::modes::mesh::service_waypoint_l7::ServiceWaypointL7Context>>,
    /// The caller principal `mesh_authz` honored from the OUTER `CONNECT`'s
    /// trusted HBONE `source.principal` assertion for a ServiceWaypoint L7
    /// inner request (issue #7501) or L4 relay (issues #7780, #8087). Set ONLY
    /// by `mesh_authz`, and only when
    /// the assertion passed every assertor gate; `None` everywhere else. Read
    /// through [`RequestContext::mesh_source_principal`], which source-based
    /// routing (`match.sourceNamespace`) and the outbound HBONE asserted
    /// source use, so both follow the caller authorization evaluated, never
    /// the asserting transport peer.
    pub(crate) mesh_asserted_source_principal: Option<crate::identity::SpiffeId>,
    /// Per-destination authorization verdicts `mesh_authz` records for a
    /// carried NodeWaypoint VirtualService route whose `mesh_route_dispatch`
    /// rules can select a destination other than the route's own (issue
    /// #7383). Private and typed, never metadata: route dispatch and proxy
    /// core admit the destination the request finally reaches only on its own
    /// verdict
    /// (`plugins::mesh::authz::admit_node_waypoint_route_branch_for_effective_destination`).
    /// `None` on every other route and topology.
    pub(crate) node_waypoint_route_branch_authz:
        Option<crate::plugins::mesh::authz::NodeWaypointRouteBranchAuthz>,
    /// Mesh traffic direction stamped by the listener that accepted this
    /// request. `Some(Inbound)` for mesh inbound mTLS / HBONE termination
    /// listeners; `Some(Outbound)` for the outbound capture listener;
    /// `None` for non-mesh listeners (file/db/cp/dp HTTP entrypoints).
    ///
    /// Mesh-aware plugins (e.g., `workload_metrics`) gate span emission
    /// on this so a single plugin instance can serve both directions and
    /// CLIENT vs SERVER span kinds reflect which side of the hop the
    /// listener represents.
    pub mesh_direction: Option<MeshTrafficDirection>,
    /// Pre-NAT original destination of an iptables-REDIRECTed connection,
    /// read once per accepted connection on mesh outbound capture listeners
    /// (`SO_ORIGINAL_DST`) and shared by every request on the connection.
    /// `None` on non-capture listeners, non-Linux platforms, and
    /// non-redirected (direct-dial) traffic. Mesh outbound routing uses the
    /// port to disambiguate multi-port services; the full address is the
    /// `loadBalancer.simple=PASSTHROUGH` target hint passed to
    /// `backend_dispatch::select_upstream_target` (including the HBONE paths
    /// in `src/proxy/hbone_proxy.rs`), and is preferred for
    /// [`Self::destination_ip`].
    pub orig_dst: Option<std::net::SocketAddr>,
    /// Local (destination) IP of the frontend connection this request arrived
    /// on, stamped once at accept from the listener's bound address or the
    /// accepted socket's own local address. For a mesh sidecar this is the
    /// receiving pod IP; behind a wildcard bind it is the address the kernel
    /// actually delivered the connection to.
    ///
    /// `mesh_authz` uses it for Istio's `destination.ip` condition, preferring
    /// [`Self::orig_dst`] when the listener captured a pre-NAT original
    /// destination. It is a transport fact only — never derived from
    /// `Host`, `X-Forwarded-*`, or any other client-settable input, because a
    /// client that could choose it would choose which destination-scoped
    /// AuthorizationPolicy rule judges it. `None` when the accept path could
    /// not resolve one; `mesh_authz` then fails a `destination.ip` condition
    /// closed rather than treating the attribute as absent.
    pub destination_ip: Option<std::net::IpAddr>,
    /// Mesh outbound service port selected by the router after host/path
    /// routing and optional original-destination disambiguation. Used by
    /// `mesh_authz` for Istio `destination.port` when an outbound request has
    /// no captured original destination, such as direct dials to a single-port
    /// service in dev/non-Linux setups. `None` outside mesh outbound routes.
    pub mesh_outbound_destination_authz_port: Option<u16>,
    /// Authorization destination port for a matched Sidecar `ingress[]` route
    /// or synthesized inbound HBONE relay (TCP ambient/Waypoint or UDP
    /// EgressGateway). For ingress (F6 §6.2), this is the operator-declared
    /// LISTENER port (e.g. `8443`), stamped by the request handler from
    /// `select_mesh_inbound_port_route`. For HBONE relays this is the CONNECT
    /// authority port (the ServiceEntry port for UDP egress), kept separate
    /// from a targetPort-remapped socket dial port. `mesh_authz` uses this so
    /// an `AuthorizationPolicy` `port` / `destination.port` rule scoped to the
    /// declared port matches — authorizing on the dial/backend port would let
    /// a DENY on the declared port fail OPEN. `None` for service-port default
    /// inbound routes (which authorize on the container/backend port, matching
    /// Istio inbound authz) and outside ingress/HBONE-relay synthesis.
    pub mesh_inbound_listener_authz_port: Option<u16>,
    /// Concrete local (destination) address of the accepted mesh INBOUND
    /// connection — the pod IP the peer actually reached, resolved even behind
    /// a wildcard bind (issue #4150).
    ///
    /// This is the own-pod proof the authenticated inbound CONNECT relay guard
    /// uses: on a `Sidecar` / `Ambient` terminator, an authority equal to this
    /// address is provably THIS proxy's own workload, so relaying to it does
    /// not hand the peer another pod's inbound surface. It is a transport fact
    /// only — never derived from `Host`, `:authority`, `X-Forwarded-*`, or any
    /// other client-settable input, because a peer that could choose it could
    /// choose which pod this node relays into.
    ///
    /// Kept SEPARATE from [`Self::destination_ip`], which prefers a captured
    /// pre-NAT `orig_dst` and is shaped for `mesh_authz`'s `destination.ip`
    /// attribute. `None` outside mesh inbound listeners and whenever the accept
    /// path could not resolve one; the guard then admits no own-pod
    /// destination and falls back to the termination inventory alone.
    pub mesh_inbound_terminator_ip: Option<std::net::IpAddr>,
    /// Whether this request is a mesh CONNECT (byte-stream or datagram HBONE)
    /// whose payload the proxy relays opaquely instead of parsing.
    ///
    /// The CONNECT's own method, path, authority, headers and request
    /// credentials describe the tunnel, not the application requests written
    /// into it, so `mesh_authz` must treat every HTTP-only attribute as
    /// unobservable for it. Set by the proxy from the request's wire shape
    /// before any plugin runs; it can only be set, never cleared, so no plugin
    /// can return a relay to ordinary HTTP evaluation.
    hbone_connect_relay: bool,
    /// Set exactly once by `run_finalized_request_egress_hooks` when the
    /// finalized-request-egress phase has run for this request. The phase is
    /// reachable from several dispatch ladders (H1/H2 terminal preparation,
    /// H1/H2 ordinary preparation, the native-gRPC branch, and the H3 terminal
    /// preparation); this flag keeps an irreversible external side effect
    /// exactly-once across all of them.
    pub finalized_request_egress_dispatched: bool,
    /// Set once this request's terminal transaction record has started: the
    /// shared log funnel ([`log_with_mirror`]) or a detached delivery of it
    /// took the request's terminal summary (issue #6768). The H1/H2 frontend's
    /// [`crate::proxy::client_abort_scope::ClientAbortScope`] reads it when hyper
    /// drops the handler future, so a request cancelled while its own terminal
    /// log is in flight never also gets a client-abort record.
    pub(crate) terminal_record: TerminalRecordLatch,
    /// Typed copy of the `mesh.source.*` / `mesh.destination.*` label
    /// projection that `workload_metrics` and the gateway's mesh dispatch
    /// overlay produced for this request (issue #6793). Allocated by the first
    /// stamp or dispatch overlay, so its presence does not mean a stamp ran.
    /// Private, so no plugin can author it; metric emission builds its key from
    /// it.
    pub(crate) mesh_labels: Option<Box<crate::plugins::mesh::telemetry_facts::MeshLabelShadow>>,
    /// Whether `workload_metrics` may leave the label keys out of `metadata`
    /// for this request. Set by the dispatcher from the request's plugin view
    /// before any plugin runs, and only when no plugin in that view can
    /// observe the labels (`Plugin::observes_mesh_label_metadata`); defaults
    /// to the eager, always-projected behavior.
    pub(crate) mesh_label_projection_deferred: bool,
}

/// Latch recording how far a request's terminal transaction record has got
/// (see [`TerminalRecordState`]): the logged status and a "started" bit set when
/// the shared log funnel takes the summary, a "finished" bit once every inline
/// sink and the runtime counters are settled, and a "counted" bit set when the
/// handler counts the request in the gateway's request/status counters.
///
/// Atomic only because the log funnel holds the context by shared reference;
/// a request's handler, its funnel, and the client-abort scope all run on the
/// request's own task. A clone starts UNSET: a cloned context is never the
/// authoritative request, so whatever it logs cannot stand in for the
/// request's own terminal record.
#[derive(Debug, Default)]
pub(crate) struct TerminalRecordLatch(std::sync::atomic::AtomicU32);

const TERMINAL_RECORD_STARTED: u32 = 1 << 16;
const TERMINAL_RECORD_FINISHED: u32 = 1 << 17;
const TERMINAL_STATUS_COUNTED: u32 = 1 << 18;

impl TerminalRecordLatch {
    /// Note that the handler has counted this request in the gateway's
    /// request/status counters, so a client abort never counts it again
    /// (issue #6768). Called at every H1/H2 handler counting site.
    #[inline]
    pub(crate) fn mark_counted(&self) {
        self.0.fetch_or(
            TERMINAL_STATUS_COUNTED,
            std::sync::atomic::Ordering::Relaxed,
        );
    }
}

/// How far a request's own terminal transaction record has got when its
/// handler stops (issue #6768).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalRecordState {
    /// No terminal summary was handed to the log funnel.
    NotStarted,
    /// The funnel took a summary with this status, and its inline delivery had
    /// not finished. A cancellation now leaves the remaining sinks to detached
    /// delivery, but the handler's own status count, which follows the log, is
    /// still owed.
    InFlight { status: u16 },
    /// The summary's inline delivery finished, or it was handed to detached
    /// delivery whole.
    Finished,
}

impl Clone for TerminalRecordLatch {
    fn clone(&self) -> Self {
        Self::default()
    }
}

/// Request-scoped working state owned by individual plugin families.
///
/// Split out of [`RequestContext`] so the plugin-free hot path allocates none
/// of it (issue #5537). Every field here keeps the exact type, visibility
/// intent, and lifecycle it had as an inline `RequestContext` field — the only
/// change is that the whole group is materialized on first mutation instead of
/// on every request. Nothing in here is public API: custom plugins reach this
/// state through the same `RequestContext` methods as before.
///
/// `Default` is what "no plugin family has staged anything" means, so an absent
/// box and a present all-empty box are observationally identical.
#[derive(Debug, Clone, Default)]
pub(crate) struct PluginRequestState {
    /// Claim-derived upstream headers committed by the first accepted
    /// authentication attempt and held until `before_proxy`. Kept out of
    /// `metadata` so authorization-phase rejection logging can never serialize
    /// raw claim values.
    pub(crate) pending_claim_headers: HashMap<String, String>,
    /// `mesh_authz` CUSTOM `headersToUpstreamOnAllow` results, staged on an
    /// allowed check and consumed by the SAME instance's `before_proxy`.
    /// Keyed by the staging instance's process-unique id, so two effective
    /// `mesh_authz` instances on one request (an operator global beside the
    /// force-injected `__mesh_authz`, say) can never overwrite or consume each
    /// other's provider-owned names. Each entry is one pair per provider-owned
    /// name: `Some(value)` installs the provider's value, `None` only strips
    /// the client's copy. Kept out of `metadata` so a provider-minted token can
    /// never be serialized into a transaction log.
    pub(crate) mesh_ext_authz_upstream_headers:
        HashMap<u64, crate::plugins::mesh::ext_authz::StagedUpstreamHeaders>,
    /// `mesh_authz` CUSTOM `headersToDownstreamOnAllow` results, keyed the same
    /// way, applied to the client-visible response by the staging instance's
    /// own `after_proxy` / WebSocket handshake hook. Same out-of-`metadata`
    /// reasoning (it routinely carries `Set-Cookie`).
    pub(crate) mesh_ext_authz_downstream_headers:
        HashMap<u64, crate::plugins::mesh::ext_authz::StagedDownstreamHeaders>,
    /// Lowercase `claim_headers` destinations already sanitized for this
    /// request. Gateway-owned destinations are stripped exactly once, by the
    /// first plugin instance that owns them, so a later instance sharing a
    /// destination can never erase a verified value an earlier instance already
    /// installed. Empty (and non-allocating) unless a `claim_headers` mapping is
    /// configured.
    pub(crate) sanitized_claim_header_destinations: HashSet<String>,
    /// CURRENT authorized state of every gateway-asserted request header an
    /// admitted owner decided on for this request, keyed by its
    /// backend-equivalent name (ASCII lowercase, `_` folded to `-`):
    /// `Some((wire_name, value))` when the latest admitted owner installed
    /// `value` under the header-map key `wire_name`, `None` when it cleared the
    /// destination (a missing claim, an OPA allow without that obligation, a
    /// forwarding identity with no peer identity). A later decision replaces
    /// an earlier one, so a withdrawn value can never be resurrected on stale
    /// provenance. The final gateway-assertion pass reduces each owned
    /// backend-equivalence class to at most the one `wire_name: value` entry;
    /// a trigger-skipped owner never writes here.
    pub(crate) request_assertion_state: Vec<(String, Option<(String, String)>)>,
    /// Set by the `grpc_web` translation owner once it claimed translation
    /// ownership in `on_request_received` (and confirmed in `before_proxy`).
    /// Typed request state, never metadata (#7811).
    pub(crate) grpc_web_translated: bool,
    /// Process-unique instance id of the `grpc_web` plugin that claimed
    /// translation ownership for this request in `on_request_received`. Kept in
    /// typed request state so clearing plugin-writable `ctx.metadata` cannot
    /// cause the owner's `before_proxy`, request decode, or final validation
    /// hooks to skip while `grpc_web_translated` remains `true` (#7811).
    pub(crate) grpc_web_owner_instance_id: Option<u64>,
    /// Digests of credential-bearing query parameters that were present before
    /// authentication and request transformation. Kept outside public metadata
    /// so neither reusable credentials nor correlatable digests enter logs.
    /// The shared replay partition carries this private snapshot because an
    /// authentication strip may remove the parameter before a retained-result
    /// plugin builds its key.
    pub(crate) query_credential_partition_digests: Vec<(String, [u8; 32])>,
    /// Every `(source, destination)` header and query rename a request
    /// transformer applied, in order (header names lowercased). Secondary
    /// egress such as `request_mirror` replays this lineage against its own
    /// classifiers and operator patterns, so a rename (across chained
    /// instances) cannot launder a credential name. Empty unless a rename ran.
    pub(crate) request_header_rename_lineage: Vec<(String, String)>,
    pub(crate) request_query_rename_lineage: Vec<(String, String)>,
    /// Deltas from the original request-header view to the complete
    /// backend-visible view, staged by `response_caching` instances during
    /// lookup and consumed when the origin supplies its final `Vary`
    /// dimensions. `Some(value)` adds/replaces a field and `None` records a
    /// removal.
    ///
    /// An origin may vary on any field, including one an earlier request
    /// transformer added or rewrote. The final response-body hook otherwise has
    /// only `self.headers`, the original client view, and could store a response
    /// under a key that no longer describes what the backend received. Raw
    /// header values deliberately stay in this private, per-request map rather
    /// than public `metadata`, which can be serialized into transaction logs.
    /// The outer key is the process-unique cache instance ID, bounding the map
    /// by configured `response_caching` instances.
    pub(crate) response_cache_request_header_deltas:
        HashMap<u64, Arc<HashMap<String, Option<String>>>>,
    /// The exact `x-ratelimit-*` values the `rate_limiting` instance that owns
    /// this request's public header set staged for publication (at most the
    /// three exposed names), replaced whenever ownership changes.
    ///
    /// `rate_limiting` with `expose_headers: true` forwards these values to the
    /// backend, and `x-ratelimit-remaining` changes on every admitted request.
    /// The retained-result plugins (`response_caching`,
    /// `request_deduplication`, `ai_semantic_cache`) omit a request header from
    /// their partition only while its LIVE value still equals the value staged
    /// here — the same private-provenance rule as a gateway-minted correlation
    /// id. A client-supplied value, a value a later plugin rewrote, and a value
    /// laundered through the plugin-writable `ratelimit_*` metadata keys stay
    /// bound unless they are byte-identical to the staged value. A later
    /// writer that happens to produce exactly that value leaves the backend
    /// with exactly the request the limiter alone would have produced, so
    /// omitting it loses no backend-visible distinction. Typed and outside
    /// `metadata` so plugin-writable state cannot move the comparison target.
    pub(crate) published_rate_limit_headers: Vec<(&'static str, String)>,
    /// The exact W3C `traceparent` the gateway trace owner (`otel_tracing`, or
    /// a trace-enabled `workload_metrics`) minted for this request: a fresh
    /// root, or the trusted caller's trace id under a fresh gateway span id.
    /// Either way its span id is new on every request, so a retained-result
    /// partition (`response_caching`, `ai_semantic_cache`) that bound it would
    /// never hit (issue #7130). Same private-provenance rule as
    /// `published_rate_limit_headers`: the forwarded field is omitted only
    /// while its live value equals this, and a caller's `traceparent`
    /// forwarded unchanged stays bound. Typed and outside `metadata` so a
    /// plugin-writable `traceparent` metadata value cannot move the target.
    pub(crate) gateway_minted_traceparent: Option<String>,
    /// Per-`ai_semantic_cache`-instance embedding vectors staged between
    /// `before_proxy` and `on_final_response_body`. Kept out of `metadata` so
    /// high-dimensional vectors cannot enter transaction logs. The outer key is
    /// a process-unique cache instance ID so sibling instances on one proxy
    /// cannot overwrite or consume each other's staged vectors.
    pub(crate) ai_semantic_cache_embeddings: HashMap<u64, Vec<f32>>,
    /// Per-instance semantic-cache scope keys paired with
    /// `ai_semantic_cache_embeddings`.
    pub(crate) ai_semantic_cache_scope_keys: HashMap<u64, String>,
    /// Per-`ai_semantic_cache`-instance provider-backed synthetic responses
    /// staged by its final-response-body hook and published (or dropped) by
    /// its committed-response hook, once the synthetic path's late reject
    /// `after_proxy` header hooks have produced the final client-visible
    /// headers. Dropped with the request when no committed hook runs.
    pub(crate) ai_semantic_cache_pending_stores:
        HashMap<u64, crate::plugins::ai_semantic_cache::PendingSemanticCacheStore>,
    /// OpenAPI validator operation matches staged between `before_proxy` and
    /// final body hooks, as the `(method bucket, entry)` index into the owning
    /// instance's immutable operation table, so later predicates index the
    /// pinned operation instead of re-matching. Kept out of public metadata so
    /// per-instance state does not leak into transaction logs.
    pub(crate) openapi_validator_matches: HashMap<usize, (usize, usize)>,
    /// OpenAPI validator instances whose CLIENT-contract decision has already
    /// been made on the original client representation in
    /// `validate_client_request_body_contract`.
    ///
    /// Keyed by process-unique validator instance ID so sibling instances on one
    /// proxy can never consume each other's decision, and so the backend-side
    /// `on_final_request_body` hook of an instance that already decided does not
    /// validate, reject, or log the same request a second time over transformed
    /// bytes (`GHSA-896v-jx23-9g6p`). Kept out of public metadata: it is
    /// per-instance lifecycle bookkeeping, not observability.
    pub(crate) openapi_validator_client_contract_enforced: HashSet<usize>,
    /// OpenAPI validator instances that already reported "no operation
    /// matched" on the request side, so their response side records a skip
    /// instead of reporting the same request-contract fact again (#7655).
    /// Per instance, so a sibling's report never suppresses another
    /// instance's own decision.
    pub(crate) openapi_validator_unknown_operation_reported: HashSet<usize>,
    /// Per-`ai_tool_governor`-instance internal correlation markers staged between
    /// `on_response_body` / `transform_response_body` and the
    /// `on_final_response_body` re-check. Kept out of public `metadata` so this
    /// per-request bookkeeping — the governed-body hash and the per-call
    /// identity multiset, both DERIVED FROM RAW TOOL ARGUMENTS — never reaches
    /// transaction logs (an operator who disabled `observability.hash_arguments`
    /// must not get an arg-derived hash logged via a correlation marker).
    /// The outer key is a process-unique governor instance ID. Multiple
    /// instances may coexist on one proxy and must never consume each other's
    /// dedup state.
    pub(crate) ai_tool_governor_response_hashes: HashMap<u64, String>,
    /// `ai_response_guard` instances that inspected an already-finalized
    /// deduplication replay and found content requiring a current-policy
    /// redaction transform. Kept outside public metadata so response data or a
    /// custom plugin cannot opt a replay into or out of mandatory rewriting.
    pub(crate) ai_response_guard_replay_redactions: HashSet<u64>,
    /// `ai_response_guard` instances that DETECTED governed content under
    /// `action: redact` and have not yet installed a replacement for it.
    ///
    /// Detection returns `Continue` so the redaction can happen in the producer
    /// phase, but a producer may legitimately return `None` — an over-ceiling or
    /// refused construction, a representation its rewriter cannot address — and
    /// `None` means UNCHANGED to the shared transform loop. Without this, the
    /// original detected body would be forwarded while the request was recorded
    /// as redacted. The instance clears its own entry when its transform installs
    /// bytes, and anything still pending at `on_final_response_body` is a
    /// fail-closed rejection (GHSA-pwcm-6rh8-f2gh).
    ///
    /// Typed and outside `metadata` deliberately: this is the authority for
    /// whether a redaction actually happened, so neither response content nor a
    /// custom plugin may clear it.
    pub(crate) ai_response_guard_pending_redactions: HashMap<u64, String>,
    /// Per-instance digest of residual-verified HTTP redaction output, including
    /// its media type. Only byte-identical output may reuse the verification;
    /// later semantic changes still require a fresh detection pass. Never logged.
    pub(crate) ai_response_guard_verified_redactions: HashMap<u64, [u8; 32]>,
    /// Per-instance digest of the exact representation (status, media type,
    /// gRPC message encoding, bytes) `ai_response_guard` inspected in
    /// `on_response_body` and decided completely, with no deferral and no
    /// pending redaction. The final client-visible phase skips a second parse
    /// and scan only for that identical representation. Never logged.
    pub(crate) ai_response_guard_inspected_clean: HashMap<u64, [u8; 32]>,
    /// `ai_tool_governor` equivalent of
    /// `ai_response_guard_replay_redactions`. Instance scoping prevents one
    /// governor from consuming another instance's transform requirement.
    pub(crate) ai_tool_governor_replay_redactions: HashSet<u64>,
    /// Per-`graphql`-instance digest of the request envelope that instance
    /// actually parsed, charged, and admitted in `before_proxy` (priority 2850).
    ///
    /// `request_transformer` (3000) applies its body rules afterwards, so a
    /// rename or replacement can put a deeper, introspecting, aliased, or
    /// differently named operation into the backend-visible envelope after the
    /// only structural and rate pass ran (`GHSA-3xrr-4h3f-89pc`). The final
    /// request-body hook compares the dispatched envelope against this digest and
    /// re-parses only when it changed, so an untransformed request is never
    /// charged twice.
    ///
    /// Typed rather than `metadata`: a digest of a client query document must not
    /// enter a transaction log, and no plugin may forge one to skip the recheck.
    pub(crate) graphql_request_envelope_hashes: HashMap<u64, [u8; 32]>,
    /// Per-`body_validator`-instance digest of the `Content-Type` and request
    /// body that instance validated and PASSED in `before_proxy`.
    ///
    /// The final request-body hook re-validates the exact backend-visible
    /// bytes; when they (and the media type) are byte-identical to what the
    /// early hook already accepted, the verdict is the same pure function of
    /// the same input, so the second JSON parse and schema evaluation are
    /// skipped. Any transform, relabel, or decode changes the digest and is
    /// re-validated. Typed rather than `metadata` so no plugin can forge a
    /// digest to skip the final check, and a body digest never reaches a log.
    pub(crate) body_validator_early_request_digests: HashMap<u64, [u8; 32]>,
    /// Rate-limit buckets one `graphql` instance already charged for this
    /// request, as `(instance id, bucket key)`.
    ///
    /// The envelope digest above answers "is this the document already parsed?",
    /// which is the right question for structural policy but the wrong one for
    /// accounting: an unrelated `request_transformer` addition (an `extensions`
    /// member, a JSON reserialization) changes the digest without changing the
    /// operation, and re-running enforcement over it used to spend a second
    /// token from the same budget — so `max_requests: 1` refused the very first
    /// request. A bucket is charged at most once per request, while a transform
    /// that actually selects a different operation type or name still reaches
    /// its own uncharged bucket and is enforced there.
    ///
    /// Keyed by instance because two configured `graphql` instances build
    /// identical key strings over separate budgets.
    pub(crate) graphql_charged_rate_buckets: HashSet<(u64, String)>,
    /// Per-`waf`-instance digest of the response header map that instance
    /// actually scanned in `after_proxy` (priority 2930).
    ///
    /// `response_transformer` (4000), `compression` (4050), and every other later
    /// header rule mutate the same map afterwards, so the only pass that ever
    /// enforced response-header policy described a representation the client may
    /// never receive (`GHSA-62jg-v563-4q23`). The final client-visible phase
    /// compares the published map against this digest and re-asserts policy only
    /// when it changed, so an untouched header set is never scanned — or scored —
    /// twice.
    ///
    /// Instance-scoped so one WAF cannot consume another's marker, and typed
    /// rather than `metadata` because a digest of response headers must not enter
    /// a transaction log.
    pub(crate) waf_response_header_digests: HashMap<u64, [u8; 32]>,
    /// Per-instance governed-call identity multisets (identity hash -> count),
    /// the one-for-one skip ledgers final re-checks consume. Kept off
    /// `metadata` for the same reason as the response hashes.
    pub(crate) ai_tool_governor_call_hashes: HashMap<u64, HashMap<String, usize>>,
    /// Per-instance governed-request-body hashes, staged in `before_proxy` for
    /// the `on_final_request_body` re-check. Same leak class as the response
    /// markers (a hash over the raw request body including tool-call arguments),
    /// so they remain off `metadata` too.
    pub(crate) ai_tool_governor_request_hashes: HashMap<u64, String>,
    /// Per-`ai_request_guard`-instance SHA-256 digest of `(path, body)` validated
    /// in `before_proxy` (when no token mutation occurred), allowing
    /// `on_final_request_body_with_context` to skip re-parsing an unchanged body.
    pub(crate) ai_request_guard_validated_hashes: HashMap<u64, [u8; 32]>,
    /// Per-`ai_prompt_shield`-instance `(SHA-256 digest, is_streaming)`
    /// witness for a clean request body scanned in `before_proxy`, allowing
    /// `on_final_request_body_with_context` to skip re-parsing and re-scanning
    /// an unchanged body while preserving the `ai_request_streaming` hint.
    pub(crate) ai_prompt_shield_clean_hashes: HashMap<u64, ([u8; 32], bool)>,
    /// Per-instance buffered `redact_args` rewrites computed during governance
    /// amplification preflight and consumed by the response-body transform.
    /// Keys are digests of `(tool name, raw args)`; aggregate value bytes are
    /// capped at the plugin's 4 MiB inspectable window, and at most one plugin
    /// instance may stage a memo set at once, so multiple configured governors
    /// cannot multiply that retained window between hooks.
    pub(crate) ai_tool_governor_redaction_memos: HashMap<u64, HashMap<String, String>>,
    /// Per-`ai_semantic_firewall`-instance hashes of request bodies already
    /// inspected before request transforms. Kept outside serialized metadata so
    /// prompt-derived digests never enter transaction logs.
    pub(crate) ai_semantic_firewall_request_hashes: HashMap<u64, String>,
    /// Per-instance response-body hashes used to skip unchanged final bodies and
    /// re-evaluate transformed client-visible representations. Also private for
    /// the same prompt/response confidentiality reason.
    pub(crate) ai_semantic_firewall_response_hashes: HashMap<u64, String>,
    /// Each `ai_semantic_firewall` instance's latest decision per metadata
    /// scope (`""` unscoped, `"request"`, `"response"`), keyed by
    /// `(scope, instance id)`. An instance replaces only its own record; the
    /// published decision metadata is derived from every live record, so one
    /// instance's later or re-evaluated clean decision cannot erase another
    /// instance's warn/reject audit. Ordered so the derived lists are
    /// deterministic; bounded by three scopes times the attached instances.
    pub(crate) ai_semantic_firewall_decision_records: std::collections::BTreeMap<
        (&'static str, u64),
        ai_semantic_firewall::FirewallDecisionRecord,
    >,
    /// Per-`request_deduplication`-instance completion state acquired during
    /// `before_proxy`. Keeping this out of public metadata prevents internal
    /// cache keys and lock tokens from entering transaction logs. The map is
    /// bounded by the configured deduplication instances on the matched proxy.
    pub(crate) request_deduplication_states:
        HashMap<u64, request_deduplication::RequestDeduplicationRequestState>,
    /// Deduplication instances whose in-flight ownership can be released after
    /// a serverless rejection proven to occur before external invocation. Each
    /// committed hook consumes only its own entry, preserving exactly-once
    /// cleanup without weakening uncertain-side-effect retention.
    pub(crate) serverless_pre_invocation_rejection_owners: HashSet<u64>,
    /// Deduplication instances that own protection for a terminal serverless
    /// invocation. Each committed/stream-terminal hook consumes or observes
    /// only its own entry, so one instance cannot publish into another cache or
    /// release another instance's in-flight marker. This set is bounded by the
    /// completion-state map above.
    pub(crate) serverless_external_side_effect_owners: HashSet<u64>,
    /// Per-`ai_prompt_compressor`-instance source digest, transformed bytes, and
    /// stats staged by `before_proxy`. Kept out of public metadata so a staged
    /// prompt copy and prompt-derived digest cannot enter transaction logs.
    pub(crate) ai_prompt_compressor_staged: HashMap<u64, ai_prompt_compressor::StagedCompression>,
    /// WAF-owned copies of the `waf.*` transaction-log fields: the authority for
    /// which of those fields a `waf` instance actually published, so neither
    /// another plugin nor inbound request data can spoof them.
    pub(crate) waf_owned_metadata: HashMap<String, String>,
    /// Per-WAF-instance anomaly scores for the current request.
    ///
    /// Keyed by the process-unique runtime id of each `waf` plugin instance so
    /// sibling policies on the same proxy accumulate and threshold-check in
    /// isolation. Bounded by the number of attached WAF instances (operator
    /// configuration), never by request content.
    pub(crate) waf_instance_scores: HashMap<u64, WafInstanceScoreState>,
    /// Forwarded `Host` value that was live immediately before the first
    /// `mesh_route_dispatch` authority rewrite on this request. `Some` exactly
    /// while a dispatcher-owned `Host` rewrite is in the shared header map;
    /// the inner `None` records that no `Host` was present. A later matching
    /// instance without an authority rewrite restores this value (undoing
    /// only the dispatcher's own rewrite) and never touches a `Host` another
    /// plugin set before the dispatch block.
    pub(crate) mesh_route_dispatch_host_before_rewrite: Option<Option<String>>,
    /// `grpc-encoding` framing witness `ai_transcript_audit` records from the
    /// LIVE `before_proxy` header map for a native-gRPC request on a
    /// `grpc`-enrolled instance, before the backend-effective method is known.
    /// A call enrolled only at the backend-path boundary has no other
    /// authoritative framing source when a deferred `before_proxy` hook
    /// short-circuits it (no final request-body hook runs), and
    /// `RequestContext::headers` may be the original inbound map rather than the
    /// backend-visible one. Kept out of public metadata so no other plugin can
    /// rewrite it and it never reaches a transaction log.
    pub(crate) ai_transcript_audit_grpc_request_encoding:
        Option<ai_transcript_audit::GrpcMessageEncoding>,
    /// Per-`transaction_debugger`-instance record that a body-capture record
    /// was already emitted for each direction, so the header-phase and
    /// final-body hooks emit exactly one record between them. Content-free
    /// flags keyed by the process-unique instance id; bounded by the attached
    /// debugger instances.
    pub(crate) transaction_debugger_capture_records:
        HashMap<u64, transaction_debugger::CaptureRecordState>,
    /// Result of bounded native-gRPC prefix inspection performed before
    /// `before_proxy` for a native non-`+json` gRPC `POST` request.
    pub(crate) native_grpc_prefix_outcome: Option<NativeGrpcPrefixOutcome>,
    /// Bounded prefix bytes read during native-gRPC prefix inspection that must
    /// be replayed ahead of the live request stream when dispatching.
    pub(crate) native_grpc_peeked_prefix: Option<bytes::Bytes>,
    /// Request trailers observed during native-gRPC prefix inspection (when the
    /// client sent DATA + TRAILERS before the prefix peek returned).
    pub(crate) native_grpc_peeked_trailers: Option<hyper::HeaderMap>,
    /// Whether the streaming native-gRPC upload dispatcher must incrementally
    /// validate gRPC frame headers and clean frame boundaries at EOF.
    pub(crate) native_grpc_incremental_framing_check: bool,
}

/// Outcome of bounded native-gRPC prefix inspection for a non-`+json` native
/// gRPC `POST` request (`application/grpc`, `application/grpc+proto`, …).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeGrpcPrefixOutcome {
    /// The body did not start with a valid native gRPC frame header (or ended
    /// mid-frame during the prefix peek) and was buffered for normal sniffed
    /// JSON inspection.
    UnframedBuffered,
    /// The first frame header was valid gRPC framing, and the complete first
    /// frame decoded under a strict JSON decoder into a complete JSON value
    /// (`is_utf8` records whether the raw bytes are valid UTF-8).
    StrictJsonInFirstFrame { is_utf8: bool },
}

/// Return an identity only when it contains a meaningful non-whitespace value.
/// Security identities are preserved byte-for-byte; this helper rejects blank
/// principals rather than silently canonicalizing signed claim content.
pub(crate) fn meaningful_identity(identity: Option<&str>) -> Option<&str> {
    identity.filter(|identity| !identity.trim().is_empty())
}

fn merge_metadata_value<MS: std::hash::BuildHasher>(
    metadata: &mut HashMap<String, String, MS>,
    key: &str,
    value: &str,
) {
    metadata
        .entry(key.to_string())
        .and_modify(|existing| {
            if !existing.is_empty() {
                existing.push(',');
            }
            existing.push_str(value);
        })
        .or_insert_with(|| value.to_string());
}

impl RequestContext {
    /// Record every completed attempt before response hooks or another retry.
    /// A later connect failure cannot erase an earlier possible execution.
    pub(crate) fn record_backend_dispatch_outcome(
        &mut self,
        error_class: Option<crate::retry::ErrorClass>,
        request_on_wire: bool,
    ) {
        self.last_backend_dispatch_error_class = error_class;
        self.backend_dispatch_state = if error_class.is_none() {
            BackendDispatchState::BackendResponse
        } else if request_on_wire
            || matches!(
                self.backend_dispatch_state,
                BackendDispatchState::BackendResponse | BackendDispatchState::AmbiguousFailure
            )
        {
            BackendDispatchState::AmbiguousFailure
        } else {
            BackendDispatchState::PreWireFailure
        };
    }

    pub(crate) fn backend_dispatch_state(&self) -> BackendDispatchState {
        self.backend_dispatch_state
    }

    /// Error class of the latest dispatch attempt; `None` when that attempt
    /// produced a backend response or nothing was dispatched.
    pub(crate) fn last_backend_dispatch_error_class(&self) -> Option<crate::retry::ErrorClass> {
        self.last_backend_dispatch_error_class
    }

    /// Note that this request's terminal transaction record, logged with
    /// `status`, has started (issue #6768). Called by the shared terminal log
    /// funnel before it can first suspend, so the H1/H2 client-abort scope never
    /// records a second terminal for a request whose own record is in flight. A
    /// record that already finished stays finished.
    #[inline]
    pub(crate) fn mark_terminal_record_started(&self, status: u16) {
        let latch = &self.terminal_record.0;
        let mut current = latch.load(std::sync::atomic::Ordering::Relaxed);
        while current & TERMINAL_RECORD_FINISHED == 0 {
            let next =
                (current & TERMINAL_STATUS_COUNTED) | TERMINAL_RECORD_STARTED | u32::from(status);
            match latch.compare_exchange_weak(
                current,
                next,
                std::sync::atomic::Ordering::Relaxed,
                std::sync::atomic::Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(observed) => current = observed,
            }
        }
    }

    /// Note that this request's terminal record is settled: every inline sink
    /// ran and the runtime counters were recorded, or the whole summary went to
    /// detached delivery.
    #[inline]
    pub(crate) fn mark_terminal_record_finished(&self) {
        self.terminal_record.0.fetch_or(
            TERMINAL_RECORD_STARTED | TERMINAL_RECORD_FINISHED,
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    /// How far this context's own terminal record has got.
    pub fn terminal_record_state(&self) -> TerminalRecordState {
        let state = self
            .terminal_record
            .0
            .load(std::sync::atomic::Ordering::Relaxed);
        if state & TERMINAL_RECORD_FINISHED != 0 {
            TerminalRecordState::Finished
        } else if state & TERMINAL_RECORD_STARTED != 0 {
            TerminalRecordState::InFlight {
                status: (state & 0xFFFF) as u16,
            }
        } else {
            TerminalRecordState::NotStarted
        }
    }

    /// Whether this context's terminal transaction record has started: the
    /// shared terminal log funnel has taken it (issue #6768). Always `false` on
    /// a clone.
    #[inline]
    pub fn terminal_record_started(&self) -> bool {
        self.terminal_record_state() != TerminalRecordState::NotStarted
    }

    /// Whether the H1/H2 handler already counted this request in the gateway's
    /// request/status counters (issue #6768). Always `false` on a clone.
    pub fn terminal_status_counted(&self) -> bool {
        self.terminal_record
            .0
            .load(std::sync::atomic::Ordering::Relaxed)
            & TERMINAL_STATUS_COUNTED
            != 0
    }

    /// Record one completed backend attempt in the request's diagnostic
    /// reference detail (issue #5846): once for each attempt the retry loop
    /// replaces with another, and once for the attempt whose outcome the
    /// client sees. A no-op when `FERRUM_DIAGNOSTIC_REFS` is off.
    pub(crate) fn record_backend_attempt(
        &self,
        error_class: Option<crate::retry::ErrorClass>,
        request_on_wire: bool,
        response_status: Option<u16>,
    ) {
        if let Some(slot) = self.diagnostic_slot.as_ref() {
            slot.record_attempt(error_class, request_on_wire, response_status);
        }
        // The same hook ends the attempt's `otel_tracing` CLIENT span (issue
        // #5864); a no-op unless a sampled trace is installed.
        if let Some(trace) = self.backend_attempt_trace.as_ref() {
            trace.finish(error_class, response_status);
        }
    }

    /// Whether [`Self::record_backend_attempt`] records anything for this
    /// request: a diagnostic-reference slot or an `otel_tracing` attempt
    /// recorder is installed. A dispatch whose attempt record takes work to
    /// derive checks this first, so a request that records nothing does none
    /// of it (issue #5875).
    pub(crate) fn records_backend_attempts(&self) -> bool {
        self.diagnostic_slot.is_some() || self.backend_attempt_trace.is_some()
    }

    /// The tracing plugin that established this request's gateway `SERVER`
    /// span, if one has.
    pub fn gateway_trace_owner(&self) -> Option<crate::plugins::otel_tracing::GatewayTraceOwner> {
        self.gateway_trace_owner
    }

    /// Record `owner` as the plugin that established this request's gateway
    /// `SERVER` span unless another plugin already did. Returns whether
    /// `owner` owns it after the call.
    pub(crate) fn claim_gateway_trace_owner(
        &mut self,
        owner: crate::plugins::otel_tracing::GatewayTraceOwner,
    ) -> bool {
        match self.gateway_trace_owner {
            Some(existing) => existing == owner,
            None => {
                self.gateway_trace_owner = Some(owner);
                true
            }
        }
    }

    /// Make `owner` the owner of this request's gateway `SERVER` span even
    /// if another plugin established it. Used when a plugin forwards the
    /// established span and freezes it (into a backend-attempt recorder), so
    /// the establishing sibling must no longer re-derive it.
    pub(crate) fn adopt_gateway_trace_owner(
        &mut self,
        owner: crate::plugins::otel_tracing::GatewayTraceOwner,
    ) {
        self.gateway_trace_owner = Some(owner);
    }

    /// Install (or clear) the `otel_tracing` per-attempt span recorder.
    pub(crate) fn set_backend_attempt_trace(
        &mut self,
        trace: Option<Arc<crate::plugins::otel_tracing::BackendAttemptTrace>>,
    ) {
        self.backend_attempt_trace = trace;
    }

    /// Begin the next backend attempt's `otel_tracing` CLIENT span (issue
    /// #5864) at its dispatch site. The attempt must dispatch
    /// `span.headers(headers)` and be polled in the span's scope.
    /// [`Self::record_backend_attempt`] ends it. Inactive, with no allocation,
    /// unless a sampled trace is installed.
    pub(crate) fn begin_backend_attempt_span(
        &self,
        backend_url: &str,
        headers: &HashMap<String, String>,
    ) -> crate::plugins::otel_tracing::BackendAttemptSpan {
        match self.backend_attempt_trace.as_ref() {
            Some(trace) => trace.begin(backend_url, headers),
            None => crate::plugins::otel_tracing::BackendAttemptSpan::INACTIVE,
        }
    }

    /// [`Self::begin_backend_attempt_span`] over a dispatch header view. Only a
    /// traced attempt needs the map; an untraced one materializes nothing.
    pub(crate) fn begin_backend_attempt_span_for_view(
        &self,
        backend_url: &str,
        headers: crate::proxy::request_headers::RequestHeaders<'_>,
    ) -> crate::plugins::otel_tracing::BackendAttemptSpan {
        match self.backend_attempt_trace.as_ref() {
            Some(trace) => trace.begin(backend_url, &headers.to_map()),
            None => crate::plugins::otel_tracing::BackendAttemptSpan::INACTIVE,
        }
    }

    /// [`Self::begin_backend_attempt_span`] for a dispatch whose backend
    /// headers are an ordered header list (the WebSocket upgrades, issue
    /// #5867). The attempt must dispatch `span.header_list(headers)`.
    pub(crate) fn begin_backend_attempt_span_for_header_list(
        &self,
        backend_url: &str,
        headers: &[(String, String)],
    ) -> crate::plugins::otel_tracing::BackendAttemptSpan {
        match self.backend_attempt_trace.as_ref() {
            Some(trace) => trace.begin_with_header_list(backend_url, headers),
            None => crate::plugins::otel_tracing::BackendAttemptSpan::INACTIVE,
        }
    }

    /// Whether this request's short-circuit response is an origin-authored
    /// representation a plugin replayed or relayed rather than a rejection
    /// the gateway authored: a `response_caching` HIT/REVALIDATED, a
    /// `request_deduplication` idempotent replay, an `ai_semantic_cache` hit,
    /// or a `serverless_function` terminate reply. Such a response never
    /// carries a diagnostic reference (issue #5846), whatever its status.
    pub(crate) fn serves_origin_representation(&self) -> bool {
        self.finalized_response_replay
            || self.semantic_cache_response_replay
            || self.serverless_terminate_response
            || self.serverless_grpc_terminate_frame.is_some()
    }

    /// Record that the rejecting plugin answered with an origin-authored
    /// representation ([`Plugin::rejects_with_origin_response`]).
    pub(crate) fn note_origin_rejection(&self) {
        let _ = self.origin_rejection.set(());
    }

    /// Record that a backend dispatcher released this request's unfinished
    /// streaming upload (issue #8062).
    pub(crate) fn note_client_upload_released(&self) {
        let _ = self.client_upload_released.set(());
    }

    /// Whether this request's client upload was released unread, so an
    /// HTTP/1.1 connection must close after the response.
    pub(crate) fn client_upload_released(&self) -> bool {
        self.client_upload_released.get().is_some()
    }

    /// Whether the response this request is about to send was authored by an
    /// origin (a replayed or relayed backend, provider, or function response)
    /// rather than by the gateway: an origin short-circuit that no gateway
    /// policy has since replaced. Such a response is carried as authored: the
    /// gateway never adds a `WWW-Authenticate` challenge to an origin `401`
    /// (issue #6774).
    pub(crate) fn response_is_origin_authored(&self) -> bool {
        (self.serves_origin_representation() || self.origin_rejection.get().is_some())
            && self.gateway_response_replacement.get().is_none()
    }

    /// Record that gateway policy replaced the response this request was
    /// about to send. The replacement is gateway-authored whatever the
    /// request's short-circuit was.
    pub(crate) fn note_gateway_response_replacement(&self) {
        let _ = self.gateway_response_replacement.set(());
    }

    /// Whether gateway policy replaced the response this request is about to
    /// send. On a backend-path response this is what makes it gateway-authored:
    /// an accepted backend response is never replaced.
    pub(crate) fn response_replaced_by_gateway(&self) -> bool {
        self.gateway_response_replacement.get().is_some()
    }

    /// Phase of the matched route rule's total request deadline that produced
    /// this request's gateway-authored `504`, when one did.
    pub(crate) fn route_request_timeout_phase(&self) -> Option<&'static str> {
        self.route_request_timeout_phase
    }

    /// This request's diagnostic-reference slot (issue #5767).
    pub(crate) fn diagnostic_slot(&self) -> Option<&Arc<crate::diagnostic_ref::DiagnosticSlot>> {
        self.diagnostic_slot.as_ref()
    }

    /// The context a detached delivery of one already-final terminal summary
    /// needs, instead of a deep copy of the whole request (issue #6793).
    ///
    /// Plugins' `log` hooks see only the summary, so terminal delivery reads
    /// just these fields from the context: the trigger decisions and HTTP
    /// flavor it stamps onto the summary, the method its `HEAD` byte rule
    /// checks, the response-policy and dispatch state behind the diagnostic
    /// detail, the typed mesh label projection behind the metric key, the RPC
    /// deadline, and the mirror receivers. Every other field keeps the value
    /// [`RequestContext::new`] gives it. Must stay in step with what
    /// `log_with_mirror` and its cancellation guard read.
    pub(crate) fn clone_for_detached_terminal_log(&self) -> Self {
        let mut ctx = Self::new(String::new(), self.method.clone(), String::new());
        ctx.plugin_trigger_decisions = self.plugin_trigger_decisions.clone();
        ctx.request_http_flavor = self.request_http_flavor;
        ctx.response_transform_size_refusal_selected =
            self.response_transform_size_refusal_selected;
        ctx.route_request_timeout_phase = self.route_request_timeout_phase;
        ctx.backend_dispatch_state = self.backend_dispatch_state;
        ctx.last_backend_dispatch_error_class = self.last_backend_dispatch_error_class;
        ctx.diagnostic_slot = self.diagnostic_slot.clone();
        ctx.grpc_deadline_at = self.grpc_deadline_at;
        ctx.mesh_labels = self.mesh_labels.clone();
        ctx.mesh_label_projection_deferred = self.mesh_label_projection_deferred;
        ctx.mirror_result_rxs = self.mirror_result_rxs.clone();
        ctx
    }

    /// The typed mesh label projection for this request (issue #6793), once a
    /// `workload_metrics` stamp or the gateway's mesh dispatch overlay has
    /// written it. Read-only observability state; public only for external
    /// contract tests.
    #[doc(hidden)]
    pub fn mesh_label_shadow(
        &self,
    ) -> Option<&crate::plugins::mesh::telemetry_facts::MeshLabelShadow> {
        self.mesh_labels.as_deref()
    }

    /// Whether this request's plugin view lets `workload_metrics` leave the
    /// mesh label keys out of `metadata` (issue #6793).
    #[doc(hidden)]
    pub fn mesh_label_projection_deferred(&self) -> bool {
        self.mesh_label_projection_deferred
    }

    /// Record whether the request's plugin view lets the mesh label projection
    /// be deferred. Called once per request on the protocol entry paths,
    /// before any plugin runs.
    pub(crate) fn set_mesh_label_projection_deferred(&mut self, deferred: bool) {
        self.mesh_label_projection_deferred = deferred;
    }

    /// Start a dispatch attempt to `target`. The dispatch records in the returned
    /// attempt, or through [`Self::mesh_attempt`], which connection takes the request.
    pub(crate) fn begin_mesh_attempt(
        &mut self,
        target: Option<&Arc<crate::config::types::UpstreamTarget>>,
    ) -> crate::proxy::mesh_egress_observability::MeshAttempt {
        self.mesh_attempt = crate::proxy::mesh_egress_observability::MeshAttempt::to(target);
        self.mesh_attempt.clone()
    }

    /// The attempt is over: a request that ends from here on is not its outcome.
    pub(crate) fn end_mesh_attempt(&mut self) {
        self.mesh_attempt = Default::default();
    }

    /// Apply the gateway's outbound mesh-dispatch destination overlay
    /// (`mesh.destination.*` from the selected target's tags) to the typed
    /// label projection, matching the metadata keys an eager request carries.
    /// Allocates the projection when the overlay lands before the first
    /// `workload_metrics` stamp, so a later stamp keeps the overlay exactly as
    /// it keeps the metadata keys.
    pub(crate) fn record_mesh_gateway_destination_overlay<MS: std::hash::BuildHasher>(
        &mut self,
        tags: &HashMap<String, String, MS>,
    ) {
        let shadow = self.mesh_labels.get_or_insert_with(Default::default);
        crate::plugins::mesh::telemetry_facts::apply_gateway_destination_overlay(shadow, tags);
    }

    /// Record the verified peer of the connection that carried this request as
    /// its destination principal, for a mesh target that declares none (issue
    /// #8094). Shares the connection's string; allocates nothing for it.
    pub(crate) fn record_mesh_gateway_destination_principal(&mut self, principal: &Arc<str>) {
        let shadow = self.mesh_labels.get_or_insert_with(Default::default);
        shadow.set_arc(
            crate::plugins::mesh::telemetry_facts::MeshLabel::DestinationPrincipal,
            principal,
        );
    }

    /// Attach the frontend's diagnostic-reference slot (issue #5767).
    pub(crate) fn set_diagnostic_slot(
        &mut self,
        slot: Option<Arc<crate::diagnostic_ref::DiagnosticSlot>>,
    ) {
        self.diagnostic_slot = slot;
    }

    /// Carry a final-request-body hook context's plugin state back onto the
    /// live request context.
    ///
    /// Transfer WAF-owned metadata and per-instance scores, plus
    /// `ai_semantic_cache`'s staged scope key and embedding — its store hook
    /// runs later against the live context, so without these a semantic miss
    /// would silently store as exact-only. Merge `ai_semantic_firewall`'s latest
    /// per-instance decisions so later response hooks aggregate the final
    /// request verdicts. Other compatibility-context plugin state is discarded.
    ///
    /// A donor that materialized no plugin state clears the four transferred
    /// families, matching the original unconditional field moves. Firewall
    /// decisions already on the live context remain unless the donor replaces
    /// that instance's record in the same scope.
    pub(crate) fn adopt_final_request_body_hook_plugin_state(&mut self, donor: &mut Self) {
        let Some(donor_state) = donor.plugin_state.as_deref_mut() else {
            if let Some(state) = self.plugin_state.as_deref_mut() {
                state.waf_owned_metadata = HashMap::new();
                state.waf_instance_scores = HashMap::new();
                state.ai_semantic_cache_embeddings = HashMap::new();
                state.ai_semantic_cache_scope_keys = HashMap::new();
            }
            return;
        };
        let waf_owned_metadata = std::mem::take(&mut donor_state.waf_owned_metadata);
        let waf_instance_scores = std::mem::take(&mut donor_state.waf_instance_scores);
        let ai_semantic_cache_embeddings =
            std::mem::take(&mut donor_state.ai_semantic_cache_embeddings);
        let ai_semantic_cache_scope_keys =
            std::mem::take(&mut donor_state.ai_semantic_cache_scope_keys);
        let ai_semantic_firewall_decision_records =
            std::mem::take(&mut donor_state.ai_semantic_firewall_decision_records);
        if self.plugin_state.is_none()
            && waf_owned_metadata.is_empty()
            && waf_instance_scores.is_empty()
            && ai_semantic_cache_embeddings.is_empty()
            && ai_semantic_cache_scope_keys.is_empty()
            && ai_semantic_firewall_decision_records.is_empty()
        {
            // Nothing to carry and nothing to clear: do not materialize live
            // state just to hold empty collections.
            return;
        }
        let state = self.plugin_state_mut();
        state.waf_owned_metadata = waf_owned_metadata;
        state.waf_instance_scores = waf_instance_scores;
        state.ai_semantic_cache_embeddings = ai_semantic_cache_embeddings;
        state.ai_semantic_cache_scope_keys = ai_semantic_cache_scope_keys;
        if state.ai_semantic_firewall_decision_records.is_empty() {
            state.ai_semantic_firewall_decision_records = ai_semantic_firewall_decision_records;
        } else {
            state
                .ai_semantic_firewall_decision_records
                .extend(ai_semantic_firewall_decision_records);
        }
    }

    /// Hand a final-request-body hook context's state back to this live
    /// context once the `on_final_request_body` hooks have run on it.
    ///
    /// Adopts the gateway deadline selection and the gateway terminals first,
    /// so the finalizer on the live context knows it is publishing a
    /// gateway-authored error payload, then the transferred plugin state, then
    /// swaps in the hook context's `metadata` while keeping the live
    /// `request_body` (the clone omits it and no final hook touches it), and
    /// finally `ai_usage_export` and `waf_metadata_initialized`. Every proxy
    /// dispatch path (the terminal-body arm included) and the `_test_support`
    /// round-trip seam call this one function so the hand-back cannot diverge
    /// between them (issues #7161, #7223).
    pub(crate) fn adopt_final_request_body_hook_context(&mut self, mut hook_ctx: RequestContext) {
        if hook_ctx.gateway_deadline_response_selected() {
            self.mark_gateway_deadline_response_selected();
        }
        self.adopt_final_request_body_hook_terminals(&hook_ctx);
        self.adopt_final_request_body_hook_plugin_state(&mut hook_ctx);
        let request_body = self.metadata.remove("request_body");
        self.metadata = hook_ctx.metadata;
        if let Some(body) = request_body {
            self.metadata.insert("request_body".to_string(), body);
        }
        self.ai_usage_export = hook_ctx.ai_usage_export;
        self.waf_metadata_initialized = hook_ctx.waf_metadata_initialized;
    }

    /// Release the request-scoped leases a deferred terminal never owned.
    ///
    /// The streaming terminal used to be handed a CLONE of this context, and
    /// exactly three fields deliberately do not survive a clone: the bounded
    /// response-buffer permit, the `request_mirror` admission leases, and the
    /// `hmac_auth` prebuffer staging. They are the crate's only `Clone` impls
    /// that reset rather than duplicate, precisely because duplicating them
    /// would double-release a bounded admission.
    ///
    /// Moving the context into the logger instead would hand it all three and
    /// hold each until the body terminates and the terminal task finishes.
    /// Dropping them here releases them where the handler has always released
    /// them — at the end of request handling — so the move carries exactly what
    /// the clone carried.
    pub(crate) fn release_leases_before_terminal_handoff(&mut self) {
        drop(self.compression_response_buffer_permit.take());
        self.request_mirror_admissions = request_mirror::RequestMirrorAdmissions::default();
        self.hmac_prebuffer_state = hmac_auth::HmacPrebufferState::default();
    }

    /// Read the per-plugin working state, if any family has staged anything.
    ///
    /// `None` is the common case and means "every collection in
    /// [`PluginRequestState`] is empty" — read paths must treat it exactly that
    /// way rather than materializing the box to answer a question.
    #[inline]
    pub(crate) fn plugin_state(&self) -> Option<&PluginRequestState> {
        self.plugin_state.as_deref()
    }

    /// Mutate the per-plugin working state WITHOUT materializing it.
    ///
    /// For removals, clears, and other operations whose result on absent state
    /// is already "nothing to do".
    #[inline]
    pub(crate) fn plugin_state_opt_mut(&mut self) -> Option<&mut PluginRequestState> {
        self.plugin_state.as_deref_mut()
    }

    /// Mutate the per-plugin working state, allocating it on first use.
    ///
    /// Only staging paths — which run because a plugin family is configured on
    /// this proxy — should reach this; the plugin-free request never does.
    #[inline]
    pub(crate) fn plugin_state_mut(&mut self) -> &mut PluginRequestState {
        self.plugin_state.get_or_insert_default()
    }

    pub fn new(client_ip: String, method: String, path: String) -> Self {
        Self {
            direct_client_ip: client_ip.clone(),
            client_ip,
            // Fail closed. A frontend latches the real verdict after
            // trusted-proxy resolution; anything that never does keeps every
            // client-supplied forwarding identity out of secondary requests.
            forwarding_peer_trusted: false,
            canonical_client_ip: CanonicalClientIpCache::default(),
            method,
            path,
            raw_path: None,
            hmac_wire_method: None,
            hmac_wire_request_target: None,
            request_authority: None,
            request_is_secure: false,
            outbound_proxy_hops: None,
            frontend_listen_port: None,
            frontend_sni_hostname: None,
            lb_generation: 1,
            config_generation: 1,
            proxy_lifecycle_generation: None,
            raw_headers: None,
            headers: HashMap::new(),
            headers_materialized: false,
            request_header_passthrough: None,
            raw_query_string: None,
            query_credential_scans: None,
            outbound_query_string: None,
            replay_request_body_empty_proven: false,
            h3_wire_request_content_length: None,
            query_params_materialized: false,
            query_params: HashMap::new(),
            matched_proxy: None,
            matched_path_strip_len: 0,
            identified_consumer: None,
            authenticated_identity: None,
            authenticated_identity_header: None,
            authenticated_identity_realm: None,
            backend_geo_country: None,
            auth_method: None,
            credential_deadline_at: None,
            authorization_termination: None,
            authorization_termination_latch: LazyShared::new(),
            authorization_connection_closer: None,
            websocket_shutdown_rx: None,
            client_trust_session: None,
            soap_ws_security_authenticated_body_digest: None,
            grpc_web_request_trailers: grpc_web::StagedRequestTrailers::default(),
            timestamp_received: UtcTimestamp::now(),
            grpc_deadline_initialized: false,
            grpc_deadline_had_valid_client_timeout: false,
            request_body_integrity_retirement: false,
            grpc_deadline_received_at: tokio::time::Instant::now(),
            grpc_deadline_budget_ms: None,
            grpc_deadline_policy_budget_ms: None,
            grpc_deadline_ceiling_ms: None,
            grpc_deadline_headroom_ms: 0,
            grpc_deadline_at: None,
            pending_h3_terminal_rejection_phase: None,
            route_request_deadline_at: None,
            route_attempt_timeout: None,
            grpc_route_attempt_timeout: None,
            grpc_route_attempt_deadline_at: None,
            mesh_attempt: Default::default(),
            grpc_deadline_header_is_remaining: false,
            gateway_deadline_response_selected: false,
            charged_backend_deadline_terminal: false,
            route_request_timeout_phase: None,
            backend_dispatch_state: BackendDispatchState::NotDispatched,
            last_backend_dispatch_error_class: None,
            diagnostic_slot: None,
            backend_attempt_trace: None,
            gateway_trace_owner: None,
            gateway_capacity_response_selected: false,
            gateway_representation_response_selected: false,
            final_body_policy_terminal_replacement: false,
            buffered_response_capacity_refusal_pending: false,
            response_transform_size_refusal_pending: None,
            response_transform_size_refusal_selected: false,
            response_cache_hit: false,
            origin_http_response_status: None,
            origin_response_is_grpc: None,
            request_wire_transport: None,
            request_is_grpc_web: false,
            request_is_grpc_web_text: false,
            plugin_trigger_decisions: Vec::new(),
            metadata: MetadataMap::default(),
            ai_usage_export: None,
            ai_usage_export_token_prefix: None,
            ai_usage_export_cost_prefix: None,
            cors_state: cors::CorsRequestState::default(),
            plugin_state: None,
            request_headers_to_redact: None,
            request_trailer_strip_headers: None,
            real_ip_header_policy: None,
            route_owned_request_assertion_headers: None,
            buffered_initial_response_header_policy_state: None,
            buffered_deadline_response_header_provenance: None,
            request_http_flavor: HttpFlavor::Plain,
            h3_response_upstream_is_fallback: false,
            original_accept_encoding: None,
            websocket_response_boundary: false,
            prometheus_metrics_observed: false,
            json_scan_memo: crate::util::json_dup_keys::JsonScanMemo::default(),
            governed_request_body_plaintext: None,
            finalized_response_replay: false,
            head_replay_length_unknown: false,
            semantic_cache_response_replay: false,
            response_policy_stamp: None,
            response_presentation_policy_digest: None,
            serverless_terminate_response: false,
            origin_rejection: std::sync::OnceLock::new(),
            client_upload_released: std::sync::OnceLock::new(),
            gateway_response_replacement: std::sync::OnceLock::new(),
            reauthentication_challenge: None,
            serverless_grpc_terminate_frame: None,
            serverless_owned_dedup_publication: None,
            ai_prompt_compressor_classification_path: None,
            ai_prompt_compressor_wire_stats_started: false,
            ai_prompt_compressor_marker_reject_status: None,
            request_transformer_ambiguous_body_refusal: None,
            response_transformer_ambiguous_body_refusal: None,
            gateway_response_compression_algorithm: None,
            compression_request_decode_owner: None,
            compression_response_encode_owner: None,
            compression_response_admission_owner: None,
            compression_response_admission_declined: false,
            compression_response_decisions_pending: 0,
            compression_response_buffer_permit: HeldResponseBufferPermit::default(),
            compression_staged_request_plaintext: None,
            compression_staged_decode_charge: Default::default(),
            compression_response_encode_aborted: false,
            response_stream_id: None,
            response_stream_completion: None,
            a2a_gateway_claim: None,
            mcp_response_resource_binding: None,
            mcp_trusted_tool_name_rewrite: None,
            mcp_admission: None,
            mcp_owner_instance: None,
            mcp_request_json_rpc_id: None,
            mcp_validate_tool_result: None,
            mcp_batch_forbids_upstream: false,
            mcp_aggregate_sse: None,
            mcp_sse_stream: None,
            mcp_sse_publication: None,
            mcp_bridge: None,
            backend_method_override: None,
            normalized_response_status: None,
            waf_metadata_initialized: false,
            mesh_request_auth_audiences: Vec::new(),
            mesh_request_auth_claims: HashMap::new(),
            tls_client_cert_der: None,
            tls_client_cert_chain_der: None,
            mtls_auth_connection_cache: None,
            peer_spiffe_extraction_cache: None,
            peer_spiffe_id: None,
            peer_spiffe_certificate_principal: false,
            plugin_http_call_ns: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            reject_hook_execution_ns: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            proven_client_upload_abort: crate::proxy::upload_pump::ProvenClientUploadAbort::default(
            ),
            mirror_result_rxs: Vec::new(),
            request_mirror_admissions: request_mirror::RequestMirrorAdmissions::default(),
            hmac_prebuffer_state: hmac_auth::HmacPrebufferState::default(),
            request_body_bytes: None,
            request_body_sha256: None,
            request_body_sha512: None,
            max_response_body_size_bytes: 0,
            inbound_request_body_may_follow: None,
            route_request_body_limit_bytes: None,
            route_response_body_limit_bytes: None,
            route_may_rewrite_response_stream: None,
            bytes_sent_observed: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            grpc_request_messages_observed: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            grpc_response_messages_observed: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            is_early_data: false,
            peer_connection: None,
            mesh_route_dispatch_reject_unmatched: false,
            mesh_route_dispatch_matched: false,
            route_override_upstream_id: None,
            route_override_backend_host: None,
            route_override_backend_scheme: None,
            route_override_backend_port: None,
            route_override_resolved_tls: None,
            route_override_backend_read_timeout_ms: None,
            route_override_request_timeout_ms: None,
            route_override_attempt_timeout_ms: None,
            route_override_backend_connect_timeout_ms: None,
            route_override_retry: None,
            route_override_request_transform: None,
            route_override_response_transform: None,
            route_override_response_transform_published: false,
            route_override_path: None,
            path_before_route_rewrite: None,
            authorized_backend_path: None,
            route_override_path_is_absolute: false,
            route_override_authority: None,
            route_override_dns_policy: RouteOverrideDnsPolicy::InheritProxy,
            ai_stream_router_claim: None,
            node_waypoint_pod_uid: None,
            node_waypoint_policy_scope: None,
            service_waypoint_l7: None,
            mesh_asserted_source_principal: None,
            node_waypoint_route_branch_authz: None,
            mesh_direction: None,
            orig_dst: None,
            destination_ip: None,
            mesh_outbound_destination_authz_port: None,
            mesh_inbound_listener_authz_port: None,
            mesh_inbound_terminator_ip: None,
            hbone_connect_relay: false,
            finalized_request_egress_dispatched: false,
            terminal_record: TerminalRecordLatch::default(),
            mesh_labels: None,
            mesh_label_projection_deferred: false,
        }
    }

    /// Router offset of the matched path prefix in the current dispatch path.
    /// The proxy dispatch path owns this value and resets it when a rewrite
    /// replaces the request path; the reader is public only so external test
    /// crates can assert the offset a matched route would otherwise produce.
    #[inline]
    pub fn matched_path_strip_len(&self) -> usize {
        self.matched_path_strip_len
    }

    /// Seed the router offset of the matched path prefix. The proxy dispatch
    /// path owns this value and resets it when a rewrite replaces the request
    /// path; the setter is public only so external test crates can build a
    /// `RequestContext` that a matched route would otherwise produce.
    #[inline]
    pub fn set_matched_path_strip_len(&mut self, strip_len: usize) {
        self.matched_path_strip_len = strip_len;
    }

    /// Record the outcome of bounded native-gRPC prefix inspection performed
    /// before `before_proxy`.
    #[inline]
    pub fn set_native_grpc_prefix_outcome(&mut self, outcome: NativeGrpcPrefixOutcome) {
        self.plugin_state_mut().native_grpc_prefix_outcome = Some(outcome);
    }

    /// Outcome of bounded native-gRPC prefix inspection, when one ran for this
    /// request.
    #[inline]
    pub fn native_grpc_prefix_outcome(&self) -> Option<NativeGrpcPrefixOutcome> {
        self.plugin_state()
            .and_then(|state| state.native_grpc_prefix_outcome)
    }

    /// Stage peeked native-gRPC prefix bytes (and/or request trailers observed
    /// during the peek) to be replayed ahead of the live request stream at
    /// dispatch time.
    #[inline]
    pub(crate) fn set_native_grpc_peeked_prefix(
        &mut self,
        prefix: bytes::Bytes,
        trailers: Option<hyper::HeaderMap>,
    ) {
        let state = self.plugin_state_mut();
        state.native_grpc_peeked_prefix = (!prefix.is_empty()).then_some(prefix);
        state.native_grpc_peeked_trailers = trailers.filter(|t| !t.is_empty());
    }

    /// Take any peeked native-gRPC prefix bytes (and trailers, if observed
    /// during the peek) for replay at dispatch or late collection.
    #[inline]
    pub(crate) fn take_native_grpc_peeked_prefix(
        &mut self,
    ) -> (Option<bytes::Bytes>, Option<hyper::HeaderMap>) {
        match self.plugin_state_opt_mut() {
            Some(state) => (
                state.native_grpc_peeked_prefix.take(),
                state.native_grpc_peeked_trailers.take(),
            ),
            None => (None, None),
        }
    }

    /// Take only peeked native-gRPC prefix bytes, preserving any staged
    /// request trailers observed during the peek.
    #[inline]
    pub(crate) fn take_native_grpc_peeked_prefix_bytes(&mut self) -> Option<bytes::Bytes> {
        self.plugin_state_opt_mut()
            .and_then(|state| state.native_grpc_peeked_prefix.take())
    }

    /// Whether peeked native-gRPC prefix bytes are currently staged on this
    /// request.
    #[inline]
    pub(crate) fn has_native_grpc_peeked_prefix(&self) -> bool {
        self.plugin_state()
            .is_some_and(|state| state.native_grpc_peeked_prefix.is_some())
    }

    /// Whether peeked native-gRPC prefix bytes or request trailers are
    /// currently staged on this request.
    #[inline]
    pub(crate) fn has_native_grpc_peeked_state(&self) -> bool {
        self.plugin_state().is_some_and(|state| {
            state.native_grpc_peeked_prefix.is_some() || state.native_grpc_peeked_trailers.is_some()
        })
    }

    /// Enable or disable incremental native-gRPC framing validation on the
    /// streaming upload path for this request.
    #[inline]
    pub(crate) fn set_native_grpc_incremental_framing_check(&mut self, enabled: bool) {
        if enabled {
            self.plugin_state_mut()
                .native_grpc_incremental_framing_check = true;
        } else if let Some(state) = self.plugin_state_opt_mut() {
            state.native_grpc_incremental_framing_check = false;
        }
    }

    /// Whether the streaming native-gRPC upload dispatcher must incrementally
    /// validate gRPC frame headers and clean frame boundaries at EOF.
    #[inline]
    pub fn native_grpc_incremental_framing_check(&self) -> bool {
        self.plugin_state()
            .is_some_and(|state| state.native_grpc_incremental_framing_check)
    }

    pub(crate) fn publish_correlation_id(
        &mut self,
        instance_key: &str,
        header_name: &str,
        request_id: String,
        generated: bool,
    ) {
        let publish_canonical = self.canonical_client_ip.publish_correlation_id(
            instance_key,
            header_name,
            request_id.clone(),
            generated,
        );
        if publish_canonical {
            self.metadata
                .insert(REQUEST_ID_METADATA_KEY.to_string(), request_id.clone());
        }
        // The instance projection takes ownership of the caller's value; the
        // instance key never equals `REQUEST_ID_METADATA_KEY`, so the insert
        // order is not observable.
        self.metadata.insert(instance_key.to_string(), request_id);
    }

    /// Whether `name` currently carries a gateway-minted correlation value.
    ///
    /// True only when a `correlation_id` instance generated `value` because the
    /// client omitted a valid inbound field (or the inbound value was rejected,
    /// or replaced under `inbound_policy: generate`). Client-supplied values
    /// return false even when they look
    /// like UUIDs. Private typed state — not public metadata and not a request
    /// header marker — so a client cannot spoof generation to collapse cache
    /// partitions.
    pub(crate) fn is_gateway_generated_correlation_header(&self, name: &str, value: &str) -> bool {
        self.canonical_client_ip.is_generated_header(name, value)
    }

    /// Replace the staged `x-ratelimit-*` publication with nothing.
    ///
    /// Called when a `rate_limiting` instance takes ownership of the public
    /// header set, before it stages its own values. Never allocates the
    /// per-plugin state just to clear it.
    pub(crate) fn clear_published_rate_limit_headers(&mut self) {
        if let Some(state) = self.plugin_state_opt_mut() {
            state.published_rate_limit_headers.clear();
        }
    }

    /// Record one exact `x-ratelimit-*` value the owning limiter publishes.
    pub(crate) fn stage_published_rate_limit_header(&mut self, name: &'static str, value: String) {
        let staged = &mut self.plugin_state_mut().published_rate_limit_headers;
        if let Some(entry) = staged.iter_mut().find(|(known, _)| *known == name) {
            entry.1 = value;
        } else {
            staged.push((name, value));
        }
    }

    /// Whether `name` currently carries the exact rate-limit telemetry value
    /// the owning `rate_limiting` instance staged for this request.
    ///
    /// The comparison target is private typed state, so neither a client nor
    /// a plugin that rewrites the header (or the public `ratelimit_*` metadata
    /// it is rendered from) can choose which value is omitted. A live value
    /// equal to the target is byte-identical to the limiter's own forwarded
    /// value whoever wrote it, so the backend cannot tell the two apart and
    /// omitting it hides nothing. Replay partitions use it to omit the
    /// per-request budget counter — which changes on every admitted request —
    /// while binding every other value of the same field.
    ///
    /// `name` must be a key of `headers` (the backend-visible map being
    /// partitioned) and is compared EXACTLY against the lowercase name the
    /// limiter wrote. The exemption also requires that field to be a single
    /// line: when `headers` holds any case-variant duplicate key (for example
    /// a rename onto `X-RateLimit-Limit`), the egress path folds every line
    /// into one combined value the limiter never staged, so EVERY line of that
    /// field stays bound — including the limiter's own — and the complete
    /// field reaches the partition. The duplicate scan runs only after an
    /// exact provenance match, i.e. for at most the three published names.
    pub(crate) fn is_gateway_published_rate_limit_header(
        &self,
        headers: &HashMap<String, String>,
        name: &str,
        value: &str,
    ) -> bool {
        let Some(state) = self.plugin_state() else {
            return false;
        };
        let Some((staged_name, _)) = state
            .published_rate_limit_headers
            .iter()
            .find(|(staged_name, staged_value)| name == *staged_name && value == staged_value)
        else {
            return false;
        };
        let lines = headers
            .keys()
            .filter(|key| key.eq_ignore_ascii_case(staged_name))
            .count();
        lines == 1
    }

    /// Record the exact `traceparent` the gateway trace owner minted for this
    /// request (see `PluginRequestState::gateway_minted_traceparent`). A later
    /// mint (a sibling re-deriving the span) replaces it.
    pub(crate) fn stage_gateway_minted_traceparent(&mut self, traceparent: String) {
        self.plugin_state_mut().gateway_minted_traceparent = Some(traceparent);
    }

    /// Whether `name` is the request's single `traceparent` field and its
    /// live value is exactly the one the gateway trace owner minted.
    ///
    /// Same shape as [`Self::is_gateway_published_rate_limit_header`]: the
    /// name must be the exact lowercase key, and a case-variant duplicate
    /// (which folds into one combined field on egress) keeps every line
    /// bound. A caller's own `traceparent` forwarded unchanged never matches,
    /// because the gateway always mints a fresh span id.
    pub(crate) fn is_gateway_minted_traceparent_header(
        &self,
        headers: &HashMap<String, String>,
        name: &str,
        value: &str,
    ) -> bool {
        const TRACEPARENT: &str = "traceparent";
        if name != TRACEPARENT {
            return false;
        }
        let Some(staged) = self
            .plugin_state()
            .and_then(|state| state.gateway_minted_traceparent.as_deref())
        else {
            return false;
        };
        staged == value
            && headers
                .keys()
                .filter(|key| key.eq_ignore_ascii_case(TRACEPARENT))
                .count()
                == 1
    }

    /// Whether `name`/`value` in `headers` is gateway-minted per-request state
    /// that a retained-result partition must not bind: a generated correlation
    /// id, published rate-limit telemetry, or the gateway trace owner's minted
    /// `traceparent`, each proven by private provenance.
    ///
    /// Each exemption also requires the field to be a single line in
    /// `headers`: a case-variant duplicate folds into one combined value on
    /// egress, so every line of that field — the minted one included — stays
    /// bound (issue #7621 review: an added `X-Billing-Id` beside a generated
    /// `x-billing-id` must not let the generated line drop out).
    pub(crate) fn is_gateway_minted_request_header(
        &self,
        headers: &HashMap<String, String>,
        name: &str,
        value: &str,
    ) -> bool {
        (self.is_gateway_generated_correlation_header(name, value)
            && headers
                .keys()
                .filter(|key| key.eq_ignore_ascii_case(name))
                .count()
                == 1)
            || self.is_gateway_published_rate_limit_header(headers, name, value)
            || self.is_gateway_minted_traceparent_header(headers, name, value)
    }

    pub(crate) fn correlation_id(&self, instance_key: &str) -> Option<&str> {
        self.canonical_client_ip.correlation_id(instance_key)
    }

    /// Whether a `correlation_id` instance published a value for request
    /// header `name` on this request. Private typed state, so a client cannot
    /// make an arbitrary header look gateway-managed.
    pub(crate) fn is_correlation_header(&self, name: &str) -> bool {
        self.canonical_client_ip.is_correlation_header(name)
    }

    pub(crate) fn canonical_correlation_id(&self) -> Option<&str> {
        self.canonical_client_ip.canonical_correlation_id()
    }

    pub(crate) fn project_correlation_ids<MS: std::hash::BuildHasher>(
        &self,
        metadata: &mut HashMap<String, String, MS>,
    ) {
        self.canonical_client_ip.project_correlation_ids(metadata);
    }

    fn replace_ai_usage_export(&mut self, candidate: AiUsageExport) {
        self.ai_usage_export_token_prefix =
            (candidate.token_completeness() != 0).then(|| Arc::clone(&candidate.prefix));
        self.ai_usage_export_cost_prefix = candidate
            .cost
            .as_ref()
            .map(|_| Arc::clone(&candidate.prefix));
        self.ai_usage_export = Some(candidate);
    }

    pub(crate) fn stage_ai_usage_export(&mut self, candidate: AiUsageExport) {
        if candidate.completeness() == 0 {
            return;
        }
        let Some(mut current) = self.ai_usage_export.take() else {
            self.replace_ai_usage_export(candidate);
            return;
        };

        // Different providers must never be combined. Preserve the existing
        // whole-snapshot selection rule for that defensive edge case.
        if candidate.provider != current.provider {
            let replace = candidate.completeness() > current.completeness()
                || (candidate.completeness() == current.completeness()
                    && candidate.prefix.as_ref() < current.prefix.as_ref());
            if replace {
                self.replace_ai_usage_export(candidate);
            } else {
                self.ai_usage_export = Some(current);
            }
            return;
        }

        // Token detail and trusted cost are independent dimensions. A detailed
        // unpriced instance must not discard a cost from a less-detailed priced
        // instance, and neither dimension may be counted more than once.
        let candidate_token_completeness = candidate.token_completeness();
        let current_token_completeness = current.token_completeness();
        let current_token_prefix = self
            .ai_usage_export_token_prefix
            .as_deref()
            .unwrap_or(current.prefix.as_ref());
        let replace_tokens = candidate_token_completeness > current_token_completeness
            || (candidate_token_completeness != 0
                && candidate_token_completeness == current_token_completeness
                && candidate.prefix.as_ref() < current_token_prefix);
        if replace_tokens {
            current.prompt_tokens = candidate.prompt_tokens;
            current.completion_tokens = candidate.completion_tokens;
            current.total_tokens = candidate.total_tokens;
            self.ai_usage_export_token_prefix = Some(Arc::clone(&candidate.prefix));
        }

        if let Some(candidate_cost) = candidate.cost {
            let replace_cost = self
                .ai_usage_export_cost_prefix
                .as_ref()
                .is_none_or(|prefix| candidate.prefix.as_ref() < prefix.as_ref());
            if replace_cost {
                current.cost = Some(candidate_cost);
                self.ai_usage_export_cost_prefix = Some(Arc::clone(&candidate.prefix));
            }
        }

        if let Some(prefix) = self
            .ai_usage_export_cost_prefix
            .as_ref()
            .or(self.ai_usage_export_token_prefix.as_ref())
        {
            current.prefix = Arc::clone(prefix);
        }
        self.ai_usage_export = Some(current);
    }

    /// Return the typed built-in usage snapshot carried to transaction logs.
    /// Public only for external contract tests; runtime metadata producers
    /// cannot access or populate this path.
    #[doc(hidden)]
    pub fn authoritative_ai_usage_export(&self) -> Option<AiUsageExport> {
        self.ai_usage_export.clone()
    }

    /// Return the one absolute gRPC deadline established for this request.
    /// The instant is monotonic and must be reused rather than reconstructed
    /// from the relative `grpc-timeout` header on later backend attempts.
    pub fn grpc_deadline_at(&self) -> Option<tokio::time::Instant> {
        self.grpc_deadline_at
    }

    /// Latch the bounded authorization-lifetime termination class for this
    /// request. First writer wins, so exactly one relay owns the classification
    /// even when several completion sites run afterwards.
    pub(crate) fn latch_authorization_termination(
        &mut self,
        termination: crate::proxy::auth_lifetime::StreamAuthTermination,
    ) {
        if self.authorization_termination.is_none() {
            self.authorization_termination = Some(termination);
            self.metadata.insert(
                crate::proxy::auth_lifetime::STREAM_AUTH_TERMINATION_METADATA_KEY.to_string(),
                termination.as_str().to_string(),
            );
        }
    }

    /// The composed bound for one pre-commitment response phase, captured
    /// together with the authorization plan that a later expiry must be
    /// attributed against (issue #3815).
    ///
    /// Every awaited response phase between backend convergence and the
    /// client-visible response head — `after_proxy`, the buffered
    /// normalize/inspect/transform hooks, the final client-visible body and
    /// header policies, and the response-committed hook — runs while nothing has
    /// been written downstream. Bounding them only by `grpc_deadline_at()` left
    /// them completely unbounded for an ordinary HTTP request, so a slow hook
    /// could carry an admitted credential past its own expiry and then commit a
    /// PROTECTED response head. Composing the authorization deadline here means
    /// the phase is cancelled instead, and the authoritative gate that runs
    /// after the last pre-commitment await — and before the terminal summary is
    /// built — turns that into the fixed pre-commitment terminal.
    ///
    /// The bound carries the authorization PLAN, not just the earliest instant:
    /// a phase that kept only `deadline()` could not tell an authorization
    /// expiry from the client's own RPC deadline. Taken BEFORE the phase future
    /// borrows this context, because attributing the expiry afterwards needs
    /// `&mut self` again.
    ///
    /// The maximum comes from the process-wide value the accepted serving
    /// configuration publishes (`EnvConfig::publish_process_wide_stream_settings`,
    /// called from the startup/run gateway publication seam after
    /// `EnvConfig::from_env()` succeeds). `EnvConfig::validate` only range-checks
    /// `1..=86400`; it does not publish, so a rejected or `ferrum-edge validate`
    /// candidate cannot mutate the live scalar. This needs no config handle and
    /// cannot read an unvalidated number.
    ///
    /// `None` for an unauthenticated request with no RPC deadline — byte for
    /// byte the previous behavior.
    pub(crate) fn precommit_response_phase_bound(&self) -> PrecommitResponsePhaseBound {
        let authorization = crate::proxy::auth_lifetime::effective_request_auth_deadline(
            self,
            crate::proxy::auth_lifetime::authenticated_stream_max_lifetime_seconds(),
        );
        PrecommitResponsePhaseBound::compose(self.grpc_deadline_at(), authorization)
    }

    /// Record ONE authorization-lifetime termination for this request: the
    /// fixed-cardinality counter through the shared latch (first writer only)
    /// and the bounded class into the transaction summary.
    ///
    /// This is the single entry point for every termination arm — the
    /// pre-commitment gates, the blocked-write seam, the idle/mid-body relay
    /// arms, and the body adapters — so concurrent upload, response, and
    /// terminal paths on one stream cannot double count. Returns `true` when
    /// this call owned the termination.
    pub(crate) fn record_authorization_termination_once(
        &mut self,
        termination: crate::proxy::auth_lifetime::StreamAuthTermination,
        family: crate::proxy::auth_lifetime::StreamAuthProtocolFamily,
    ) -> bool {
        let won = self
            .authorization_termination_latch
            .get_or_init(crate::proxy::auth_lifetime::StreamAuthTerminationLatch::default)
            .record_once(termination, family);
        self.latch_authorization_termination(termination);
        won
    }

    /// Observe whether an authorization termination has already been recorded on
    /// this request's latch without allocating a latch on unauthenticated
    /// requests.
    #[inline]
    pub(crate) fn observed_authorization_termination(
        &self,
    ) -> Option<crate::proxy::auth_lifetime::StreamAuthTermination> {
        self.authorization_termination_latch
            .get()
            .and_then(crate::proxy::auth_lifetime::StreamAuthTerminationLatch::observed)
    }

    /// Clone this request's shared authorization-lifetime termination latch for
    /// a detached body adapter (request upload or response body).
    pub(crate) fn authorization_termination_latch(
        &self,
    ) -> crate::proxy::auth_lifetime::StreamAuthTerminationLatch {
        self.authorization_termination_latch
            .get_or_init(crate::proxy::auth_lifetime::StreamAuthTerminationLatch::default)
            .clone()
    }

    /// Record that a dispatcher proved the client abandoned its upload before
    /// the backend response head (issue #6776).
    pub(crate) fn record_proven_client_upload_abort(&self) {
        self.proven_client_upload_abort.record();
    }

    /// Whether a dispatcher proved the client abandoned its upload before the
    /// backend response head (issue #6776). Not derived from the
    /// `ClientDisconnect` class, which authorization and client-deadline
    /// terminals also carry.
    #[inline]
    pub(crate) fn proven_client_upload_abort(&self) -> bool {
        self.proven_client_upload_abort.observed()
    }

    /// The latched authorization-lifetime termination class, if this request's
    /// stream was ended by that contract.
    pub(crate) fn authorization_termination(
        &self,
    ) -> Option<crate::proxy::auth_lifetime::StreamAuthTermination> {
        self.authorization_termination
    }

    pub(crate) fn mark_gateway_deadline_response_selected(&mut self) {
        self.gateway_deadline_response_selected = true;
    }

    pub(crate) fn gateway_deadline_response_selected(&self) -> bool {
        self.gateway_deadline_response_selected
    }

    /// Whether the response in hand is the charged backend deadline terminal
    /// (#5744); see [`Self::end_charged_grpc_route_attempt`].
    pub(crate) fn charged_backend_deadline_terminal(&self) -> bool {
        self.charged_backend_deadline_terminal
    }

    pub(crate) fn mark_gateway_capacity_response_selected(&mut self) {
        self.gateway_capacity_response_selected = true;
    }

    pub(crate) fn gateway_capacity_response_selected(&self) -> bool {
        self.gateway_capacity_response_selected
    }

    pub(crate) fn mark_gateway_representation_response_selected(&mut self) {
        self.gateway_representation_response_selected = true;
    }

    pub(crate) fn gateway_representation_response_selected(&self) -> bool {
        self.gateway_representation_response_selected
    }

    /// Record that a reject-path `after_proxy` hook installed a complete final
    /// gateway/protocol terminal. Set only by the trusted replacement path in
    /// `run_after_proxy_hooks_on_rejection`.
    pub(crate) fn mark_final_body_policy_terminal_replacement(&mut self) {
        self.final_body_policy_terminal_replacement = true;
    }

    /// Take the one-shot final-terminal replacement record.
    pub(crate) fn take_final_body_policy_terminal_replacement(&mut self) -> bool {
        std::mem::take(&mut self.final_body_policy_terminal_replacement)
    }

    /// Adopt gateway terminals and decoded cache-replay provenance selected by
    /// the final request-body stage on its throwaway clone.
    ///
    /// Public metadata cannot authorize either a gateway-authored terminal or
    /// late transport encoding of a decoded cache hit. These private decisions
    /// are only ever set, never cleared, when adopting the hook stage's state.
    pub(crate) fn adopt_final_request_body_hook_terminals(&mut self, hook_ctx: &RequestContext) {
        // The `grpc_web` request-body transform runs on this hook context on
        // H1/H2 and stages the split trailer block here as typed state; it must
        // reach the live context that dispatch reads, or the stripped trailers
        // would be lost. The hook context was cloned from this one, so taking
        // its value is a no-op when no trailer frame was split.
        self.grpc_web_request_trailers = hook_ctx.grpc_web_request_trailers.clone();
        self.semantic_cache_response_replay |= hook_ctx.semantic_cache_response_replay;
        if hook_ctx.gateway_capacity_response_selected() {
            self.mark_gateway_capacity_response_selected();
        }
        self.response_transform_size_refusal_selected |=
            hook_ctx.response_transform_size_refusal_selected;
        if hook_ctx.gateway_representation_response_selected() {
            self.mark_gateway_representation_response_selected();
        }
    }

    /// Mark that the enclosing `on_response_body` loop must install the shared
    /// retained-response capacity terminal. Cleared when that terminal is
    /// installed so the signal cannot leak across phases.
    pub(crate) fn mark_buffered_response_capacity_refusal_pending(&mut self) {
        self.buffered_response_capacity_refusal_pending = true;
    }

    /// Take the one-shot capacity-refusal pending bit.
    pub(crate) fn take_buffered_response_capacity_refusal_pending(&mut self) -> bool {
        self.response_transform_size_refusal_pending = None;
        std::mem::take(&mut self.buffered_response_capacity_refusal_pending)
    }

    pub(crate) fn take_response_transform_size_refusal_pending(&mut self) -> Option<usize> {
        self.response_transform_size_refusal_pending.take()
    }

    pub(crate) fn mark_response_transform_size_refusal_selected(&mut self) {
        self.response_transform_size_refusal_selected = true;
    }

    /// Private gateway provenance; plugin/backend headers cannot forge this decision.
    pub(crate) fn response_transform_size_refusal_selected(&self) -> bool {
        self.response_transform_size_refusal_selected
    }

    pub(crate) fn response_policy_error_class(
        &self,
        backend_class: Option<crate::retry::ErrorClass>,
    ) -> Option<crate::retry::ErrorClass> {
        if self.response_transform_size_refusal_selected {
            Some(crate::retry::ErrorClass::DispatchPolicyRejected)
        } else {
            backend_class
        }
    }

    /// Remaining whole-millisecond gRPC budget, rounded up so a positive
    /// sub-millisecond remainder can never become the invalid wire value `0m`.
    pub fn grpc_deadline_remaining_ms(&self) -> Option<u64> {
        let remaining = self
            .grpc_deadline_at?
            .saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Some(0);
        }
        grpc_deadline::duration_millis_ceil_saturating(remaining)
    }

    pub(crate) fn initialize_grpc_deadline_budget(&mut self, budget_ms: Option<u64>) {
        if self.grpc_deadline_initialized {
            return;
        }
        self.grpc_deadline_initialized = true;
        self.grpc_deadline_had_valid_client_timeout = budget_ms.is_some();
        self.grpc_deadline_policy_budget_ms = budget_ms;
        self.set_grpc_deadline_budget(budget_ms);
    }

    pub(crate) fn set_grpc_deadline_budget(&mut self, budget_ms: Option<u64>) {
        self.grpc_deadline_budget_ms = budget_ms;
        self.grpc_deadline_at = budget_ms.and_then(|budget| {
            self.grpc_deadline_received_at
                .checked_add(Duration::from_millis(budget))
        });
    }

    /// The matched route rule's total request deadline for this NON-gRPC
    /// request, armed by [`Self::arm_route_request_deadline`]. Always `None`
    /// for a gRPC-flavored request, whose route deadline lives in
    /// [`Self::grpc_deadline_at`] instead.
    pub fn route_request_deadline_at(&self) -> Option<tokio::time::Instant> {
        self.route_request_deadline_at
    }

    /// Arm the matched rule's total request deadline (Gateway API
    /// `HTTPRoute.rules[].timeouts.request`) once `before_proxy` has selected
    /// the rule and published [`Self::route_override_request_timeout_ms`].
    ///
    /// The deadline is anchored to the same monotonic receipt instant as the
    /// gRPC budget, so it spans request phases, every backend attempt, retry
    /// backoff, and the streaming response body, and a retry can never re-arm
    /// it.
    ///
    /// A gRPC-flavored request folds the route budget into its ONE absolute
    /// RPC deadline (the earlier of the client `grpc-timeout`/policy budget and
    /// the route budget wins), so the existing gRPC deadline machinery owns its
    /// dispatch, backoff, response-body, and `DEADLINE_EXCEEDED` terminals and
    /// the remaining budget is what is forwarded upstream as `grpc-timeout`.
    /// Folding the total only ever shortens that budget. Every other request
    /// carries the instant in [`Self::route_request_deadline_at`].
    ///
    /// The rule's per-attempt budget ([`Self::route_override_attempt_timeout_ms`])
    /// is armed here too. A non-gRPC request carries it in
    /// [`Self::route_attempt_timeout`], and proxy core starts it for each
    /// attempt at the handoff to the backend. A gRPC-flavored request folds it
    /// into its RPC deadline, anchored now (once the rule is selected); proxy
    /// core re-arms a fresh budget for each retry attempt
    /// ([`Self::begin_grpc_route_attempt`]).
    ///
    /// Re-arming is therefore NOT idempotent for a gRPC-flavored rule that
    /// carries an attempt budget: every arm restarts that budget from now (it
    /// can move later, never past the total), which is still before the
    /// attempt is handed to the backend.
    ///
    /// Public only for external contract tests; proxy core is the only
    /// production caller.
    #[doc(hidden)]
    pub fn arm_route_request_deadline(&mut self, grpc_flavored: bool) {
        let request_timeout_ms = self
            .route_override_request_timeout_ms
            .filter(|timeout_ms| *timeout_ms > 0);
        let attempt_timeout = self
            .route_override_attempt_timeout_ms
            .filter(|timeout_ms| *timeout_ms > 0)
            .map(Duration::from_millis);
        if grpc_flavored {
            self.route_request_deadline_at = None;
            self.route_attempt_timeout = None;
            // Drop the fold of an earlier arm first, so a re-arm whose rule no
            // longer carries an attempt budget restores the total deadline.
            self.end_grpc_route_attempt();
            if let Some(timeout_ms) = request_timeout_ms {
                let budget_ms = self
                    .grpc_deadline_budget_ms
                    .map_or(timeout_ms, |current| current.min(timeout_ms));
                self.set_grpc_deadline_budget(Some(budget_ms));
            }
            self.grpc_route_attempt_timeout = attempt_timeout;
            self.begin_grpc_route_attempt();
            return;
        }
        self.end_grpc_route_attempt();
        self.grpc_route_attempt_timeout = None;
        self.route_attempt_timeout = attempt_timeout;
        self.route_request_deadline_at = request_timeout_ms.and_then(|timeout_ms| {
            self.grpc_deadline_received_at
                .checked_add(Duration::from_millis(timeout_ms))
        });
    }

    /// The matched route rule's per-attempt total budget for this NON-gRPC
    /// request, armed by [`Self::arm_route_request_deadline`]. Always `None`
    /// for a gRPC-flavored request, whose attempt budget is folded into
    /// [`Self::grpc_deadline_at`] instead.
    pub fn route_attempt_timeout(&self) -> Option<Duration> {
        self.route_attempt_timeout
    }

    /// Start a fresh per-attempt budget on a gRPC-flavored request: the RPC
    /// deadline becomes the earlier of the receipt-anchored total budget and
    /// `now + attempt budget`. On a tie the total binds, exactly as a
    /// non-gRPC request reports a total-deadline expiry when both elapse
    /// together. A no-op unless the matched rule carries an attempt budget.
    ///
    /// Public only for external contract tests; proxy core is the only
    /// production caller.
    #[doc(hidden)]
    pub fn begin_grpc_route_attempt(&mut self) {
        // A new attempt's response is not the previous attempt's charged
        // terminal.
        self.charged_backend_deadline_terminal = false;
        let Some(attempt_timeout) = self.grpc_route_attempt_timeout else {
            return;
        };
        let total = self.grpc_total_deadline_at();
        let attempt = tokio::time::Instant::now().checked_add(attempt_timeout);
        self.grpc_route_attempt_deadline_at =
            attempt.filter(|attempt| total.is_none_or(|total| *attempt < total));
        self.grpc_deadline_at = match (total, attempt) {
            (Some(total), Some(attempt)) => Some(total.min(attempt)),
            (total, attempt) => total.or(attempt),
        };
    }

    /// Whether the RPC deadline in force is the current attempt's route budget
    /// (`attempt_timeout_ms`, Gateway API `timeouts.backendRequest`) rather
    /// than the receipt-anchored total (the client `grpc-timeout`, a
    /// `grpc_deadline` policy, or the route's `timeouts.request`). Proxy core
    /// charges an expiry raised after the request was sent to the backend
    /// while this holds, exactly as it charges a stalled backend under
    /// `timeout_ms` alone.
    pub fn grpc_deadline_is_route_attempt_budget(&self) -> bool {
        self.grpc_route_attempt_deadline_at
            .is_some_and(|attempt| self.grpc_deadline_at == Some(attempt))
    }

    /// End the current gRPC attempt's budget: the RPC deadline reverts to the
    /// receipt-anchored total, so retry backoff is bounded by the total budget
    /// alone and never by the attempt that just failed. A no-op unless the
    /// matched rule carries an attempt budget.
    ///
    /// It also clears the charged backend deadline marker (#5744): an attempt
    /// ended for retry backoff leaves no charged terminal in hand, and whatever
    /// response replaces it is not that terminal.
    ///
    /// Public only for external contract tests; proxy core is the only
    /// production caller.
    #[doc(hidden)]
    pub fn end_grpc_route_attempt(&mut self) {
        if self.grpc_route_attempt_timeout.is_some() {
            self.grpc_deadline_at = self.grpc_total_deadline_at();
        }
        self.grpc_route_attempt_deadline_at = None;
        self.charged_backend_deadline_terminal = false;
    }

    /// End an attempt whose budget expiry proxy core charged to the backend
    /// (#5744) and mark the charged `Backend deadline exceeded` terminal it
    /// produced. The spent budget no longer bounds the response pipeline, so
    /// the marker takes over: `after_proxy` skips response replacers and gives
    /// every other hook one poll, detaching pending work; the final-body
    /// validators are skipped; and committed observers get one poll each. The
    /// terminal keeps its charged wording throughout. Ending the attempt for
    /// retry backoff, or starting a new one, clears the marker.
    pub(crate) fn end_charged_grpc_route_attempt(&mut self) {
        self.end_grpc_route_attempt();
        self.charged_backend_deadline_terminal = true;
    }

    /// The receipt-anchored total RPC deadline — the client / `grpc_deadline`
    /// policy budget with any route total folded in — without the current
    /// attempt's budget.
    fn grpc_total_deadline_at(&self) -> Option<tokio::time::Instant> {
        self.grpc_deadline_budget_ms.and_then(|budget| {
            self.grpc_deadline_received_at
                .checked_add(Duration::from_millis(budget))
        })
    }

    /// Attribute a gateway-authored route-deadline terminal in the transaction
    /// log. The value is a compiled-in literal naming the phase that expired.
    /// Any phase other than `dispatch` means no backend held the request, so
    /// the `504` carries the `request_timeout` `X-Gateway-Error` token.
    pub(crate) fn mark_route_request_timeout_exceeded(&mut self, phase: &'static str) {
        self.route_request_timeout_phase = Some(phase);
        self.metadata.insert(
            ROUTE_REQUEST_TIMEOUT_METADATA_KEY.to_string(),
            phase.to_string(),
        );
    }

    /// Whether trusted proxy code has recorded a route-deadline phase for this
    /// request; see [`Self::mark_route_request_timeout_exceeded`]. Never read
    /// from the plugin-writable transaction metadata.
    #[inline]
    pub(crate) fn route_request_timeout_recorded(&self) -> bool {
        self.route_request_timeout_phase.is_some()
    }

    /// Whether a route-deadline `504` was recorded for this request before any
    /// backend held it; see [`Self::mark_route_request_timeout_exceeded`].
    #[inline]
    pub(crate) fn route_request_timeout_before_backend(&self) -> bool {
        let dispatch = crate::proxy::ROUTE_REQUEST_TIMEOUT_PHASE_DISPATCH;
        self.route_request_timeout_phase
            .is_some_and(|phase| phase != dispatch)
    }

    /// Correlation id for the concrete response-stream inspector chain, when
    /// one attached to this request. To pass inspector state to
    /// `on_response_stream_terminated`, use [`Self::response_stream_handoff`]
    /// with a per-instance key rather than a plugin-owned map keyed by this
    /// id: the handoff drops with the request even when the terminal hook is
    /// cancelled.
    pub fn response_stream_id(&self) -> Option<u64> {
        self.response_stream_id
    }

    /// Request-owned handoff used by inspector tasks to publish terminal state
    /// before the completion signal wakes [`Plugin::on_response_stream_terminated`].
    ///
    /// State placed here is bounded by this response's configured inspector
    /// chain plus a hard per-request ceiling, and drops with the request
    /// context if terminal processing itself is cancelled; it is never a
    /// process-global tombstone.
    pub fn response_stream_handoff(&self) -> Option<ResponseStreamHandoff> {
        self.response_stream_completion
            .as_ref()
            .map(|completion| ResponseStreamHandoff {
                completion: Arc::clone(completion),
            })
    }

    /// Return the authoritative client IP as a canonical typed address.
    ///
    /// The value is parsed at most once after trusted-forwarding resolution and
    /// reused by every policy instance attached to this request.
    pub fn canonical_client_ip(&self) -> Option<IpAddr> {
        self.canonical_client_ip.get_or_parse(&self.client_ip)
    }

    /// Whether [`Self::canonical_client_ip`] has initialized the shared cache.
    #[doc(hidden)]
    pub fn canonical_client_ip_is_initialized(&self) -> bool {
        self.canonical_client_ip.is_initialized()
    }

    pub(crate) fn mark_gateway_response_compression(&mut self, algorithm: &'static str) {
        self.gateway_response_compression_algorithm = Some(algorithm);
    }

    pub(crate) fn gateway_response_compression_algorithm(&self) -> Option<&'static str> {
        self.gateway_response_compression_algorithm
    }

    pub(crate) fn has_compression_request_decode_owner(&self) -> bool {
        self.compression_request_decode_owner.is_some()
    }

    pub(crate) fn claim_compression_request_decode(&mut self, owner: u64) -> bool {
        if self.compression_request_decode_owner.is_some() {
            return false;
        }
        self.compression_request_decode_owner = Some(owner);
        true
    }

    pub(crate) fn owns_compression_request_decode(&self, owner: u64) -> bool {
        self.compression_request_decode_owner == Some(owner)
    }

    pub(crate) fn has_compression_response_encode_owner(&self) -> bool {
        self.compression_response_encode_owner.is_some()
    }

    pub(crate) fn claim_compression_response_encode(&mut self, owner: u64) -> bool {
        if self.compression_response_encode_owner.is_some() {
            return false;
        }
        self.compression_response_encode_owner = Some(owner);
        true
    }

    pub(crate) fn owns_compression_response_encode(&self, owner: u64) -> bool {
        self.compression_response_encode_owner == Some(owner)
    }

    pub(crate) fn has_compression_response_admission_owner(&self) -> bool {
        self.compression_response_admission_owner.is_some()
    }

    /// Record `claim` as this request's A2A detection, unless a sibling
    /// `a2a_gateway` instance already claimed it.
    ///
    /// First-wins, so at most one instance owns the A2A interpretation of a
    /// request and its response. Returns whether the caller is now the owner —
    /// including when it already was, so a deferred `before_proxy` pass that
    /// re-detects the same request keeps its claim (`GHSA-593v-25wm-37mw`).
    pub(crate) fn claim_a2a_gateway(&mut self, claim: A2aGatewayClaim) -> bool {
        match self.a2a_gateway_claim.as_ref() {
            Some(existing) if existing.owner != claim.owner => false,
            _ => {
                self.a2a_gateway_claim = Some(Box::new(claim));
                true
            }
        }
    }

    /// This request's A2A claim, but only for the instance that owns it.
    pub(crate) fn a2a_gateway_claim(&self, owner: u64) -> Option<&A2aGatewayClaim> {
        self.a2a_gateway_claim
            .as_deref()
            .filter(|claim| claim.owner == owner)
    }

    /// Mutable view of this request's A2A claim, but only for its owner.
    pub(crate) fn a2a_gateway_claim_mut(&mut self, owner: u64) -> Option<&mut A2aGatewayClaim> {
        self.a2a_gateway_claim
            .as_deref_mut()
            .filter(|claim| claim.owner == owner)
    }

    pub(crate) fn claim_compression_response_admission(&mut self, owner: u64) -> bool {
        if self.compression_response_admission_owner.is_some() {
            return false;
        }
        self.compression_response_admission_owner = Some(owner);
        // A held permit supersedes any earlier sibling's decline: the request now
        // has bounded admission, so the response is no longer stream-only. (Once
        // an owner exists, siblings skip reservation, so `declined` cannot be set
        // again afterward, which keeps `owner.is_some()` implying `!declined`.)
        self.compression_response_admission_declined = false;
        true
    }

    pub(crate) fn owns_compression_response_admission(&self, owner: u64) -> bool {
        self.compression_response_admission_owner == Some(owner)
    }

    pub(crate) fn mark_compression_response_admission_declined(&mut self) {
        self.compression_response_admission_declined = true;
    }

    pub(crate) fn compression_response_admission_declined(&self) -> bool {
        self.compression_response_admission_declined
    }

    /// Register one effective `compression` instance as still owing an
    /// `after_proxy` response decision for this request.
    ///
    /// Saturating: an implausible instance count must not wrap the tally down
    /// into a smaller one, because a smaller tally is the fail-OPEN direction
    /// for the negotiation terminal it gates.
    pub(crate) fn register_compression_response_decision(&mut self) {
        self.compression_response_decisions_pending = self
            .compression_response_decisions_pending
            .saturating_add(1);
    }

    /// Settle this instance's `after_proxy` response decision, reporting whether
    /// it was the LAST one outstanding.
    ///
    /// `true` means no further `compression` instance is expected to decide, so
    /// a refusal taken now is a refusal on behalf of the whole configured chain.
    /// Saturating at zero: a tally that never registered (the `before_proxy`
    /// chain did not reach compression) reports `true` immediately, which
    /// preserves the fail-closed single-instance behavior instead of losing the
    /// terminal.
    pub(crate) fn settle_compression_response_decision(&mut self) -> bool {
        self.compression_response_decisions_pending = self
            .compression_response_decisions_pending
            .saturating_sub(1);
        self.compression_response_decisions_pending == 0
    }

    /// Drop this request's reserved response-buffer admission (permit + owner)
    /// when `instance_id` is the reserving instance. A no-op for siblings so a
    /// non-owner declining to compress never releases another instance's slot.
    pub(crate) fn release_compression_response_admission_if_owner(&mut self, instance_id: u64) {
        if self.compression_response_admission_owner == Some(instance_id) {
            self.compression_response_admission_owner = None;
            let _ = self.compression_response_buffer_permit.take();
        }
    }

    /// Clear admission ownership for `instance_id` while leaving the reserved
    /// buffer permit on the context. Used when this instance will not encode but
    /// the body was already admitted onto the compression buffered path: a later
    /// sibling with a broader config can take the same slot instead of briefly
    /// leaving a retained body unaccounted for (or racing a fresh acquire).
    pub(crate) fn relinquish_compression_response_admission_ownership_if_owner(
        &mut self,
        instance_id: u64,
    ) {
        if self.compression_response_admission_owner == Some(instance_id) {
            self.compression_response_admission_owner = None;
        }
    }

    pub(crate) fn set_compression_response_buffer_permit(
        &mut self,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) {
        self.compression_response_buffer_permit.set(permit);
    }

    pub(crate) fn take_compression_response_buffer_permit(
        &mut self,
    ) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.compression_response_buffer_permit.take()
    }

    pub(crate) fn set_compression_staged_request_plaintext(
        &mut self,
        plaintext: Vec<u8>,
        decode_charge: crate::proxy::response_buffer_budget::DecodeChargeHold,
    ) {
        self.compression_staged_request_plaintext = Some(plaintext);
        self.compression_staged_decode_charge = decode_charge;
    }

    /// The staged plaintext together with the decode charge that covers it.
    pub(crate) fn take_compression_staged_request_plaintext(
        &mut self,
    ) -> Option<(
        Vec<u8>,
        crate::proxy::response_buffer_budget::DecodeChargeHold,
    )> {
        let plaintext = self.compression_staged_request_plaintext.take()?;
        let decode_charge = std::mem::take(&mut self.compression_staged_decode_charge);
        Some((plaintext, decode_charge))
    }

    pub(crate) fn mark_compression_response_encode_aborted(&mut self) {
        self.compression_response_encode_aborted = true;
    }

    pub(crate) fn take_compression_response_encode_aborted(&mut self) -> bool {
        std::mem::take(&mut self.compression_response_encode_aborted)
    }

    pub(crate) fn clear_gateway_response_compression(&mut self) {
        self.gateway_response_compression_algorithm = None;
        self.compression_response_encode_owner = None;
        self.compression_response_admission_owner = None;
        let _ = self.compression_response_buffer_permit.take();
    }

    pub(crate) fn compression_ownership_for_test(&self) -> (Option<u64>, Option<u64>) {
        (
            self.compression_request_decode_owner,
            self.compression_response_encode_owner,
        )
    }

    pub(crate) fn mark_response_cache_hit(&mut self) {
        self.response_cache_hit = true;
    }

    pub(crate) fn response_cache_hit(&self) -> bool {
        self.response_cache_hit
    }

    pub(crate) fn stage_response_cache_request_header_delta(
        &mut self,
        instance_id: u64,
        headers: &HashMap<String, String>,
    ) {
        let mut delta = HashMap::new();
        for (name, value) in headers {
            if self.headers.get(name) != Some(value) {
                delta.insert(name.clone(), Some(value.clone()));
            }
        }
        for name in self.headers.keys() {
            if !headers.contains_key(name) {
                delta.insert(name.clone(), None);
            }
        }
        if delta.is_empty() {
            if let Some(state) = self.plugin_state_opt_mut() {
                state
                    .response_cache_request_header_deltas
                    .remove(&instance_id);
            }
        } else {
            self.plugin_state_mut()
                .response_cache_request_header_deltas
                .insert(instance_id, Arc::new(delta));
        }
    }

    pub(crate) fn response_cache_request_header_delta(
        &self,
        instance_id: u64,
    ) -> Option<&HashMap<String, Option<String>>> {
        self.plugin_state()?
            .response_cache_request_header_deltas
            .get(&instance_id)
            .map(Arc::as_ref)
    }

    pub(crate) fn clear_response_cache_request_header_delta(&mut self, instance_id: u64) {
        if let Some(state) = self.plugin_state_opt_mut() {
            state
                .response_cache_request_header_deltas
                .remove(&instance_id);
        }
    }

    /// Record the genuine origin/backend HTTP status exactly once.
    ///
    /// Proxy core calls this at the start of `run_after_proxy_hooks` before any
    /// response hook can replace the downstream status. Subsequent calls are
    /// ignored so an earlier rejection or plugin cannot overwrite provenance.
    pub(crate) fn record_origin_http_response_status(&mut self, status: u16) {
        if self.origin_http_response_status.is_none() {
            self.origin_http_response_status = Some(status);
        }
    }

    /// Genuine origin/backend HTTP status when one was received for this
    /// request, otherwise `None`.
    pub(crate) fn origin_http_response_status(&self) -> Option<u16> {
        self.origin_http_response_status
    }

    /// Record whether the backend answered this request in gRPC.
    ///
    /// Proxy core calls this with the backend's own response head (the merged
    /// header and trailer view on the buffered gRPC paths) before any response
    /// hook can relabel it. Only a request the client declared as gRPC or
    /// gRPC-Web has the question to answer. A head is gRPC when it carries a
    /// native gRPC or gRPC-Web `Content-Type`, or names a `grpc-status`.
    pub(crate) fn record_origin_response_protocol(
        &mut self,
        response_headers: &HashMap<String, String>,
    ) {
        if !self.is_native_grpc_request() && !self.request_is_grpc_web() {
            return;
        }
        let is_grpc = response_headers.contains_key("grpc-status")
            || response_headers.get("content-type").is_some_and(|value| {
                crate::plugins::utils::body_transform::is_framed_grpc_content_type(value)
            });
        self.origin_response_is_grpc = Some(is_grpc);
    }

    /// Record that the gateway answered this gRPC request itself, in gRPC, so
    /// the backend's own representation never reached the client and says
    /// nothing about the response that did.
    pub(crate) fn note_gateway_grpc_terminal(&mut self) {
        self.origin_response_is_grpc = None;
    }

    /// Whether the client declared this request as gRPC or gRPC-Web and the
    /// response it gets is a backend answer that is not gRPC.
    ///
    /// Policy that treats a gRPC exchange specially (its framing, its terminal
    /// status) must not apply that treatment to such a response: it is an
    /// ordinary HTTP response, whatever the request's `Content-Type` said.
    pub(crate) fn origin_answered_grpc_request_without_grpc(&self) -> bool {
        self.origin_response_is_grpc == Some(false) && !self.response_replaced_by_gateway()
    }

    /// Replace `path` with a route's rewrite and keep the client's own path. A
    /// later rewrite of the same request keeps the first, client one.
    pub(crate) fn rewrite_path_for_route(&mut self, rewritten: String) {
        let previous = std::mem::replace(&mut self.path, rewritten);
        if self.path_before_route_rewrite.is_none() {
            self.path_before_route_rewrite = Some(previous);
        }
    }

    /// The path the client addressed, which the pre-routing hooks saw. Unlike
    /// `path`, a route rewrite does not change it, so a hook that runs after the
    /// rewrite can decide its scope exactly as `before_proxy` did.
    pub(crate) fn client_request_path(&self) -> &str {
        self.path_before_route_rewrite
            .as_deref()
            .unwrap_or(&self.path)
    }

    pub(crate) fn bind_authorized_backend_path(&mut self, path: String) {
        self.authorized_backend_path = Some(path);
    }

    pub(crate) fn authorized_backend_path(&self) -> Option<&str> {
        self.authorized_backend_path.as_deref()
    }

    /// Begin tracking initial-response policy against genuine initial headers
    /// while hooks operate on a merged buffered gRPC compatibility view.
    pub(crate) fn begin_buffered_initial_response_header_policy(
        &mut self,
        header_names: Arc<Vec<String>>,
        initial_headers: &HashMap<String, String>,
        merged_headers: &HashMap<String, String>,
    ) {
        self.buffered_initial_response_header_policy_state =
            BufferedInitialResponseHeaderPolicyState::new(
                header_names,
                initial_headers,
                merged_headers,
            )
            .map(Arc::new);
    }

    pub(crate) fn record_buffered_initial_response_header_plugin(
        &mut self,
        plugin: &dyn Plugin,
        response_headers: &mut HashMap<String, String>,
    ) {
        if let Some(state) = self.buffered_initial_response_header_policy_state.as_mut() {
            Arc::make_mut(state).record_after_proxy_plugin(plugin, response_headers);
        }
    }

    /// Advance policy-owned initial-header state after a later response phase
    /// mutates representation metadata (normalize / body transform).
    pub(crate) fn record_buffered_initial_response_header_later_mutations(
        &mut self,
        response_headers: &mut HashMap<String, String>,
    ) {
        if let Some(state) = self.buffered_initial_response_header_policy_state.as_mut() {
            Arc::make_mut(state).record_later_response_header_mutations(response_headers);
        }
    }

    pub(crate) fn take_buffered_initial_response_header_policy(
        &mut self,
    ) -> Option<Arc<BufferedInitialResponseHeaderPolicyState>> {
        self.buffered_initial_response_header_policy_state.take()
    }

    /// Borrow the buffered initial-response policy state while response body
    /// transforms still need [`BufferedInitialResponseHeaderPolicyState`]
    /// semantics (gRPC-Web trailer framing).
    pub(crate) fn buffered_initial_response_header_policy(
        &self,
    ) -> Option<&BufferedInitialResponseHeaderPolicyState> {
        self.buffered_initial_response_header_policy_state
            .as_deref()
    }

    /// Capture the pristine backend header map before trusted response hooks
    /// execute. No state is allocated for requests without an absolute RPC
    /// deadline.
    pub(crate) fn begin_buffered_deadline_response_header_provenance(
        &mut self,
        response_headers: &HashMap<String, String>,
    ) {
        self.buffered_deadline_response_header_provenance = (self.grpc_deadline_at.is_some()
            || self.gateway_deadline_response_selected)
            .then(|| {
                Arc::new(BufferedDeadlineResponseHeaderProvenance::backend_response(
                    response_headers,
                ))
            });
    }

    /// Capture pristine backend headers for any later gateway-authored
    /// replacement, even when the request has no RPC deadline.
    ///
    /// Representation-policy rejection is the non-deadline caller: it must
    /// shed backend representation metadata while retaining only mutations
    /// made by completed trusted response hooks. This is deliberately separate
    /// from [`Self::begin_buffered_deadline_response_header_provenance`] so the
    /// ordinary deadline allocation gate remains unchanged.
    pub(crate) fn begin_buffered_replacement_response_header_provenance(
        &mut self,
        response_headers: &HashMap<String, String>,
    ) {
        self.buffered_deadline_response_header_provenance = Some(Arc::new(
            BufferedDeadlineResponseHeaderProvenance::backend_response(response_headers),
        ));
    }

    pub(crate) fn ensure_buffered_deadline_response_header_provenance(
        &mut self,
        response_headers: &HashMap<String, String>,
    ) {
        if self.buffered_deadline_response_header_provenance.is_none() {
            self.begin_buffered_deadline_response_header_provenance(response_headers);
        }
    }

    /// Start a rejection response at the gateway provenance boundary. The
    /// response did not come from a backend, so its plugin-produced fields are
    /// provenance-known gateway output.
    ///
    /// # Contract
    ///
    /// `response_headers` MUST be a gateway-authored REPLACEMENT map: a freshly
    /// built map, a `PluginResult::Reject{,Binary}` header map, or
    /// gateway-synthesized error headers. It must not be a backend response map,
    /// nor a map that still carries backend-sent headers — callers whose map has
    /// backend lineage clear it first (see
    /// `rebuild_plugin_rejection_response_headers`). This transition declares
    /// the whole map gateway-owned and retires the backend `Set-Cookie`
    /// baseline (see `adopt_gateway_rejection`), so handing it a mixed map would
    /// credit backend lines as gateway-authored. A future caller that cannot
    /// satisfy this must clear or partition its map rather than relaxing the
    /// transition.
    pub(crate) fn begin_rejection_deadline_response_header_provenance(
        &mut self,
        response_headers: &HashMap<String, String>,
    ) {
        // A final response-header policy also enables this provenance without a
        // gRPC deadline so its rejection can retain gateway-authored output
        // without preserving same-named backend fields. Keep an existing state
        // in that case; callers that need neither contract arrive with `None`.
        if !(self.grpc_deadline_at.is_some() || self.gateway_deadline_response_selected)
            && self.buffered_deadline_response_header_provenance.is_none()
        {
            return;
        }
        match self.buffered_deadline_response_header_provenance.as_mut() {
            // A rejection generated after the buffered-response path already ran
            // trusted `after_proxy` hooks — for example a later hook exhausting
            // the RPC deadline, which converts into a fresh
            // `grpc_deadline_exceeded_plugin_result()` — must not throw away the
            // gateway decorations those completed hooks recorded. Fold the new
            // rejection headers into the existing gateway-owned set instead of
            // restarting provenance from the rejection headers alone.
            Some(state) => Arc::make_mut(state).adopt_gateway_rejection(response_headers),
            None => {
                self.buffered_deadline_response_header_provenance = Some(Arc::new(
                    BufferedDeadlineResponseHeaderProvenance::gateway_rejection(response_headers),
                ));
            }
        }
    }

    /// Record the header result of one completed trusted gateway phase.
    pub(crate) fn record_deadline_response_header_mutations(
        &mut self,
        response_headers: &HashMap<String, String>,
    ) {
        if let Some(state) = self.buffered_deadline_response_header_provenance.as_mut() {
            Arc::make_mut(state).record_gateway_mutations(|_| false, response_headers);
        }
    }

    pub(crate) fn record_deadline_response_header_plugin(
        &mut self,
        plugin: &dyn Plugin,
        response_headers: &HashMap<String, String>,
    ) {
        if self.buffered_deadline_response_header_provenance.is_none() {
            return;
        }
        // Owned names are BORROWED from the response map and matched
        // case-insensitively against the canonical (lowercase) snapshot, rather
        // than being lowercased into fresh `String`s. Most plugins own nothing,
        // so the common case is an empty collect with no per-name allocation at
        // all; a declaring plugin allocates one small `Vec<&str>` instead of one
        // `String` per response header. Same matching helper as
        // `record_deadline_owned_response_headers`, so the two cannot diverge.
        let plugin_owned_headers = response_headers
            .keys()
            .filter(|name| plugin.owns_deadline_response_header(self, name))
            .map(String::as_str)
            .collect::<Vec<_>>();
        if let Some(state) = self.buffered_deadline_response_header_provenance.as_mut() {
            Arc::make_mut(state).record_gateway_mutations(
                |name| header_name_is_declared(&plugin_owned_headers, name),
                response_headers,
            );
        }
    }

    /// Whether backend/gateway terminal-replacement provenance is being tracked
    /// for this request. Trusted response hooks whose owned-name set must be
    /// COMPUTED (e.g. `response_transformer` accumulating fired `update` /
    /// `rename` / `add` keys) consult this first so that work is skipped
    /// entirely on the common path with neither an absolute RPC deadline nor a
    /// configured body policy that may reject. Hooks that
    /// own a fixed name can call
    /// [`Self::record_deadline_owned_response_headers`] with a borrowed static
    /// slice unconditionally — it allocates nothing and returns immediately
    /// when provenance is absent.
    pub(crate) fn has_buffered_deadline_response_header_provenance(&self) -> bool {
        self.buffered_deadline_response_header_provenance.is_some()
    }

    /// Record response-header keys a completed trusted hook authoritatively
    /// wrote even when the value matches what the backend already supplied
    /// (e.g. a `response_transformer` `update` rule or route override). Mutation
    /// tracking alone drops such a write, so a backend that pre-populates the
    /// identical key/value could otherwise suppress the gateway decoration on a
    /// terminal deadline rebuild. Declaring the keys owned keeps them in
    /// `gateway_headers`.
    ///
    /// # Ownership means REPLACEMENT
    ///
    /// Declaring a name here asserts that the hook wrote the field's WHOLE
    /// value, so nothing backend-authored remains underneath it and the
    /// field's backend baseline is retired. A hook that only APPENDS onto a
    /// value the backend may also have supplied must NOT be declared here — it
    /// records through [`Self::record_deadline_response_header_mutations`] and
    /// stays on the occurrence-partition branch (sticky-affinity cookie
    /// injection), or, when it appends a known configured element set that an
    /// exact backend spoof could hide, through
    /// [`Self::record_deadline_authored_response_header_elements`].
    ///
    /// Names are matched case-insensitively against the canonical (lowercase)
    /// snapshot rather than being lowercased into a fresh `Vec<String>`, so
    /// callers can pass borrowed static names (`&["set-cookie"]`) and pay no
    /// per-request allocation for provenance bookkeeping, whether or not a
    /// deadline is being tracked.
    pub(crate) fn record_deadline_owned_response_headers(
        &mut self,
        owned_header_names: &[&str],
        response_headers: &HashMap<String, String>,
    ) {
        if let Some(state) = self.buffered_deadline_response_header_provenance.as_mut() {
            Arc::make_mut(state).record_gateway_mutations(
                |name| header_name_is_declared(owned_header_names, name),
                response_headers,
            );
        }
    }

    /// Record a completed trusted hook that APPENDED a known, gateway-configured
    /// element set onto a list-valued response header the backend may also have
    /// supplied.
    ///
    /// Whole-field ownership ([`Self::record_deadline_owned_response_headers`])
    /// is wrong for such a hook — it would credit the backend-only elements
    /// sharing the field onto the synthesized deadline response. Plain mutation
    /// tracking is also insufficient — a backend that pre-populates the
    /// identical combined list hides the write entirely, so the deadline rebuild
    /// silently drops the operator-configured elements. This retires one backend
    /// baseline occurrence per authored element and then re-partitions the field
    /// even when its live value is unchanged, so the ordinary occurrence
    /// partition credits exactly the gateway's contribution and no backend-only
    /// element ever crosses over. See
    /// [`BufferedDeadlineResponseHeaderProvenance::retire_backend_authored_elements`].
    ///
    /// `name` must already be canonical (lowercase). Like the sibling recorders
    /// this returns immediately when no terminal-replacement provenance is
    /// being tracked, and it borrows the authored elements rather than cloning
    /// them.
    pub(crate) fn record_deadline_authored_response_header_elements(
        &mut self,
        name: &str,
        authored_elements: &[&str],
        response_headers: &HashMap<String, String>,
    ) {
        if let Some(state) = self.buffered_deadline_response_header_provenance.as_mut() {
            let state = Arc::make_mut(state);
            state.retire_backend_authored_elements(name, authored_elements);
            // Re-partition this field unconditionally: the exact-spoof case this
            // recorder exists for leaves the live value byte-identical to the
            // last observation, so the plain net-diff short-circuit would skip
            // the field and the baseline just retired would never be consulted.
            state.record_gateway_mutations_with_repartition(
                |_| false,
                |candidate| candidate == name,
                response_headers,
            );
        }
    }

    /// Rebuild a terminal deadline header map from provenance-known gateway
    /// output plus the narrow `Vary: Origin` compatibility contract.
    pub(crate) fn retain_deadline_response_gateway_headers(
        &mut self,
        response_headers: &mut HashMap<String, String>,
    ) {
        if let Some(state) = self.buffered_deadline_response_header_provenance.as_mut() {
            Arc::make_mut(state).retain_gateway_output(response_headers);
            return;
        }
        let preserve_origin_vary = response_headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("vary")
                && value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("origin"))
        });
        response_headers.clear();
        if preserve_origin_vary {
            response_headers.insert("vary".to_string(), "Origin".to_string());
        }
    }

    pub(crate) fn sync_deadline_response_terminal_headers(
        &mut self,
        response_headers: &HashMap<String, String>,
    ) {
        if let Some(state) = self.buffered_deadline_response_header_provenance.as_mut() {
            Arc::make_mut(state).sync_terminal_headers(response_headers);
        }
    }

    /// Stage the bounded plaintext view of the backend-visible request body.
    ///
    /// Called only by [`crate::proxy::run_final_request_body_hooks_with_provenance`]
    /// after the shared request representation gate proved the complete ordered
    /// `Content-Encoding` chain decodes (`GHSA-3973-47g5-4mcx`).
    ///
    /// `plaintext` arrives already carrying its aggregate request-decode charge
    /// (the gate publishes it through
    /// [`crate::proxy::response_buffer_budget::charged_bytes`]), so staging it
    /// here is a move of an owned charge and never a second acquisition.
    pub(crate) fn stage_governed_request_body_plaintext(&mut self, plaintext: bytes::Bytes) {
        self.governed_request_body_plaintext = Some(plaintext);
    }

    /// Drop any staged plaintext view, returning its budget charge.
    ///
    /// The gate calls this at the start of every final-request-body hook run so
    /// a view decoded for one `(headers, body)` pair can never be read against a
    /// different one — a retry, a deferred pass, or a second finalization. The
    /// release is the drop itself: whatever the previous run reserved goes back
    /// to the aggregate budget here, and again wherever the last surviving
    /// handle to those bytes falls out of scope.
    pub(crate) fn clear_governed_request_body_plaintext(&mut self) {
        self.governed_request_body_plaintext = None;
    }

    /// The representation a final request-body policy must inspect.
    ///
    /// Returns the gate's decoded plaintext when the backend-visible bytes carry
    /// a content coding, and `body` itself otherwise. A claiming plugin MUST read
    /// through this rather than scanning `body` directly: scanning the encoded
    /// octets finds no signature and parses no schema, which is exactly the
    /// silent bypass `GHSA-3973-47g5-4mcx` describes.
    ///
    /// This never fails open. The gate rejects the request outright when a
    /// claimed representation could not be decoded, so reaching a hook at all
    /// means one of the two arms below is genuinely the plaintext.
    pub fn inspectable_final_request_body<'a>(&'a self, body: &'a [u8]) -> &'a [u8] {
        match self.governed_request_body_plaintext.as_deref() {
            Some(plaintext) => plaintext,
            None => body,
        }
    }

    /// An OWNED handle on the staged plaintext, or `None` when the finalized
    /// bytes are already the plaintext.
    ///
    /// This exists so a claiming hook whose later work needs `&mut ctx` does not
    /// have to copy the decoded document out to escape the borrow. A `Bytes`
    /// clone is `O(1)` and shares the one charged allocation, whereas the
    /// `to_vec()` it replaces produced a second, UNCHARGED copy of an
    /// attacker-amplified body for every claiming plugin in the chain.
    pub fn inspectable_final_request_body_owned(&self) -> Option<bytes::Bytes> {
        self.governed_request_body_plaintext.clone()
    }

    /// Whether the final request-body representation was decoded from a content
    /// coding rather than received as plaintext.
    ///
    /// Claiming plugins now take the owned handle above (which answers the
    /// same question by returning `None`), so the only remaining callers are
    /// external tests (through `_test_support`).
    pub fn final_request_body_was_decoded(&self) -> bool {
        self.governed_request_body_plaintext.is_some()
    }

    /// Route-scoped request-body ceiling as a `usize` for folding with the
    /// global `usize` knobs. Saturates rather than wrapping or panicking on a
    /// 32-bit target, where a ceiling above `usize::MAX` cannot be represented
    /// and is unreachable anyway (the process could not buffer that much).
    pub fn route_request_body_limit(&self) -> Option<usize> {
        self.route_request_body_limit_bytes
            .map(|limit| usize::try_from(limit).unwrap_or(usize::MAX))
    }

    /// Route-scoped response-body ceiling as a `usize`. Saturates like
    /// [`Self::route_request_body_limit`].
    pub fn route_response_body_limit(&self) -> Option<usize> {
        self.route_response_body_limit_bytes
            .map(|limit| usize::try_from(limit).unwrap_or(usize::MAX))
    }

    /// Effective response-body ceiling for this request: the strictest of the
    /// operator's global `FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES` and any active
    /// route ceiling, with `0` meaning unlimited.
    ///
    /// An unlimited global does not disable an active route ceiling, so a
    /// decoding or expanding transform is bounded by the route policy the
    /// client was admitted under (`GHSA-xrfj-852f-645j`).
    pub fn effective_max_response_body_size_bytes(&self) -> usize {
        crate::proxy::effective_request_body_limit(
            self.max_response_body_size_bytes,
            self.route_response_body_limit(),
        )
    }

    /// The finite ceiling any RETAINED representation of this response must fit,
    /// with `0 = unlimited` folded to the fail-closed fallback.
    ///
    /// This is the bound a response-body producer must construct inside: it is
    /// exactly the size of the retained-response transform window the phase
    /// reserved before invoking it, so an output built through a sink of this
    /// size can never overrun the blocks the gateway already holds for it
    /// (GHSA-pwcm-6rh8-f2gh).
    pub fn retained_response_body_ceiling(&self) -> usize {
        crate::proxy::response_buffer_budget::buffered_response_body_ceiling(
            self.effective_max_response_body_size_bytes(),
        )
    }

    /// Build the lightweight compatibility context used by final request-body
    /// hooks when the active plugin needs request metadata after body
    /// transforms. The compressor's private staged representation and incoming
    /// classification path are moved into this context so the authoritative
    /// wire transform can consume them without recomputing or retaining a
    /// prompt-sized copy on the real context. Only `metadata` and selected
    /// policy state are copied back by the proxy caller. It carries the shared
    /// raw-header view, query state, and transport-owned empty-body proof needed
    /// by replay partitioning, but deliberately skips prebuffered body bytes and
    /// mirror receivers.
    pub(crate) fn clone_for_final_request_body_hooks(&mut self) -> Self {
        // The clone is marked materialized, so it must carry the real map.
        self.end_request_header_passthrough();
        Self {
            client_ip: self.client_ip.clone(),
            direct_client_ip: self.direct_client_ip.clone(),
            forwarding_peer_trusted: self.forwarding_peer_trusted,
            canonical_client_ip: self.canonical_client_ip.clone(),
            method: self.method.clone(),
            path: self.path.clone(),
            raw_path: self.raw_path.clone(),
            hmac_wire_method: self.hmac_wire_method.clone(),
            hmac_wire_request_target: self.hmac_wire_request_target.clone(),
            request_authority: self.request_authority.clone(),
            outbound_proxy_hops: self.outbound_proxy_hops,
            request_is_secure: self.request_is_secure,
            frontend_listen_port: self.frontend_listen_port,
            frontend_sni_hostname: self.frontend_sni_hostname.clone(),
            lb_generation: self.lb_generation,
            config_generation: self.config_generation,
            proxy_lifecycle_generation: self.proxy_lifecycle_generation,
            // Carried, not dropped: the final-request-body stage is where
            // `ai_semantic_cache` derives its replay partition, and that
            // partition binds the pristine inbound credential view (to keep a
            // caller whose credential an earlier plugin consumed classified as
            // authenticated) plus the effective backend-visible query. Both are
            // cheap here — the header map is shared through an `Arc` and the
            // query strings are short.
            raw_headers: self.raw_headers.clone(),
            headers: self.headers.clone(),
            headers_materialized: true,
            request_header_passthrough: None,
            raw_query_string: self.raw_query_string.clone(),
            // Never carried (see `QueryCredentialScans`); reads here rescan
            // the carried raw query.
            query_credential_scans: None,
            outbound_query_string: self.outbound_query_string.clone(),
            replay_request_body_empty_proven: self.replay_request_body_empty_proven,
            h3_wire_request_content_length: self.h3_wire_request_content_length,
            // Carry the materialization state with the query strings. Leaving
            // the flag `false` next to a published outbound query would let a
            // later materialization pass resurrect the *pre-transform* raw
            // query into `query_params`, which `publish_transformed_query`
            // exists to prevent.
            query_params_materialized: self.query_params_materialized,
            query_params: self.query_params.clone(),
            matched_proxy: self.matched_proxy.clone(),
            matched_path_strip_len: self.matched_path_strip_len,
            identified_consumer: self.identified_consumer.clone(),
            authenticated_identity: self.authenticated_identity.clone(),
            authenticated_identity_header: self.authenticated_identity_header.clone(),
            authenticated_identity_realm: self.authenticated_identity_realm,
            backend_geo_country: self.backend_geo_country,
            auth_method: self.auth_method,
            credential_deadline_at: self.credential_deadline_at,
            authorization_termination: self.authorization_termination,
            // Same request, same latch: a cloned context must not be able to
            // record a second termination for the stream it describes.
            authorization_termination_latch: self.authorization_termination_latch.clone(),
            authorization_connection_closer: self.authorization_connection_closer.clone(),
            websocket_shutdown_rx: self.websocket_shutdown_rx.clone(),
            client_trust_session: self.client_trust_session.clone(),
            soap_ws_security_authenticated_body_digest: self
                .soap_ws_security_authenticated_body_digest,
            // Carried so a hook run that splits no trailer frame keeps an
            // already-staged block, and adopted back afterwards.
            grpc_web_request_trailers: self.grpc_web_request_trailers.clone(),
            timestamp_received: self.timestamp_received,
            grpc_deadline_initialized: self.grpc_deadline_initialized,
            grpc_deadline_had_valid_client_timeout: self.grpc_deadline_had_valid_client_timeout,
            request_body_integrity_retirement: self.request_body_integrity_retirement,
            grpc_deadline_received_at: self.grpc_deadline_received_at,
            grpc_deadline_budget_ms: self.grpc_deadline_budget_ms,
            grpc_deadline_policy_budget_ms: self.grpc_deadline_policy_budget_ms,
            grpc_deadline_ceiling_ms: self.grpc_deadline_ceiling_ms,
            grpc_deadline_headroom_ms: self.grpc_deadline_headroom_ms,
            grpc_deadline_at: self.grpc_deadline_at,
            pending_h3_terminal_rejection_phase: None,
            route_request_deadline_at: self.route_request_deadline_at,
            route_attempt_timeout: self.route_attempt_timeout,
            grpc_route_attempt_timeout: self.grpc_route_attempt_timeout,
            grpc_route_attempt_deadline_at: self.grpc_route_attempt_deadline_at,
            mesh_attempt: self.mesh_attempt.clone(),
            grpc_deadline_header_is_remaining: self.grpc_deadline_header_is_remaining,
            gateway_deadline_response_selected: self.gateway_deadline_response_selected,
            charged_backend_deadline_terminal: self.charged_backend_deadline_terminal,
            route_request_timeout_phase: self.route_request_timeout_phase,
            backend_dispatch_state: self.backend_dispatch_state,
            last_backend_dispatch_error_class: self.last_backend_dispatch_error_class,
            diagnostic_slot: self.diagnostic_slot.clone(),
            backend_attempt_trace: self.backend_attempt_trace.clone(),
            gateway_trace_owner: self.gateway_trace_owner,
            gateway_capacity_response_selected: self.gateway_capacity_response_selected,
            gateway_representation_response_selected: self.gateway_representation_response_selected,
            final_body_policy_terminal_replacement: self.final_body_policy_terminal_replacement,
            // Final request-body hooks cannot produce a response-body capacity
            // refusal. Keep the live response path's one-shot signal on the
            // original context instead of duplicating it into this compatibility
            // clone, where it could be consumed or copied back spuriously.
            buffered_response_capacity_refusal_pending: false,
            response_transform_size_refusal_pending: None,
            response_transform_size_refusal_selected: self.response_transform_size_refusal_selected,
            response_cache_hit: self.response_cache_hit,
            origin_http_response_status: self.origin_http_response_status,
            origin_response_is_grpc: self.origin_response_is_grpc,
            request_wire_transport: self.request_wire_transport,
            request_is_grpc_web: self.request_is_grpc_web,
            request_is_grpc_web_text: self.request_is_grpc_web_text,
            // Carried, not dropped: the memoized trigger decisions ARE the
            // authority for whether an instance runs. Re-deriving them on this
            // clone would let a `before_proxy` header/path/query rewrite flip a
            // decision between the request hooks and the final-body hooks, which
            // is exactly the asymmetric-skip class the memo exists to prevent.
            plugin_trigger_decisions: self.plugin_trigger_decisions.clone(),
            // Omit `request_body` (the full buffered prompt): no
            // `on_final_request_body` hook reads it from the context — they all
            // take the body as a `&[u8]` parameter — so copying it here would burn
            // memory bandwidth on every buffered request for nothing. The handler
            // carries the original `request_body` across the metadata swap when it
            // writes the hook context back.
            metadata: clone_metadata_without_request_body(&self.metadata),
            ai_usage_export: self.ai_usage_export.clone(),
            ai_usage_export_token_prefix: self.ai_usage_export_token_prefix.clone(),
            ai_usage_export_cost_prefix: self.ai_usage_export_cost_prefix.clone(),
            // Final request-body hooks cannot observe or mutate the real CORS
            // aggregate. CORS has no body hook, and only metadata is copied
            // back from this compatibility context.
            cors_state: cors::CorsRequestState::default(),
            request_headers_to_redact: self.request_headers_to_redact.clone(),
            request_trailer_strip_headers: self.request_trailer_strip_headers.clone(),
            real_ip_header_policy: self.real_ip_header_policy.clone(),
            route_owned_request_assertion_headers: self
                .route_owned_request_assertion_headers
                .clone(),
            // Per-plugin working state. The split into `PluginRequestState`
            // did not change any family's lifecycle here: most are CLONED, the
            // claim-header staging and the `response_caching` header delta stay
            // on the live donor, and the potentially body-sized compressor
            // stage is TRANSFERRED.
            plugin_state: self.plugin_state.as_deref_mut().map(|state| {
                // Take the transferred stage BEFORE cloning so the clone never
                // duplicates a body-sized map only to overwrite it.
                //
                // Transfer rather than clone the potentially body-sized
                // compressor stage. The final wire hook consumes it from this
                // compatibility context, while the live context no longer
                // retains a second copy.
                let ai_prompt_compressor_staged =
                    std::mem::take(&mut state.ai_prompt_compressor_staged);
                let mut hook_state = state.clone();
                hook_state.ai_prompt_compressor_staged = ai_prompt_compressor_staged;
                // Claim-header staging stays on the real request context. Final
                // body hooks never consume it, and copying raw claim values into a
                // compatibility clone would extend their lifetime unnecessarily.
                hook_state.pending_claim_headers = HashMap::new();
                hook_state.sanitized_claim_header_destinations = HashSet::new();
                // Same for the `mesh_authz` ext-authz allow-header staging: it
                // is consumed only by `before_proxy` / `after_proxy` on the
                // live context, and may carry a provider-minted credential.
                hook_state.mesh_ext_authz_upstream_headers = HashMap::new();
                hook_state.mesh_ext_authz_downstream_headers = HashMap::new();
                // Response caching has no final request-body hook. Its private
                // backend-header delta remains on the live donor context for the
                // eventual response store rather than extending raw values into
                // this short-lived compatibility clone.
                hook_state.response_cache_request_header_deltas = HashMap::new();
                Box::new(hook_state)
            }),
            buffered_initial_response_header_policy_state: None,
            buffered_deadline_response_header_provenance: None,
            request_http_flavor: self.request_http_flavor,
            h3_response_upstream_is_fallback: self.h3_response_upstream_is_fallback,
            original_accept_encoding: self.original_accept_encoding.clone(),
            websocket_response_boundary: self.websocket_response_boundary,
            prometheus_metrics_observed: self.prometheus_metrics_observed,
            json_scan_memo: self.json_scan_memo.clone(),
            // Deliberately NOT carried: the shared request representation gate
            // stages this view from the exact `(headers, body)` pair the final
            // hooks are about to receive, at the start of every hook run. Copying
            // an older decode in would risk handing a hook plaintext that does
            // not describe the bytes it was given.
            governed_request_body_plaintext: None,
            finalized_response_replay: self.finalized_response_replay,
            head_replay_length_unknown: self.head_replay_length_unknown,
            semantic_cache_response_replay: self.semantic_cache_response_replay,
            response_policy_stamp: self.response_policy_stamp.clone(),
            response_presentation_policy_digest: self.response_presentation_policy_digest,
            serverless_terminate_response: self.serverless_terminate_response,
            origin_rejection: self.origin_rejection.clone(),
            client_upload_released: self.client_upload_released.clone(),
            gateway_response_replacement: self.gateway_response_replacement.clone(),
            reauthentication_challenge: self.reauthentication_challenge,
            serverless_grpc_terminate_frame: self.serverless_grpc_terminate_frame.clone(),
            serverless_owned_dedup_publication: self.serverless_owned_dedup_publication,
            ai_prompt_compressor_classification_path: std::mem::take(
                &mut self.ai_prompt_compressor_classification_path,
            ),
            ai_prompt_compressor_wire_stats_started: std::mem::take(
                &mut self.ai_prompt_compressor_wire_stats_started,
            ),
            ai_prompt_compressor_marker_reject_status: std::mem::take(
                &mut self.ai_prompt_compressor_marker_reject_status,
            ),
            // Transferred like the compressor's staged rejection: the body
            // transform and the final hook that consumes it run on this clone.
            request_transformer_ambiguous_body_refusal: std::mem::take(
                &mut self.request_transformer_ambiguous_body_refusal,
            ),
            // Response-side state; the response lifecycle runs on the live
            // context, never on this request-body clone.
            response_transformer_ambiguous_body_refusal: self
                .response_transformer_ambiguous_body_refusal,
            gateway_response_compression_algorithm: self.gateway_response_compression_algorithm,
            compression_request_decode_owner: self.compression_request_decode_owner,
            compression_response_encode_owner: self.compression_response_encode_owner,
            compression_response_admission_owner: self.compression_response_admission_owner,
            compression_response_admission_declined: self.compression_response_admission_declined,
            // The response decision happens on the real context, after this
            // request-side clone is discarded; carrying the tally keeps the two
            // views consistent without giving the clone a second vote.
            compression_response_decisions_pending: self.compression_response_decisions_pending,
            // The reserved response-buffer permit stays on the donor (live)
            // context: this compatibility clone runs only the request-body hooks,
            // never the response-body transform that consumes the permit. Moving
            // it here would drop the slot when this short-lived clone is dropped
            // (only `metadata`/WAF/AI state is copied back), releasing admission
            // while the live context still owns the response encode.
            compression_response_buffer_permit: HeldResponseBufferPermit::default(),
            compression_staged_request_plaintext: std::mem::take(
                &mut self.compression_staged_request_plaintext,
            ),
            compression_staged_decode_charge: std::mem::take(
                &mut self.compression_staged_decode_charge,
            ),
            compression_response_encode_aborted: std::mem::take(
                &mut self.compression_response_encode_aborted,
            ),
            response_stream_id: self.response_stream_id,
            response_stream_completion: self.response_stream_completion.clone(),
            // The card-rewrite lifecycle stays on the live context: this
            // compatibility clone runs only request-body hooks and never
            // reports a rewrite outcome, so carrying a `Staged` marker into it
            // would strand the fail-closed decision on a context nobody reads.
            a2a_gateway_claim: self.a2a_gateway_claim.as_ref().map(|claim| {
                Box::new(A2aGatewayClaim {
                    card_rewrite: None,
                    ..(**claim).clone()
                })
            }),
            mcp_response_resource_binding: self.mcp_response_resource_binding.clone(),
            mcp_trusted_tool_name_rewrite: self.mcp_trusted_tool_name_rewrite.clone(),
            mcp_admission: self.mcp_admission.clone(),
            mcp_owner_instance: self.mcp_owner_instance,
            mcp_request_json_rpc_id: self.mcp_request_json_rpc_id.clone(),
            mcp_validate_tool_result: self.mcp_validate_tool_result.clone(),
            mcp_batch_forbids_upstream: self.mcp_batch_forbids_upstream,
            // A hook-context copy is never a transport, so it has no business
            // holding the listener lease at all. The real request context keeps
            // it and is the only place the response builders read it from.
            mcp_aggregate_sse: None,
            // Likewise for the request-stream lease: this short-lived copy is
            // discarded after the request-body hooks, and only `metadata`/WAF/AI
            // state is copied back. Holding a lease here would terminalize the
            // live request's identity when the copy dropped.
            mcp_sse_stream: None,
            mcp_sse_publication: None,
            mcp_bridge: self.mcp_bridge.clone(),
            backend_method_override: self.backend_method_override,
            normalized_response_status: None,
            waf_metadata_initialized: self.waf_metadata_initialized,
            mesh_request_auth_audiences: self.mesh_request_auth_audiences.clone(),
            mesh_request_auth_claims: self.mesh_request_auth_claims.clone(),
            tls_client_cert_der: self.tls_client_cert_der.clone(),
            tls_client_cert_chain_der: self.tls_client_cert_chain_der.clone(),
            mtls_auth_connection_cache: self.mtls_auth_connection_cache.clone(),
            peer_spiffe_extraction_cache: self.peer_spiffe_extraction_cache.clone(),
            peer_spiffe_id: self.peer_spiffe_id.clone(),
            peer_spiffe_certificate_principal: self.peer_spiffe_certificate_principal,
            plugin_http_call_ns: Arc::clone(&self.plugin_http_call_ns),
            reject_hook_execution_ns: Arc::clone(&self.reject_hook_execution_ns),
            proven_client_upload_abort: self.proven_client_upload_abort.clone(),
            // Watch receivers are clone-safe. Preserve them so the detached
            // gRPC-deadline logging path (which intentionally clones the
            // context before spawning cleanup) still emits every dispatched
            // mirror result.
            mirror_result_rxs: self.mirror_result_rxs.clone(),
            // Mirror admission leases are owned by the live request context.
            // Copying them here would double-release a permit / byte
            // reservation when the clone is dropped.
            request_mirror_admissions: request_mirror::RequestMirrorAdmissions::default(),
            hmac_prebuffer_state: hmac_auth::HmacPrebufferState::default(),
            request_body_bytes: None,
            request_body_sha256: None,
            request_body_sha512: None,
            max_response_body_size_bytes: self.max_response_body_size_bytes,
            inbound_request_body_may_follow: self.inbound_request_body_may_follow,
            // Route ceilings are request-scoped policy, not per-phase state:
            // the final-body hooks must hold the same bound the streaming and
            // buffering paths were admitted under, so a post-transform check
            // cannot silently fall back to the global allowance.
            route_request_body_limit_bytes: self.route_request_body_limit_bytes,
            route_response_body_limit_bytes: self.route_response_body_limit_bytes,
            route_may_rewrite_response_stream: self.route_may_rewrite_response_stream,
            bytes_sent_observed: Arc::clone(&self.bytes_sent_observed),
            grpc_request_messages_observed: Arc::clone(&self.grpc_request_messages_observed),
            grpc_response_messages_observed: Arc::clone(&self.grpc_response_messages_observed),
            is_early_data: self.is_early_data,
            peer_connection: self.peer_connection.clone(),
            mesh_route_dispatch_reject_unmatched: self.mesh_route_dispatch_reject_unmatched,
            mesh_route_dispatch_matched: self.mesh_route_dispatch_matched,
            route_override_upstream_id: self.route_override_upstream_id.clone(),
            route_override_backend_host: self.route_override_backend_host.clone(),
            route_override_backend_scheme: self.route_override_backend_scheme,
            route_override_backend_port: self.route_override_backend_port,
            route_override_resolved_tls: self.route_override_resolved_tls.clone(),
            route_override_backend_read_timeout_ms: self.route_override_backend_read_timeout_ms,
            route_override_request_timeout_ms: self.route_override_request_timeout_ms,
            route_override_attempt_timeout_ms: self.route_override_attempt_timeout_ms,
            route_override_backend_connect_timeout_ms: self
                .route_override_backend_connect_timeout_ms,
            route_override_retry: self.route_override_retry.clone(),
            route_override_request_transform: self.route_override_request_transform.clone(),
            route_override_response_transform: self.route_override_response_transform.clone(),
            route_override_response_transform_published: self
                .route_override_response_transform_published,
            route_override_path: self.route_override_path.clone(),
            path_before_route_rewrite: self.path_before_route_rewrite.clone(),
            authorized_backend_path: self.authorized_backend_path.clone(),
            route_override_path_is_absolute: self.route_override_path_is_absolute,
            route_override_authority: self.route_override_authority.clone(),
            route_override_dns_policy: self.route_override_dns_policy,
            // Carried, not dropped: `on_final_request_body` runs on this
            // compatibility context and is where the provider claim's
            // model/destination/TLS/DNS/query witness is verified and where
            // instance ownership is decided (`GHSA-xhp5-hqj8-3mwg`). The
            // request-body transform hooks run on this SAME clone, so the
            // claim's Anthropic-translation witness is recorded and read here
            // without ever depending on a metadata write-back. A dropped claim
            // would silently skip the whole revalidation.
            ai_stream_router_claim: self.ai_stream_router_claim.clone(),
            node_waypoint_pod_uid: self.node_waypoint_pod_uid,
            node_waypoint_policy_scope: self.node_waypoint_policy_scope.clone(),
            service_waypoint_l7: self.service_waypoint_l7.clone(),
            mesh_asserted_source_principal: self.mesh_asserted_source_principal.clone(),
            node_waypoint_route_branch_authz: self.node_waypoint_route_branch_authz.clone(),
            mesh_direction: self.mesh_direction,
            orig_dst: self.orig_dst,
            destination_ip: self.destination_ip,
            mesh_outbound_destination_authz_port: self.mesh_outbound_destination_authz_port,
            mesh_inbound_listener_authz_port: self.mesh_inbound_listener_authz_port,
            mesh_inbound_terminator_ip: self.mesh_inbound_terminator_ip,
            hbone_connect_relay: self.hbone_connect_relay,
            // The finalized-request-egress phase always runs against the REAL
            // request context (mirror admission leases, mirror result
            // receivers, and serverless terminate provenance all live there and
            // are deliberately not copied back from this compatibility clone).
            // Carrying the flag keeps a hook that reads it on this clone
            // consistent with the live request.
            finalized_request_egress_dispatched: self.finalized_request_egress_dispatched,
            // A compatibility clone never logs the request's terminal record.
            terminal_record: TerminalRecordLatch::default(),
            mesh_labels: self.mesh_labels.clone(),
            mesh_label_projection_deferred: self.mesh_label_projection_deferred,
        }
    }

    /// Pin (once) and return this request's response-side policy stamp.
    ///
    /// One ArcSwap load on first call, then a memoized opaque identity. Callers
    /// pin as early as possible on the request path so the pinned value covers
    /// every gate read the response pipeline will later perform.
    pub(crate) fn pin_response_policy_stamp(&mut self) -> &GatePolicyStamp {
        self.response_policy_stamp
            .get_or_insert_with(response_transformer::runtime_overlay::policy_stamp)
    }

    /// Whether no response-side gate publication happened since this request
    /// pinned its stamp.
    ///
    /// A `false` result means some gate read during this request may have used
    /// a different policy than the pinned stamp describes, so any
    /// representation produced by this request has unprovable provenance and
    /// must not be persisted for later replay.
    pub(crate) fn response_policy_stamp_stable(&mut self) -> bool {
        let current = response_transformer::runtime_overlay::policy_stamp();
        self.pin_response_policy_stamp() == &current
    }

    /// Record the effective static response-presentation policy digest for this
    /// request, taken from its plugin-cache view.
    ///
    /// Called once per request on the protocol entry paths, before any plugin
    /// runs, so it always describes the same cache generation whose instances
    /// will shape the response.
    pub(crate) fn set_response_presentation_policy_digest(&mut self, digest: Option<[u8; 32]>) {
        self.response_presentation_policy_digest = digest;
    }

    /// Complete replay provenance for this request's response-side presentation
    /// policy: the pinned RTDS gate content plus the effective static rules.
    ///
    /// See `ResponsePolicyProvenance` for what each half proves and why both
    /// are required.
    pub(crate) fn response_policy_provenance(&mut self) -> ResponsePolicyProvenance {
        let gate = self.pin_response_policy_stamp().fingerprint();
        ResponsePolicyProvenance {
            gate,
            presentation: self.response_presentation_policy_digest,
        }
    }

    pub(crate) fn ensure_waf_metadata_initialized(&mut self) {
        if self.waf_metadata_initialized {
            return;
        }
        self.metadata.retain(|key, _| !key.starts_with("waf."));
        if let Some(state) = self.plugin_state_opt_mut() {
            state.waf_owned_metadata.clear();
        }
        self.waf_metadata_initialized = true;
    }

    pub(crate) fn set_request_headers_to_redact(&mut self, headers: Arc<Vec<String>>) {
        if !headers.is_empty() {
            self.request_headers_to_redact = Some(headers);
        }
    }

    /// Header names configured as reusable credential locations for this route.
    ///
    /// The list is built once with the plugin cache and is already
    /// case-insensitively deduplicated. Replay partitioning uses it in addition
    /// to the conservative built-in credential-name set so custom JWT/JWKS,
    /// OAuth, and API-key headers cannot disappear from the authorization
    /// context after an authentication plugin strips them.
    pub(crate) fn request_headers_requiring_redaction(&self) -> &[String] {
        self.request_headers_to_redact
            .as_deref()
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Install the route's request-trailer strip list (credential locations
    /// plus owned gateway-assertion headers) and the route's owned
    /// gateway-assertion headers, from the plugin cache view.
    pub(crate) fn set_request_trailer_strip_headers(
        &mut self,
        headers: Arc<Vec<String>>,
        owned_assertion_headers: Arc<Vec<String>>,
    ) {
        if !owned_assertion_headers.is_empty() {
            self.route_owned_request_assertion_headers = Some(owned_assertion_headers);
        }
        if !headers.is_empty() {
            self.request_trailer_strip_headers = Some(headers);
        }
    }

    /// Whether a plugin on the matched route owns any gateway-assertion
    /// request header (`Plugin::owned_request_assertion_header_names`).
    pub(crate) fn route_owns_request_assertion_headers(&self) -> bool {
        self.route_owned_request_assertion_headers.is_some()
    }

    /// Every gateway-assertion request header a plugin on the matched route
    /// owns, or `None` when it owns none.
    pub(crate) fn route_owned_request_assertion_headers(&self) -> Option<&[String]> {
        self.route_owned_request_assertion_headers
            .as_deref()
            .map(Vec::as_slice)
    }

    /// Replace the current authorized state of the gateway-asserted header a
    /// backend reads as `name`: `Some(value)` for an install under the
    /// header-map key `name`, `None` for a clear. The final gateway-assertion
    /// pass (`proxy::enforce_route_owned_request_assertions`) and the
    /// trigger-skip sanitizers keep, per backend-equivalence class, only the
    /// one entry `name: value` of the current install.
    ///
    /// Gated by its callers: only an admitted owner's own decision reaches it
    /// (a claim install, an OPA allow, a forwarded SPIFFE identity), so a route
    /// that owns no asserted header (and the plugin-free request path) never
    /// materializes per-plugin state here.
    fn set_request_assertion_state(&mut self, name: &str, value: Option<&str>) {
        let folded = name.to_ascii_lowercase().replace('_', "-");
        let value = value.map(|value| (name.to_string(), value.to_string()));
        let state = &mut self.plugin_state_mut().request_assertion_state;
        match state.iter_mut().find(|(owned, _)| *owned == folded) {
            Some((_, current)) => *current = value,
            None => state.push((folded, value)),
        }
    }

    /// An admitted owner installed `name: value` for this request; it replaces
    /// any earlier decision for that destination.
    pub(crate) fn record_installed_request_assertion(&mut self, name: &str, value: &str) {
        self.set_request_assertion_state(name, Some(value));
    }

    /// An admitted owner cleared `name` for this request (it sanitized the
    /// destination and installed nothing); any earlier owner's value is
    /// retired, so nothing can bring it back.
    pub(crate) fn record_cleared_request_assertion(&mut self, name: &str) {
        self.set_request_assertion_state(name, None);
    }

    /// Record the configured `FERRUM_REAL_IP_HEADER` name (already lowercase)
    /// so late request-trailer boundaries strip it on every protocol path, and
    /// immediately scrub any non-exact backend-equivalent aliases (such as
    /// underscore spellings) from raw/materialized headers so an alias-only
    /// request cannot slip past ingress or passthrough (issue #7547).
    pub fn set_configured_real_ip_header(&mut self, name: &str) {
        self.remove_raw_header_backend_equivalent_aliases(name);
        self.real_ip_header_policy
            .get_or_insert_with(Box::default)
            .configured = Some(name.to_ascii_lowercase());
    }

    /// Lowercase configured `FERRUM_REAL_IP_HEADER` name, if any.
    pub fn configured_real_ip_header(&self) -> Option<&str> {
        self.real_ip_header_policy
            .as_deref()
            .and_then(|policy| policy.configured.as_deref())
    }

    /// Record that ingress rejected the configured `FERRUM_REAL_IP_HEADER`
    /// (`name`), stripping it (and any backend-equivalent spelling) from
    /// raw/materialized headers and sealing its absence through final backend
    /// egress and secondary requests (issue #7547).
    pub fn mark_rejected_real_ip_header(&mut self, name: &str) {
        self.remove_raw_header(name);
        self.real_ip_header_policy
            .get_or_insert_with(Box::default)
            .rejected = Some(name.to_ascii_lowercase());
    }

    /// Lowercase configured `FERRUM_REAL_IP_HEADER` name if ingress rejected
    /// it for this request.
    pub fn rejected_real_ip_header(&self) -> Option<&str> {
        self.real_ip_header_policy
            .as_deref()
            .and_then(|policy| policy.rejected.as_deref())
    }

    /// True when `name` must be stripped on outbound primary/secondary header
    /// boundaries because it is either a rejected `FERRUM_REAL_IP_HEADER` (exact
    /// or backend-equivalent alias) or a non-exact backend-equivalent alias
    /// (e.g. underscore spelling) of the configured `FERRUM_REAL_IP_HEADER`.
    #[inline]
    pub fn should_strip_configured_real_ip_header(&self, name: &str) -> bool {
        let Some(policy) = self.real_ip_header_policy.as_deref() else {
            return false;
        };
        if let Some(rejected) = policy.rejected.as_deref()
            && crate::proxy::headers::field_names_equivalent_for_backends(name, rejected)
        {
            return true;
        }
        if let Some(configured) = policy.configured.as_deref()
            && crate::proxy::headers::field_names_equivalent_for_backends(name, configured)
            && !name.eq_ignore_ascii_case(configured)
        {
            return true;
        }
        false
    }

    /// Shared handle to the route's request-trailer strip list, for the late
    /// request-trailer boundaries that outlive this context (streaming
    /// request-body adapters and HTTP/3 upload pumps): every configured
    /// credential header location, every header a plugin on the route owns as
    /// a gateway assertion (`claim_headers` / `output_claim_headers`
    /// destinations, whatever any trigger decides), plus any configured
    /// `FERRUM_REAL_IP_HEADER` name (issue #7547). One reference-count
    /// increment when no real-IP header is configured, and `None` when the
    /// route configures none of these, so an unauthenticated default route
    /// carries nothing into its body adapter. A context that never received
    /// the strip list falls back to the credential list.
    pub(crate) fn request_trailer_credential_header_names(&self) -> Option<Arc<Vec<String>>> {
        let base = self
            .request_trailer_strip_headers
            .clone()
            .or_else(|| self.request_headers_to_redact.clone());
        let Some(real_ip_header) = self.configured_real_ip_header() else {
            return base;
        };
        match base {
            Some(existing)
                if existing.iter().any(|header| {
                    crate::proxy::headers::field_names_equivalent_for_backends(
                        header,
                        real_ip_header,
                    )
                }) =>
            {
                Some(existing)
            }
            Some(existing) => {
                let mut combined = (*existing).clone();
                combined.push(real_ip_header.to_string());
                Some(Arc::new(combined))
            }
            None => Some(Arc::new(vec![real_ip_header.to_string()])),
        }
    }

    /// Whether a request trailer named `name` must be dropped at a late
    /// request-trailer boundary on this route (gRPC-Web trailer staging).
    /// Matched as a CGI-style backend reads names (ASCII case-insensitive,
    /// `_` read as `-`), like
    /// [`crate::proxy::headers::strip_configured_credential_request_trailers`].
    pub(crate) fn request_trailer_must_be_stripped(&self, name: &str) -> bool {
        use crate::proxy::headers::field_names_equivalent_for_backends;

        if self
            .configured_real_ip_header()
            .is_some_and(|header| field_names_equivalent_for_backends(name, header))
        {
            return true;
        }
        self.request_trailer_strip_headers
            .as_ref()
            .or(self.request_headers_to_redact.as_ref())
            .is_some_and(|headers| {
                headers
                    .iter()
                    .any(|header| field_names_equivalent_for_backends(name, header))
            })
    }

    /// Retain one credential-query digest outside public metadata.
    pub(crate) fn mark_query_credential_partition_digest(&mut self, name: &str, digest: [u8; 32]) {
        let digests = &mut self.plugin_state_mut().query_credential_partition_digests;
        if let Some((_, known_digest)) = digests
            .iter_mut()
            .find(|(known_name, _)| known_name == name)
        {
            *known_digest = digest;
            return;
        }
        digests.push((name.to_string(), digest));
    }

    /// Header renames applied to this request, in order.
    pub(crate) fn request_header_rename_lineage(&self) -> &[(String, String)] {
        self.plugin_state()
            .map(|state| state.request_header_rename_lineage.as_slice())
            .unwrap_or(&[])
    }

    /// Query renames applied to this request, in order.
    pub(crate) fn request_query_rename_lineage(&self) -> &[(String, String)] {
        self.plugin_state()
            .map(|state| state.request_query_rename_lineage.as_slice())
            .unwrap_or(&[])
    }

    /// Credential-query digests captured before authentication stripping.
    pub(crate) fn query_credential_partition_digests(&self) -> &[(String, [u8; 32])] {
        self.plugin_state()
            .map(|state| state.query_credential_partition_digests.as_slice())
            .unwrap_or(&[])
    }

    pub(crate) fn set_websocket_response_boundary(&mut self, enabled: bool) {
        self.websocket_response_boundary = enabled;
    }

    pub(crate) fn set_request_http_flavor(&mut self, flavor: HttpFlavor) {
        self.request_http_flavor = flavor;
        self.set_websocket_response_boundary(matches!(flavor, HttpFlavor::WebSocket));
    }

    /// Client-visible request flavor recorded at frontend intake.
    pub(crate) fn request_http_flavor(&self) -> HttpFlavor {
        self.request_http_flavor
    }

    /// Stamp the client-visible HTTP wire transport and the frontend's
    /// gRPC-Web classification. Called once per request by the H1/H2 and H3
    /// dispatchers, from the same pre-routing classification they already
    /// computed for protocol policy selection.
    pub(crate) fn set_request_wire_protocol(
        &mut self,
        transport: HttpWireTransport,
        is_grpc_web: bool,
    ) {
        self.request_wire_transport = Some(transport);
        self.request_is_grpc_web = is_grpc_web;
    }

    /// Client-visible HTTP wire transport, or `None` for a context that never
    /// passed through a frontend (direct plugin callers, tests).
    pub fn request_wire_transport(&self) -> Option<HttpWireTransport> {
        self.request_wire_transport
    }

    /// Whether the frontend classified this request as recognized gRPC-Web.
    pub fn request_is_grpc_web(&self) -> bool {
        self.request_is_grpc_web
    }

    /// Stamp whether the request's own `Content-Type` named gRPC-Web text
    /// framing. Called once per request by the H1/H2 and H3 frontends from the
    /// inbound field, before any hook runs.
    pub(crate) fn set_request_grpc_web_text(&mut self, text: bool) {
        self.request_is_grpc_web_text = text;
    }

    /// Whether the client uploaded gRPC-Web in text (base64) framing.
    pub fn request_is_grpc_web_text(&self) -> bool {
        self.request_is_grpc_web_text
    }

    /// Previously memoized execution-trigger decision for `token`, if any.
    pub(crate) fn plugin_trigger_decision(&self, token: u64) -> Option<bool> {
        self.plugin_trigger_decisions
            .iter()
            .find(|(candidate, _)| *candidate == token)
            .map(|(_, decision)| *decision)
    }

    /// Memoize an execution-trigger decision. Write-once per token: the first
    /// evaluation is the authority for every later phase of that instance.
    pub(crate) fn record_plugin_trigger_decision(&mut self, token: u64, run: bool) -> bool {
        if let Some(existing) = self.plugin_trigger_decision(token) {
            return existing;
        }
        self.plugin_trigger_decisions.push((token, run));
        run
    }

    /// Whether this request evaluated any per-instance execution trigger.
    ///
    /// The overwhelmingly common configuration has no trigger at all, so the
    /// terminal-logging funnel reads this one boolean instead of building or
    /// copying a carrier.
    pub(crate) fn has_plugin_trigger_decisions(&self) -> bool {
        !self.plugin_trigger_decisions.is_empty()
    }

    /// Snapshot the request's execution-trigger decisions for a terminal
    /// transaction summary.
    ///
    /// `log` / `log_with_mesh_key` see only a [`TransactionSummary`], so this is
    /// how a request-phase skip reaches the terminal hook. The carrier is opaque
    /// and crate-constructed, so a plugin can neither author nor erase another
    /// instance's decision through the summary's public `metadata` map. Bounded
    /// by the number of triggered instances that actually evaluated.
    pub(crate) fn plugin_trigger_decisions(&self) -> PluginTriggerDecisions {
        PluginTriggerDecisions::from_pairs(&self.plugin_trigger_decisions)
    }

    pub(crate) fn is_native_grpc_request(&self) -> bool {
        matches!(self.request_http_flavor, HttpFlavor::Grpc)
    }

    /// Record the client's original `Accept-Encoding` once, at request init.
    ///
    /// Write-once by construction: a later caller — a plugin reaching this
    /// through any in-crate path, or a second stamp on a retried dispatch —
    /// cannot replace the value the client actually sent. An absent header is
    /// left absent, because "the client sent nothing" and "the client sent an
    /// empty field" are different negotiations (RFC 9110 §12.5.3).
    pub(crate) fn set_original_accept_encoding(&mut self, value: String) {
        if self.original_accept_encoding.is_none() {
            self.original_accept_encoding = Some(value);
        }
    }

    /// The client's original `Accept-Encoding`, or `None` when the request
    /// carried none (or reached a direct plugin caller that never stamped).
    pub(crate) fn original_accept_encoding(&self) -> Option<&str> {
        self.original_accept_encoding.as_deref()
    }

    pub(crate) fn has_websocket_response_boundary(&self) -> bool {
        self.websocket_response_boundary
    }

    /// Record that the `prometheus_metrics` request hook observed this
    /// transaction. Idempotent and allocation-free.
    pub fn mark_prometheus_metrics_observed(&mut self) {
        self.prometheus_metrics_observed = true;
    }

    /// Whether the `prometheus_metrics` request hook observed this transaction.
    pub fn prometheus_metrics_observed(&self) -> bool {
        self.prometheus_metrics_observed
    }

    pub(crate) fn request_header_requires_redaction(&self, header_name: &str) -> bool {
        self.request_headers_to_redact
            .as_ref()
            .is_some_and(|headers| {
                headers
                    .iter()
                    .any(|header| header_name.eq_ignore_ascii_case(header))
            })
    }

    pub(crate) fn set_waf_metadata(&mut self, key: &str, value: impl Into<String>) {
        self.ensure_waf_metadata_initialized();
        let value = value.into();
        self.plugin_state_mut()
            .waf_owned_metadata
            .insert(key.to_string(), value.clone());
        self.metadata.insert(key.to_string(), value);
    }

    pub(crate) fn clear_waf_metadata(&mut self, key: &str) {
        self.ensure_waf_metadata_initialized();
        if let Some(state) = self.plugin_state_opt_mut() {
            state.waf_owned_metadata.remove(key);
        }
        self.metadata.remove(key);
    }

    pub(crate) fn set_waf_metadata_if_absent(&mut self, key: &str, value: impl Into<String>) {
        self.ensure_waf_metadata_initialized();
        if self
            .plugin_state()
            .is_some_and(|state| state.waf_owned_metadata.contains_key(key))
        {
            return;
        }
        self.set_waf_metadata(key, value);
    }

    /// Record one WAF instance's contribution for `phase` and return its new
    /// total. An [`WafScorePhase::Accumulating`] phase adds; a replaceable
    /// final-response phase SUPERSEDES its own previous contribution, so the
    /// same response-phase evidence is never counted twice when the pipeline
    /// re-closes policy over a revised representation.
    ///
    /// A never-seen zero contribution remains absent so a noncontributing
    /// sibling cannot turn single-instance metadata into a multi-instance view.
    pub(crate) fn accumulate_waf_instance_score(
        &mut self,
        instance_id: u64,
        identity: &std::sync::Arc<str>,
        phase: WafScorePhase,
        contribution: u32,
    ) -> Option<u32> {
        if contribution == 0
            && !self
                .plugin_state()
                .is_some_and(|state| state.waf_instance_scores.contains_key(&instance_id))
        {
            return None;
        }
        let entry = self
            .plugin_state_mut()
            .waf_instance_scores
            .entry(instance_id)
            .or_insert_with(|| WafInstanceScoreState {
                identity: std::sync::Arc::clone(identity),
                accumulated: 0,
                replaceable: [0; WAF_REPLACEABLE_SCORE_PHASES],
            });
        match phase.replaceable_slot() {
            Some(slot) => entry.replaceable[slot] = contribution,
            None => entry.accumulated = entry.accumulated.saturating_add(contribution),
        }
        Some(entry.total())
    }

    pub(crate) fn merge_waf_metadata(&mut self, key: &str, value: &str) {
        if value.is_empty() {
            return;
        }
        self.ensure_waf_metadata_initialized();
        let state = self.plugin_state_mut();
        merge_metadata_value(&mut state.waf_owned_metadata, key, value);
        // `merge_metadata_value` always inserts or modifies the entry, so
        // `get(key)` is guaranteed `Some` here; no fallback branch needed.
        let owned_value = state.waf_owned_metadata.get(key).cloned();
        if let Some(owned_value) = owned_value {
            self.metadata.insert(key.to_string(), owned_value);
        }
    }

    pub(crate) fn waf_metadata_value(&self, key: &str) -> Option<&str> {
        self.plugin_state()
            .and_then(|state| state.waf_owned_metadata.get(key))
            .map(String::as_str)
    }

    pub(crate) fn apply_waf_owned_log_metadata<MS: std::hash::BuildHasher>(
        &self,
        metadata: &mut HashMap<String, String, MS>,
    ) {
        metadata.retain(|key, _| !key.starts_with("waf."));
        let Some(state) = self.plugin_state() else {
            return;
        };
        metadata.extend(
            state
                .waf_owned_metadata
                .iter()
                .map(|(key, value)| (key.clone(), value.clone())),
        );
    }

    /// Effective upstream id for routing: plugin upstream override >
    /// direct-backend override (clears upstream) > proxy.upstream_id.
    /// Pool keys mentioning upstream identity must derive from this.
    #[inline]
    pub fn effective_upstream_id<'a>(&'a self, proxy: &'a Proxy) -> Option<&'a str> {
        if let Some(upstream_id) = self.route_override_upstream_id.as_deref() {
            return Some(upstream_id);
        }
        if self.route_override_backend_host.is_some() || self.route_override_backend_port.is_some()
        {
            return None;
        }
        proxy.upstream_id.as_deref()
    }

    /// Effective backend host for routing: plugin override > proxy.backend_host.
    #[inline]
    pub fn effective_backend_host<'a>(&'a self, proxy: &'a Proxy) -> &'a str {
        self.route_override_backend_host
            .as_deref()
            .unwrap_or(proxy.backend_host.as_str())
    }

    /// Effective backend port for routing: plugin override > proxy.backend_port.
    #[inline]
    pub fn effective_backend_port(&self, proxy: &Proxy) -> u16 {
        self.route_override_backend_port
            .unwrap_or(proxy.backend_port)
    }

    /// True when any of the route-override fields are set by a plugin.
    /// Used at dispatch entry to decide whether to clone the matched
    /// `Proxy` and bake in the overrides.
    #[inline]
    pub fn has_route_overrides(&self) -> bool {
        self.route_override_upstream_id.is_some()
            || self.route_override_backend_host.is_some()
            || self.route_override_backend_scheme.is_some()
            || self.route_override_backend_port.is_some()
            || self.route_override_resolved_tls.is_some()
            || self.route_override_backend_read_timeout_ms.is_some()
            || self.route_override_backend_connect_timeout_ms.is_some()
            || self.route_override_retry.is_some()
    }

    /// Build a `Proxy` Arc with any plugin-set route overrides applied. If no
    /// effective override is set, returns the original `Arc` (no struct alloc).
    /// When overrides change the proxy, allocates one `Proxy` struct + `Arc`.
    ///
    /// Downstream dispatch reads `proxy.upstream_id` / `proxy.backend_host` /
    /// `proxy.backend_port` / `proxy.resolved_tls` directly; using the
    /// returned `Arc<Proxy>` makes direct-backend overrides transparent to
    /// dispatch sites that already accept `&Proxy` (pool keys, capability
    /// registry, URL construction, backend TLS, etc.).
    ///
    /// Upstream-id overrides still need a later load-balancer target
    /// selection before `backend_host` / `backend_port` can be rebased. Any
    /// backend pool that keys or dials from those proxy fields must bake the
    /// selected target into its per-dispatch proxy after LB selection.
    ///
    /// This convenience helper has no upstream snapshot, so it cannot project
    /// destination TLS / per-port overlays / pending-limit scope when
    /// `route_override_upstream_id` changes. An upstream-id change therefore
    /// fail-closes those fields (proxy-level TLS reset; overlays and pending
    /// lane cleared) rather than retaining the source upstream. Custom dispatch
    /// paths that allow upstream overrides should call
    /// [`RequestContext::apply_route_overrides_with_upstreams`] so the
    /// destination snapshot can supply those fields.
    pub fn apply_route_overrides(&self, proxy: Arc<Proxy>) -> Arc<Proxy> {
        self.apply_route_overrides_inner(proxy, None)
    }

    /// Build a `Proxy` Arc with plugin-set route overrides applied, re-resolving
    /// destination-derived fields from the supplied upstream snapshot when
    /// `route_override_upstream_id` changes the effective upstream.
    ///
    /// `upstreams` must use the production `namespace|id` key shape. The
    /// destination is resolved once and reused for `resolved_tls`,
    /// `dispatch_port_overrides`, `dispatch_port_override_fallback`, and
    /// `pending_limit_scope`. A missing destination fail-closes those fields
    /// instead of keeping the source upstream's TLS or policy overlays.
    /// Explicit `route_override_resolved_tls` still wins over snapshot TLS.
    /// Pool-backed transports that read `proxy.backend_host` /
    /// `proxy.backend_port` directly must still rebase those fields after
    /// load-balancer target selection.
    pub fn apply_route_overrides_with_upstreams(
        &self,
        proxy: Arc<Proxy>,
        upstreams: &HashMap<String, Arc<Upstream>>,
    ) -> Arc<Proxy> {
        self.apply_route_overrides_inner(proxy, Some(upstreams))
    }

    fn apply_route_overrides_inner(
        &self,
        proxy: Arc<Proxy>,
        upstreams: Option<&HashMap<String, Arc<Upstream>>>,
    ) -> Arc<Proxy> {
        let direct_backend_override = self.route_override_upstream_id.is_none()
            && (self.route_override_backend_host.is_some()
                || self.route_override_backend_scheme.is_some()
                || self.route_override_backend_port.is_some());
        let upstream_id_changed = if direct_backend_override {
            proxy.upstream_id.is_some()
        } else {
            self.route_override_upstream_id
                .as_deref()
                .is_some_and(|id| proxy.upstream_id.as_deref() != Some(id))
        };
        let backend_host_changed = self
            .route_override_backend_host
            .as_deref()
            .is_some_and(|host| proxy.backend_host != host);
        let backend_scheme_changed = self
            .route_override_backend_scheme
            .is_some_and(|scheme| proxy.effective_scheme() != scheme);
        let backend_port_changed = self
            .route_override_backend_port
            .is_some_and(|port| proxy.backend_port != port);
        // A direct-backend override drops the proxy's pinned address when it
        // moved the host text, and ALSO when the override explicitly revoked the
        // pin. The explicit form is what keeps a same-host provider claim from
        // dialing the operator's pinned address with a third-party credential
        // (`GHSA-xhp5-hqj8-3mwg`); without it, `backend_host_changed` is `false`
        // precisely in the case where the destination identity changed but the
        // host text did not.
        let dns_override_changed = direct_backend_override
            && proxy.dns_override.is_some()
            && (backend_host_changed
                || self.route_override_dns_policy == RouteOverrideDnsPolicy::ClearInherited);

        // One canonical `namespace|id` lookup for every destination-derived
        // field. Production snapshots are never keyed by bare id; a miss must
        // fail closed rather than keep the source upstream's TLS or overlays.
        let destination_upstream = if upstream_id_changed && !direct_backend_override {
            self.route_override_upstream_id.as_deref().and_then(|id| {
                crate::load_balancer::lookup_namespaced_upstream(
                    upstreams?,
                    proxy.namespace.as_str(),
                    id,
                )
                .map(|upstream| upstream.as_ref())
            })
        } else {
            None
        };
        let upstream_tls_override = if upstream_id_changed && !direct_backend_override {
            Some(
                destination_upstream
                    .map(BackendTlsConfig::from_upstream)
                    .unwrap_or_else(|| BackendTlsConfig::from_proxy(&proxy)),
            )
        } else {
            None
        };
        let direct_backend_tls_override =
            if direct_backend_override && (proxy.upstream_id.is_some() || backend_scheme_changed) {
                Some(BackendTlsConfig::from_proxy(&proxy))
            } else {
                None
            };
        let resolved_tls_override = self
            .route_override_resolved_tls
            .as_deref()
            .cloned()
            .or(upstream_tls_override)
            .or(direct_backend_tls_override);
        let resolved_tls_changed = resolved_tls_override
            .as_ref()
            .is_some_and(|tls| *tls != proxy.resolved_tls);
        let dispatch_port_overrides_override = if upstream_id_changed {
            if direct_backend_override {
                Some(None)
            } else {
                Some(destination_upstream.and_then(dispatch_port_overrides_from_upstream))
            }
        } else {
            None
        };
        let dispatch_port_overrides_changed = dispatch_port_overrides_override
            .as_ref()
            .is_some_and(|overrides| *overrides != proxy.dispatch_port_overrides);
        // Recompute the inherited `connectionPool.http` fallback for the
        // override's destination, exactly mirroring `dispatch_port_overrides`
        // above: a direct-backend override clears it (no upstream → no overlay),
        // an upstream-id override recomputes it from the NEW upstream with the
        // effective selected subset (cleared when the upstream changes). Without
        // this, a route from an SD upstream LEAKS its top-level/subset fallback
        // onto a different destination, and a route TO an SD upstream LOSES that
        // destination's fallback (see #1806 codex r1).
        //
        // The same rebind applies to `pending_limit_scope` (issue #3778): an
        // upstream-id override Arc-clones the destination Upstream's
        // precomputed top-level scope (subset cleared with the upstream
        // change); a direct-backend override clears any stale capped upstream
        // lane so a reachable cap path cannot consult the prior Service.
        let dispatch_port_override_fallback_override = if upstream_id_changed {
            if direct_backend_override {
                Some(None)
            } else {
                // Runtime clears `upstream_subset` when the override upstream
                // differs from the proxy default, so admission/runtime both use
                // top-level-only inheritance for the new destination.
                Some(destination_upstream.and_then(|upstream| {
                    crate::config::types::dispatch_port_override_fallback_for_selected_subset(
                        upstream, None,
                    )
                }))
            }
        } else {
            None
        };
        let dispatch_port_override_fallback_changed = dispatch_port_override_fallback_override
            .as_ref()
            .is_some_and(|fallback| *fallback != proxy.dispatch_port_override_fallback);
        let pending_limit_scope_override = if upstream_id_changed {
            if direct_backend_override {
                Some(None)
            } else {
                Some(destination_upstream.and_then(|upstream| upstream.pending_limit_scope.clone()))
            }
        } else {
            None
        };
        let pending_limit_scope_changed =
            pending_limit_scope_override
                .as_ref()
                .is_some_and(
                    |overridden| match (overridden, &proxy.pending_limit_scope) {
                        (None, None) => false,
                        (Some(next), Some(current)) => !Arc::ptr_eq(next, current),
                        _ => true,
                    },
                );
        let backend_read_timeout_changed = self
            .route_override_backend_read_timeout_ms
            .is_some_and(|timeout| timeout != proxy.backend_read_timeout_ms);
        let backend_connect_timeout_changed = self
            .route_override_backend_connect_timeout_ms
            .is_some_and(|timeout| timeout != proxy.backend_connect_timeout_ms);
        let retry_changed = self
            .route_override_retry
            .as_ref()
            .is_some_and(|retry| proxy.retry.as_ref() != retry.as_deref());
        // An Istio `rewrite.authority` rebases the `Host`/`:authority` forwarded
        // to the backend. The plugin already wrote the new authority into the
        // request `host` header; flipping `preserve_host_header` on the
        // effective proxy makes every backend-dispatch path (reqwest / H2 /
        // gRPC / H3 / HBONE) forward that header verbatim instead of clobbering
        // it with the backend's own host.
        let preserve_host_changed =
            self.route_override_authority.is_some() && !proxy.preserve_host_header;
        let strip_listen_path_changed =
            self.route_override_path_is_absolute && proxy.strip_listen_path;
        let backend_path_changed =
            self.route_override_path_is_absolute && proxy.backend_path.is_some();

        if !upstream_id_changed
            && !backend_host_changed
            && !backend_scheme_changed
            && !backend_port_changed
            && !dns_override_changed
            && !resolved_tls_changed
            && !dispatch_port_overrides_changed
            && !dispatch_port_override_fallback_changed
            && !pending_limit_scope_changed
            && !backend_read_timeout_changed
            && !backend_connect_timeout_changed
            && !retry_changed
            && !preserve_host_changed
            && !strip_listen_path_changed
            && !backend_path_changed
        {
            return proxy;
        }

        let mut overridden = (*proxy).clone();
        if let Some(id) = &self.route_override_upstream_id {
            overridden.upstream_id = Some(id.clone());
            if upstream_id_changed {
                overridden.upstream_subset = None;
            }
        } else if direct_backend_override {
            overridden.upstream_id = None;
            overridden.upstream_subset = None;
        }
        if let Some(host) = &self.route_override_backend_host {
            overridden.backend_host = host.clone();
        }
        if let Some(scheme) = self.route_override_backend_scheme {
            overridden.backend_scheme = Some(scheme);
            overridden.dispatch_kind = DispatchKind::from(scheme);
        }
        if let Some(port) = self.route_override_backend_port {
            overridden.backend_port = port;
        }
        if dns_override_changed {
            overridden.dns_override = None;
        }
        if let Some(resolved_tls) = resolved_tls_override {
            overridden.resolved_tls = resolved_tls;
        }
        if let Some(dispatch_port_overrides) = dispatch_port_overrides_override {
            overridden.dispatch_port_overrides = dispatch_port_overrides;
        }
        if let Some(dispatch_port_override_fallback) = dispatch_port_override_fallback_override {
            overridden.dispatch_port_override_fallback = dispatch_port_override_fallback;
        }
        if let Some(pending_limit_scope) = pending_limit_scope_override {
            overridden.pending_limit_scope = pending_limit_scope;
        }
        if let Some(timeout) = self.route_override_backend_read_timeout_ms {
            overridden.backend_read_timeout_ms = timeout;
        }
        if let Some(timeout) = self.route_override_backend_connect_timeout_ms {
            overridden.backend_connect_timeout_ms = timeout;
        }
        if let Some(retry) = &self.route_override_retry {
            overridden.retry = retry.as_deref().cloned();
        }
        if preserve_host_changed {
            overridden.preserve_host_header = true;
        }
        if strip_listen_path_changed {
            overridden.strip_listen_path = false;
        }
        if backend_path_changed {
            overridden.backend_path = None;
        }
        Arc::new(overridden)
    }

    // -- Lazy header materialization -----------------------------------------

    /// Store the raw `http::HeaderMap` for deferred materialization. Call this
    /// once at request init time instead of eagerly converting every header to
    /// owned `String`s.
    #[inline]
    pub fn set_raw_headers(&mut self, headers: HeaderMap) {
        self.headers_materialized = false;
        self.request_header_passthrough = None;
        self.raw_headers = Some(Arc::new(headers));
    }

    /// Remove every field line matching `name` (including backend-equivalent
    /// spellings such as underscore aliases) from the raw ingress header map
    /// (and from the materialized map if already populated).
    ///
    /// Used at ingress to strip a rejected or untrusted configured
    /// `FERRUM_REAL_IP_HEADER` before header materialization, passthrough, or
    /// any backend builder can observe or forward it (issue #7547). No-op
    /// without cloning when no matching header is present.
    pub fn remove_raw_header(&mut self, name: &str) {
        if let Some(raw) = self.raw_headers.as_mut() {
            let matching_keys: Vec<http::HeaderName> = raw
                .keys()
                .filter(|key| {
                    crate::proxy::headers::field_names_equivalent_for_backends(key.as_str(), name)
                })
                .cloned()
                .collect();
            if !matching_keys.is_empty() {
                let raw_mut = Arc::make_mut(raw);
                for key in matching_keys {
                    raw_mut.remove(key);
                }
            }
        }
        if self.headers_materialized {
            self.headers.retain(|key, _| {
                !crate::proxy::headers::field_names_equivalent_for_backends(key, name)
            });
        }
    }

    /// Remove only non-exact backend-equivalent aliases of `name` (for example
    /// `cf_connecting_ip` when `name` is `cf-connecting-ip`), leaving the exact
    /// HTTP field name intact so ingress can still inspect it. No-op without
    /// cloning when no alias is present.
    pub fn remove_raw_header_backend_equivalent_aliases(&mut self, name: &str) {
        if let Some(raw) = self.raw_headers.as_mut() {
            let alias_keys: Vec<http::HeaderName> = raw
                .keys()
                .filter(|key| {
                    let key_str = key.as_str();
                    crate::proxy::headers::field_names_equivalent_for_backends(key_str, name)
                        && !key_str.eq_ignore_ascii_case(name)
                })
                .cloned()
                .collect();
            if !alias_keys.is_empty() {
                let raw_mut = Arc::make_mut(raw);
                for key in alias_keys {
                    raw_mut.remove(key);
                }
            }
        }
        if self.headers_materialized {
            self.headers.retain(|key, _| {
                !crate::proxy::headers::field_names_equivalent_for_backends(key, name)
                    || key.eq_ignore_ascii_case(name)
            });
        }
    }

    /// Enter the request-header passthrough lane (issue #6671) instead of
    /// materializing `headers`. Call only for a routed request whose resolved
    /// plugin chain is empty; `authority` is the request URI authority used for
    /// the HTTP/2 `Host` backfill. Returns `false`, leaving the context
    /// untouched, when the headers are already materialized or the wire block
    /// is not a 1:1 projection of the materialized map; the caller must then
    /// materialize as usual.
    pub(crate) fn try_begin_request_header_passthrough(&mut self, authority: Option<&str>) -> bool {
        if self.headers_materialized
            || !self.headers.is_empty()
            || self.request_header_passthrough.is_some()
        {
            return false;
        }
        let Some(raw) = self.raw_headers.as_deref() else {
            return false;
        };
        let Some(passthrough) =
            crate::proxy::request_headers::RequestHeaderPassthrough::begin(raw, authority)
        else {
            return false;
        };
        self.request_header_passthrough = Some(passthrough);
        true
    }

    /// Whether this request dispatches from its wire headers (issue #6671).
    #[inline]
    pub(crate) fn request_header_passthrough_active(&self) -> bool {
        self.request_header_passthrough.is_some()
    }

    /// Leave the passthrough lane, materializing the exact map the eager path
    /// would hold at this point. No-op otherwise.
    #[inline]
    pub(crate) fn end_request_header_passthrough(&mut self) {
        if self.request_header_passthrough.is_some() {
            self.materialize_headers();
        }
    }

    /// Record the `X-Ferrum-Hops` count re-asserted before dispatch on a
    /// passthrough request, where there is no map to write it into.
    #[inline]
    pub(crate) fn set_request_header_passthrough_proxy_hops(&mut self, hops: Option<u8>) {
        if let Some(passthrough) = self.request_header_passthrough.as_mut() {
            passthrough.set_proxy_hops(hops);
        }
    }

    /// Record wire credential header names stripped by passthrough-safe auth
    /// plugins (`hide_credentials`) on a passthrough request.
    #[inline]
    pub(crate) fn set_request_header_passthrough_stripped_headers(
        &mut self,
        stripped: Arc<Vec<String>>,
    ) {
        if let Some(passthrough) = self.request_header_passthrough.as_mut() {
            passthrough.set_stripped_headers(stripped);
        }
    }

    #[inline]
    pub(crate) fn try_set_request_header_passthrough_gateway_assertions(
        &mut self,
        username: Option<&str>,
        custom_id: Option<&str>,
        identity: Option<&str>,
        geo_country: Option<&str>,
    ) -> bool {
        match self.request_header_passthrough.as_mut() {
            Some(passthrough) => {
                passthrough.try_set_gateway_assertions(username, custom_id, identity, geo_country)
            }
            None => false,
        }
    }

    /// Apply gateway-asserted headers (`x-consumer-username`,
    /// `x-consumer-custom-id`, `x-authenticated-identity`, `x-geo-country`)
    /// directly onto the active passthrough overlay without materializing
    /// `ctx.headers`. Returns `false` if any value is not representable as an
    /// unchanged wire `HeaderValue`, signaling the caller to fall back to
    /// `end_request_header_passthrough()`.
    #[inline]
    pub(crate) fn try_apply_request_header_passthrough_gateway_assertions(&mut self) -> bool {
        let username = self.backend_consumer_username().map(str::to_owned);
        let custom_id = self.backend_consumer_custom_id().map(str::to_owned);
        let identity = self.backend_authenticated_identity().map(str::to_owned);
        let geo_country = self.backend_geo_country().map(str::to_owned);
        match self.request_header_passthrough.as_mut() {
            Some(passthrough) => passthrough.try_set_gateway_assertions(
                username.as_deref(),
                custom_id.as_deref(),
                identity.as_deref(),
                geo_country.as_deref(),
            ),
            None => false,
        }
    }

    /// The request headers backend dispatch forwards: `owned` when a plugin
    /// produced a backend-specific map, the passthrough view of the wire block,
    /// or the materialized `headers`.
    pub(crate) fn request_headers_view<'a>(
        &'a self,
        owned: Option<&'a HashMap<String, String>>,
    ) -> crate::proxy::request_headers::RequestHeaders<'a> {
        use crate::proxy::request_headers::RequestHeaders;
        if let Some(owned) = owned {
            return RequestHeaders::Materialized(owned);
        }
        match (
            self.request_header_passthrough.as_ref(),
            self.raw_headers.as_deref(),
        ) {
            (Some(passthrough), Some(raw)) => RequestHeaders::Passthrough(passthrough.view(raw)),
            _ => RequestHeaders::Materialized(&self.headers),
        }
    }

    /// One request header as the materialized map holds it, also on a
    /// passthrough request.
    #[inline]
    pub(crate) fn effective_request_header(&self, name: &str) -> Option<&str> {
        self.request_headers_view(None).get(name)
    }

    /// Whether the pristine wire `HeaderMap` is still available for
    /// multi-value / byte-validity policy evaluation.
    #[inline]
    pub fn has_raw_headers(&self) -> bool {
        self.raw_headers.is_some()
    }

    /// Whether [`Self::materialize_headers`] has populated `headers` from the
    /// raw map. Once it has, `headers` is the AUTHORITATIVE request view: a
    /// name absent from it was removed (or never sent), and policy readers
    /// must not resurrect it from the retained raw block.
    #[inline]
    pub fn headers_are_materialized(&self) -> bool {
        self.headers_materialized
    }

    /// Share the pristine request header block with a retry planner without
    /// cloning the `HeaderMap` on every retry-enabled request. The selected
    /// transport clones it only when an actual secured-mesh retry needs a
    /// mutable outbound representation.
    #[inline]
    pub(crate) fn raw_headers_snapshot(&self) -> Option<Arc<HeaderMap>> {
        self.raw_headers.clone()
    }

    /// Drop every retained client field line for the route's owned
    /// gateway-assertion headers from the pristine wire view, after the final
    /// assertion pass. Every later consumer that rebuilds a backend or mirror
    /// request from it (the secured-mesh retry replay through
    /// [`Self::raw_headers_snapshot`], request mirroring) then inherits the
    /// strip, so a retry can never restore the client's lines for an owned
    /// name. Copies the map only when a line actually matches.
    pub(crate) fn strip_route_owned_assertion_raw_lines(&mut self) {
        use crate::proxy::headers::field_names_equivalent_for_backends;

        let Some(owned) = self.route_owned_request_assertion_headers.clone() else {
            return;
        };
        let Some(raw) = self.raw_headers.as_mut() else {
            return;
        };
        let matches = raw.keys().any(|name| {
            owned
                .iter()
                .any(|owned| field_names_equivalent_for_backends(name.as_str(), owned))
        });
        if matches {
            crate::proxy::remove_owned_assertion_field_lines(Arc::make_mut(raw), &owned);
        }
    }

    /// Look up a single header from the raw `HeaderMap` without materializing
    /// the full `HashMap<String, String>`. Returns `None` when no raw headers
    /// were stored.
    ///
    /// Single hash lookup for call sites that only need one field-line value.
    /// Multiple `Host` headers are rejected earlier by `check_protocol_headers()`.
    /// For list-style headers that may span multiple field-lines (for example
    /// `x-forwarded-for`), use [`Self::header_field_lines`] and fold them
    /// explicitly — `raw_header_values()` is text-only and drops a field-line
    /// the client made unrepresentable.
    #[inline]
    pub fn raw_header_get(&self, name: &str) -> Option<&str> {
        self.raw_headers
            .as_ref()
            .and_then(|h| h.get(name))
            .and_then(|v| v.to_str().ok())
    }

    /// Iterate all visible-ASCII values for a raw header without materializing
    /// the full header map. Returns an empty iterator when raw headers were
    /// never set.
    ///
    /// A field line that `HeaderValue::to_str()` cannot represent — any
    /// obs-text byte, valid UTF-8 included — is skipped here, whole. Security
    /// decisions must therefore use [`Self::raw_header_value_bytes`] or
    /// [`Self::header_field_lines`]: the remote peer chooses whether a field
    /// line is representable, so what this accessor yields is peer-controlled.
    #[inline]
    pub fn raw_header_values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.raw_headers
            .iter()
            .flat_map(move |headers| headers.get_all(name).iter())
            .filter_map(|value| value.to_str().ok())
    }

    /// Iterate every raw field-line value as bytes, including values that are
    /// not valid UTF-8. Security decisions that depend on the final field line
    /// must use this instead of silently skipping an unparseable value.
    #[inline]
    pub fn raw_header_value_bytes<'a>(
        &'a self,
        name: &'a str,
    ) -> impl Iterator<Item = &'a [u8]> + 'a {
        self.raw_headers
            .iter()
            .flat_map(move |headers| headers.get_all(name).iter())
            .map(|value| value.as_bytes())
    }

    /// Iterate every field-line of `name` for a trust-boundary decision,
    /// regardless of whether headers have been materialized.
    ///
    /// While the pristine wire map is held this is exactly
    /// [`Self::raw_header_value_bytes`]: every field-line, including non-UTF-8
    /// ones, so multiplicity is observable. If a caller ever reaches this
    /// without raw headers, it degrades to the single folded value from the
    /// materialized map — which joins repeated field-lines with `, ` and is
    /// therefore rejected as a comma list by the single-value contract in
    /// `client_ip::resolve_real_ip_header_field_lines`. Both states fail closed;
    /// neither can silently surface one of several competing values.
    ///
    /// Allocation-free: the returned iterator borrows in place.
    #[inline]
    pub fn header_field_lines<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a [u8]> + 'a {
        let raw = self.raw_headers.as_ref();
        let folded = match raw {
            Some(_) => None,
            None => self.headers.get(name).map(|value| value.as_bytes()),
        };
        raw.into_iter()
            .flat_map(move |headers| headers.get_all(name).iter())
            .map(|value| value.as_bytes())
            .chain(folded)
    }

    /// Whether a header name is reserved for gateway-asserted metadata and
    /// must not be trusted from client-supplied wire headers.
    ///
    /// Covers the whole gateway-owned `x-consumer-*` namespace
    /// ([`crate::proxy::headers::is_consumer_assertion_header`]), the private
    /// GeoIP result, and route path-param captures
    /// ([`crate::proxy::headers::is_path_param_assertion_header`]). Each treats
    /// `_` as `-`, the folding CGI-style backends apply.
    #[inline]
    pub fn is_reserved_gateway_assertion_header(name: &str) -> bool {
        crate::proxy::headers::is_gateway_assertion_header(name)
            || crate::proxy::headers::is_path_param_assertion_header(name)
    }

    /// Convert the raw `http::HeaderMap` into `self.headers` (`HashMap<String,
    /// String>`). Raw fields are copied once; subsequent calls only fold any
    /// duplicate case variants a plugin has since inserted into the map.
    /// The raw map is retained so plugins can evaluate multi-value and
    /// non-UTF-8 field lines.
    ///
    /// **Field values are decoded as UTF-8, not as visible ASCII.** RFC 9110
    /// §5.5 field values may carry obs-text (`0x80`–`0xFF`), and
    /// `HeaderValue::to_str()` refuses those bytes while
    /// `header_value_from_text()` accepts them — so decoding with `to_str()`
    /// silently DELETED every obs-text field value from the backend request
    /// (issue #5010: an explicitly preserved non-ASCII `key_auth` API key never
    /// reached the upstream). A `String` holds those bytes losslessly and the
    /// outbound builders reproduce them byte-for-byte, so valid UTF-8 is
    /// materialized exactly as received. Values that are not valid UTF-8 are
    /// still omitted: `String` cannot represent them.
    ///
    /// A UTF-8 decode never introduces `CR`, `LF`, or `NUL` that the wire
    /// parser did not already accept, so this widens no injection surface.
    /// Credential grammars that are RFC-bound to visible ASCII must keep using
    /// [`crate::plugins::utils::header_extract::lookup_configured_header`],
    /// which reads the retained raw map under the stricter policy.
    ///
    /// **This map is the authoritative removal set for outbound merges.**
    /// [`crate::proxy::headers::merge_proxy_headers_preserving_repeated`] drops
    /// any pristine raw field line whose name is absent here, so callers must
    /// pass the FULLY materialized map — a partial or prebuilt map silently
    /// deletes raw headers. It also means the non-UTF-8 values omitted above are
    /// dropped on those outbound paths rather than forwarded byte-exact.
    pub fn materialize_headers(&mut self) {
        let passthrough = self.request_header_passthrough.take();
        crate::proxy::headers::canonicalize_request_header_map(&mut self.headers);
        if self.headers_materialized {
            return;
        }
        self.headers_materialized = true;
        let Some(raw) = self.raw_headers.as_ref() else {
            return;
        };
        self.headers.reserve(raw.keys_len());
        let mut drop_x_real_ip = false;
        let mut drop_forwarded = false;
        for (name, value) in raw.iter() {
            // http::HeaderName stores names in lowercase already (HTTP/2+3
            // spec), and hyper normalizes HTTP/1.1 header names to
            // lowercase at parse time. No `to_lowercase()` needed.
            let key = name.as_str();
            if let Ok(v) = std::str::from_utf8(value.as_bytes()) {
                // Reserved gateway-asserted headers are never trusted from
                // clients. The whole `x-consumer-*` namespace is dropped here
                // at ingress, BEFORE any plugin runs, so only the gateway's
                // post-authentication identity headers can reappear beneath
                // it; path-param headers are injected after route matching
                // from regex captures.
                if Self::is_reserved_gateway_assertion_header(key) {
                    continue;
                }
                let separator = repeated_request_header_separator(key);
                self.headers
                    .entry(key.to_owned())
                    .and_modify(|existing| {
                        existing.push_str(separator);
                        existing.push_str(v);
                    })
                    .or_insert_with(|| v.to_owned());
            } else if crate::proxy::headers::is_non_utf8_fail_closed_forwarding_header(key) {
                // Issue #7547: never silently drop only a non-UTF-8 sibling
                // line of X-Real-IP or Forwarded and leave surviving UTF-8
                // lines standing alone. Drop the entire header fail-closed.
                if key == "x-real-ip" {
                    drop_x_real_ip = true;
                } else if key == "forwarded" {
                    drop_forwarded = true;
                }
            }
        }
        if drop_x_real_ip {
            self.headers.remove("x-real-ip");
        }
        if drop_forwarded {
            self.headers.remove("forwarded");
        }
        crate::proxy::headers::canonicalize_request_header_map(&mut self.headers);
        // A passthrough request carries its Host backfill and re-asserted hop
        // count outside the map; fold them in so the map matches the eager one.
        if let Some(passthrough) = passthrough {
            passthrough.apply_to_materialized(&mut self.headers);
        }
    }

    // -- Lazy query param materialization ------------------------------------

    /// Store the raw query string for deferred parsing. Call this once at
    /// request init time instead of eagerly percent-decoding every param.
    #[inline]
    pub fn set_raw_query_string(&mut self, qs: String) {
        self.query_params.clear();
        self.query_params_materialized = false;
        self.outbound_query_string = None;
        if let Some(memo) = self.query_credential_scans.as_deref_mut() {
            memo.clear_entries();
        }
        self.raw_query_string = (!qs.is_empty()).then_some(qs);
    }

    /// The `(semicolon_alias, repeated)` scan of the raw query for one
    /// configured query credential name: the scan built-in discovery recorded
    /// for this exact configured name during the current authentication
    /// phase when there is one, otherwise a fresh scan. Free when the request
    /// has no query.
    fn query_credential_scan(&self, name: &str) -> (bool, bool) {
        let Some(raw_query) = self.raw_query_string.as_deref() else {
            return (false, false);
        };
        if let Some(scan) = self
            .query_credential_scans
            .as_deref()
            .and_then(|memo| memo.scan(name))
        {
            return scan;
        }
        (
            utils::query::query_has_semicolon_credential_alias(Some(raw_query), name),
            utils::query::query_has_repeated_credential_param(Some(raw_query), name),
        )
    }

    /// Scan the raw query for one configured query credential name and
    /// return whether it is ambiguous (as
    /// [`Self::query_credential_is_ambiguous`]). While the dispatcher runs a
    /// built-in plugin's redaction discovery the scan is also recorded for
    /// the rest of that authentication phase; any other caller only scans.
    /// Free when the request has no query.
    pub(crate) fn note_query_credential_ambiguity(&mut self, name: &str) -> bool {
        if self.raw_query_string.is_none() {
            return false;
        }
        if let Some((semicolon_alias, repeated)) = self
            .query_credential_scans
            .as_deref()
            .and_then(|memo| memo.scan(name))
        {
            return semicolon_alias || repeated;
        }
        let (semicolon_alias, repeated) = self.query_credential_scan(name);
        if let Some(memo) = self.query_credential_scans.as_deref_mut()
            && let Some(owner) = memo.recording.clone()
        {
            let scan = QueryCredentialScan {
                semicolon_alias,
                repeated,
                _owner: owner,
            };
            memo.insert(QueryCredentialScans::key(name), scan);
        }
        semicolon_alias || repeated
    }

    /// Forget every recorded scan and stop recording.
    pub(crate) fn clear_query_credential_scans(&mut self) {
        self.query_credential_scans = None;
    }

    /// Record discovery scans only while `owner` is set: the dispatcher sets
    /// it to the BUILT-IN plugin whose redaction discovery it is running, so
    /// each recorded name is owned by that plugin's config, which the entry
    /// keeps alive.
    pub(crate) fn set_query_credential_scan_recording(&mut self, owner: Option<&Arc<dyn Plugin>>) {
        match owner {
            Some(owner) => {
                self.query_credential_scans
                    .get_or_insert_with(Box::default)
                    .recording = Some(Arc::clone(owner));
            }
            None => {
                if let Some(memo) = self.query_credential_scans.as_deref_mut() {
                    memo.recording = None;
                }
            }
        }
    }

    /// How many scans are recorded (test support).
    #[cfg(feature = "test-support")]
    pub(crate) fn recorded_query_credential_scan_count(&self) -> usize {
        self.query_credential_scans
            .as_deref()
            .map_or(0, QueryCredentialScans::len)
    }

    /// Whether the configured query credential `name` is ambiguous in the raw
    /// query: a `;` sub-pair alias or a repeated `&` pair
    /// ([`utils::query::query_credential_param_is_ambiguous`]), reusing
    /// discovery's scan of the same configured name.
    pub fn query_credential_is_ambiguous(&self, name: &str) -> bool {
        let (semicolon_alias, repeated) = self.query_credential_scan(name);
        semicolon_alias || repeated
    }

    /// Whether the configured query credential `name` occurs in more than one
    /// `&` pair of the raw query
    /// ([`utils::query::query_has_repeated_credential_param`]), reusing
    /// discovery's scan of the same configured name.
    pub fn query_credential_is_repeated(&self, name: &str) -> bool {
        self.query_credential_scan(name).1
    }

    /// Borrow the raw query string without materializing it.
    ///
    /// Inspection plugins use this to detect duplicate/conflicting parameter
    /// keys that would be collapsed by the parsed `HashMap`.
    #[inline]
    pub fn raw_query_string(&self) -> Option<&str> {
        self.raw_query_string.as_deref()
    }

    /// Publish the ordered outbound query after `request_transformer` mutations
    /// and rebuild the plugin-visible single-value map from that same
    /// representation.
    ///
    /// Pass an empty string when every pair was removed. Marks query params as
    /// materialized so a later materialization pass cannot resurrect the
    /// pre-transform raw query into `query_params`. Callers must not log the
    /// outbound value — it may contain secrets the transform just relocated.
    #[inline]
    pub fn publish_transformed_query(
        &mut self,
        outbound: String,
        params: std::collections::HashMap<String, String>,
    ) {
        self.outbound_query_string = Some(outbound);
        self.query_params = params;
        self.query_params_materialized = true;
    }

    /// Borrow the transformer-published outbound query, when present.
    ///
    /// `Some("")` is distinct from `None`: empty means the transform cleared
    /// the query; `None` means no transform ran and the raw wire query applies.
    #[inline]
    pub fn outbound_query_string(&self) -> Option<&str> {
        self.outbound_query_string.as_deref()
    }

    /// The exact backend-visible query a provider claim froze at claim time,
    /// when this request is claimed (`GHSA-xhp5-hqj8-3mwg`).
    ///
    /// `Some("")` means "append nothing" — the committed target already carries
    /// every query pair (an endpoint query folded into the absolute override
    /// path), so a later generic query transform must not be able to append a
    /// normal-backend secret to the third-party provider URL. `None` is the
    /// ordinary unclaimed hot path: one `Option` test, no allocation.
    ///
    /// An aggregate `mcp_gateway` admission whose selected upstream must not
    /// receive client credentials commits `Some("")` the same way, so neither
    /// a client query credential nor a later query transform reaches the
    /// tool-selected MCP upstream (`McpAdmissionRecord::committed_query`).
    ///
    /// Never log this value. It is a query string, so a transform could have
    /// relocated a credential into it.
    #[inline]
    pub(crate) fn committed_provider_query(&self) -> Option<&str> {
        if let Some(claim) = self.ai_stream_router_claim.as_deref() {
            return Some(claim.committed_query());
        }
        self.mcp_admission
            .as_deref()
            .and_then(mcp_gateway::McpAdmissionRecord::committed_query)
    }

    /// Whether an `ai_stream_router` instance successfully claimed this request
    /// and bound it to a third-party provider (`GHSA-xhp5-hqj8-3mwg`).
    ///
    /// This is the AUTHORITATIVE coordination signal for every built-in that
    /// must stand down on a claimed provider request: `ai_federation`,
    /// `request_mirror`, `serverless_function`, `mcp_gateway`, and
    /// `mesh_route_dispatch`. The public `ai_stream_router_claimed` metadata key
    /// is observability/backward coordination only — it is a plain string in a
    /// map that any later plugin (or a `request_transformer`-driven metadata
    /// write) can delete or rewrite, and a built-in that then re-inspected,
    /// re-routed, mirrored, or federated the provider-bound request would send
    /// the committed provider credential, model, destination, and query
    /// somewhere the claim never authorized. The private typed claim cannot be
    /// forged or erased from outside `ai_stream_router`.
    ///
    /// Deliberately exposes NOTHING about the claim — not the owner, model,
    /// destination, TLS, DNS decision, query, or credential. Only its existence
    /// and, through [`Self::is_claimed_provider_stream`], whether an answer is the
    /// stream it asked for.
    ///
    /// Intentionally UNCLAIMED pass-through (the operator disabled fail-closed
    /// missing/unmatched-model behavior) is a different state with no claim, and
    /// still coordinates through `ai_stream_router_pass_through` metadata.
    #[inline]
    pub(crate) fn has_ai_stream_router_claim(&self) -> bool {
        self.ai_stream_router_claim.is_some()
    }

    /// Whether this answer is the Anthropic or Gemini stream that
    /// `ai_stream_router` claimed. `content_type` is the provider's own label,
    /// which a JSON-framed Gemini stream shares with a document.
    #[inline]
    pub(crate) fn is_claimed_provider_stream(
        &self,
        response_status: u16,
        content_type: Option<&str>,
    ) -> bool {
        self.ai_stream_router_claim
            .as_deref()
            .is_some_and(|claim| claim.is_provider_stream(response_status, content_type))
    }

    /// Publish the transport's proof that the complete request body is empty.
    ///
    /// Only the proxy body-drain paths call this in production. A `false`
    /// value is the fail-closed default for synthetic contexts and request
    /// shapes whose upload cannot be collected before `before_proxy`.
    #[inline]
    pub(crate) fn set_replay_request_body_empty_proven(&mut self, proven: bool) {
        self.replay_request_body_empty_proven = proven;
    }

    /// Whether the transport has proven an empty final pre-`before_proxy`
    /// request-body representation.
    #[inline]
    pub(crate) fn replay_request_body_empty_proven(&self) -> bool {
        self.replay_request_body_empty_proven
    }

    /// Record the `content-length` the HTTP/3 client declared, at admission
    /// (issue #7679). Only the H3 frontend calls this.
    #[inline]
    pub(crate) fn set_h3_wire_request_content_length(&mut self, declared: Option<u64>) {
        self.h3_wire_request_content_length = declared;
    }

    /// The client's own declared request `content-length` on HTTP/3, for the
    /// RFC 9114 §4.1.2 DATA-length check (`H3RequestBodyLength`).
    #[inline]
    pub(crate) fn h3_wire_request_content_length(&self) -> Option<u64> {
        self.h3_wire_request_content_length
    }

    /// Record the client's original request target after canonicalization
    /// changed it. Frontends call this once, at the boundary, immediately
    /// before overwriting [`Self::path`] with the canonical form.
    #[inline]
    pub(crate) fn set_raw_path_for_hmac(&mut self, raw_path: String) {
        self.raw_path = Some(hmac_auth::HmacWirePath::new(raw_path));
    }

    /// Record the client's wire method when a frontend rewrites
    /// [`Self::method`] (WebSocket Extended CONNECT → `GET`), so RFC 9421
    /// `@method` covers the method the client actually signed.
    #[inline]
    pub(crate) fn set_wire_method_for_hmac(&mut self, wire_method: String) {
        self.hmac_wire_method = Some(wire_method);
    }

    /// Record the frontend request line for RFC 9421 derivation: the wire
    /// method when it differs from [`Self::method`], and the request-target
    /// when [`hmac_auth::unreconstructible_request_target`] says the path and
    /// query cannot reproduce it. Allocates nothing for an ordinary request.
    pub(crate) fn record_wire_request_line_for_hmac(
        &mut self,
        wire_method: &str,
        version: http::Version,
        uri: &http::Uri,
    ) {
        if wire_method != self.method {
            self.hmac_wire_method = Some(wire_method.to_owned());
        }
        if let Some(target) = hmac_auth::unreconstructible_request_target(version, uri) {
            self.hmac_wire_request_target = Some(hmac_auth::HmacWirePath::new(target));
        }
    }

    /// Parse the raw query string into `self.query_params`. Keys and values are
    /// percent-decoded so plugins see human-readable strings. Parameters without
    /// `=` (e.g., `?flag`) are stored with an empty-string value.
    ///
    /// This is a one-time operation — subsequent calls are no-ops. The raw
    /// query string is intentionally retained for later security inspection.
    pub fn materialize_query_params(&mut self) {
        if self.query_params_materialized {
            return;
        }
        if let Some(raw) = self.raw_query_string.as_deref() {
            for pair in raw.split('&') {
                if pair.is_empty() {
                    continue;
                }
                let (k, v) = if let Some((k, v)) = pair.split_once('=') {
                    (k, v)
                } else {
                    (pair, "")
                };
                let decoded_k = percent_decode_str(k).decode_utf8_lossy();
                let decoded_v = percent_decode_str(v).decode_utf8_lossy();
                self.query_params
                    .insert(decoded_k.into_owned(), decoded_v.into_owned());
            }
        }
        self.query_params_materialized = true;
    }

    /// Collect mirror response metadata from every dispatched `request_mirror`
    /// instance on this request.
    ///
    /// Returns one entry per selected mirror attempt that completes or emits an
    /// explicit bounded failure/drop outcome. Sampled-out instances contribute
    /// nothing. Collection follows each mirror task/request lifetime and has no
    /// shorter independent cutoff. Callers on a client-visible response path
    /// must run this in a detached task.
    pub async fn collect_mirror_results(&self) -> Vec<MirrorResponseMeta> {
        let mut results = Vec::with_capacity(self.mirror_result_rxs.len());
        for rx in &self.mirror_result_rxs {
            if let Some(meta) = collect_mirror_result(rx.clone()).await {
                results.push(meta);
            }
        }
        results
    }

    /// Collect the first dispatched mirror result, if any.
    ///
    /// Prefer [`Self::collect_mirror_results`] when multiple instances may have
    /// dispatched. Kept for single-instance call sites and tests.
    pub async fn collect_mirror_result(&self) -> Option<MirrorResponseMeta> {
        collect_mirror_result(self.mirror_result_rxs.first()?.clone()).await
    }

    /// Record a mirror result receiver for one dispatched `request_mirror`
    /// instance. Does not replace earlier instance receivers.
    pub fn push_mirror_result_rx(
        &mut self,
        rx: tokio::sync::watch::Receiver<Option<MirrorResponseMeta>>,
    ) {
        self.mirror_result_rxs.push(rx);
    }

    /// Stage one `request_mirror` instance's pre-buffer admission decision.
    ///
    /// Called once per instance from the `authorize` phase. Replaces any
    /// earlier entry for the same instance so a repeated evaluation cannot
    /// accumulate two leases for one request.
    pub(crate) fn stage_request_mirror_admission(
        &mut self,
        admission: request_mirror::RequestMirrorAdmission,
    ) {
        self.request_mirror_admissions.stage(admission);
    }

    /// Whether the given `request_mirror` instance was admitted for this
    /// request and therefore needs the request body buffered.
    ///
    /// Read-only and idempotent: `should_buffer_request_body` is evaluated
    /// several times per request and must never advance the sampler or acquire
    /// capacity itself. It also keeps answering `true` after finalized request
    /// egress consumed the lease, preserving the stable per-request admission
    /// decision for any later observer.
    pub(crate) fn request_mirror_body_admitted(&self, instance_id: u64) -> bool {
        self.request_mirror_admissions.body_admitted(instance_id)
    }

    /// Take one instance's staged admission, transferring ownership of its
    /// permit and retained-byte lease to the caller. Returns `None` when the
    /// `authorize` phase never ran for this instance (direct plugin invocation
    /// in tests), which keeps finalized request egress self-sufficient. A
    /// repeated take yields the consumed marker, never a second lease.
    pub(crate) fn take_request_mirror_admission(
        &mut self,
        instance_id: u64,
    ) -> Option<request_mirror::RequestMirrorAdmission> {
        self.request_mirror_admissions.take(instance_id)
    }

    /// Return the stable authenticated identity for downstream policy and
    /// observability. Gateway-mapped Consumers take precedence over external
    /// identities emitted by plugins like `jwks_auth`.
    pub fn effective_identity(&self) -> Option<&str> {
        self.identified_consumer
            .as_ref()
            .map(|consumer| consumer.username.as_str())
            .or_else(|| meaningful_identity(self.authenticated_identity.as_deref()))
    }

    /// Namespace of [`Self::effective_identity`]: a mapped Consumer, or an
    /// unmapped external principal with its committed realm. Transaction
    /// summaries record it beside `consumer_username` so billing never keys on
    /// the collapsed display string (GHSA-q9vj-rf66-3j58).
    pub fn principal_origin(&self) -> Option<utils::principal::PrincipalOrigin> {
        utils::principal::PrincipalOrigin::of_request(self)
    }

    /// The summary's `(consumer_username, principal_origin)` pair, taken
    /// together so a builder that binds them to locals cannot carry one
    /// without the other.
    pub fn summary_identity(&self) -> (Option<String>, Option<utils::principal::PrincipalOrigin>) {
        (
            self.effective_identity().map(str::to_owned),
            self.principal_origin(),
        )
    }

    /// Verified realm of the committed external identity, if one was committed
    /// through the authentication boundary. See
    /// [`utils::auth_flow::ExternalIdentityRealm`].
    pub fn authenticated_identity_realm(&self) -> Option<utils::auth_flow::ExternalIdentityRealm> {
        self.authenticated_identity_realm
    }

    /// Contribute an authorization deadline observed by an admitting
    /// authentication or identity mechanism (issue #3816, GHSA-qqg9-3r2g-fh44).
    ///
    /// Earliest wins and the bound is monotonic: a later hook can only tighten
    /// it, never lengthen it, and `None` is a no-op rather than a reset. A
    /// long-lived second credential presented alongside a short-lived one
    /// therefore cannot widen the bound the short-lived one already
    /// established.
    pub fn observe_credential_deadline(&mut self, deadline: Option<tokio::time::Instant>) {
        let Some(deadline) = deadline else {
            return;
        };
        self.credential_deadline_at = Some(match self.credential_deadline_at {
            Some(existing) => existing.min(deadline),
            None => deadline,
        });
    }

    /// Whether an X.509-derived SPIFFE principal was admitted for this request.
    ///
    /// True only for a [`Self::peer_spiffe_id`] that `spiffe_identity` derived
    /// from the peer certificate, never for a pre-stamped kernel-attested or
    /// HBONE-asserted identity. This is the SPIFFE half of the
    /// authorization-lifetime authentication predicate.
    pub fn has_certificate_spiffe_principal(&self) -> bool {
        self.peer_spiffe_certificate_principal
    }

    /// The mesh source principal this request acts as: the caller principal
    /// `mesh_authz` honored from a ServiceWaypoint tunnel's outer trusted
    /// HBONE assertion when there is one, else the verified peer
    /// (`peer_spiffe_id`). Source-based routing and the outbound HBONE
    /// asserted source read this, so they follow the principal authorization
    /// evaluated (issue #7501).
    pub fn mesh_source_principal(&self) -> Option<&crate::identity::SpiffeId> {
        self.mesh_asserted_source_principal
            .as_ref()
            .or(self.peer_spiffe_id.as_ref())
    }

    /// Whether this request is a mesh CONNECT whose payload is relayed
    /// opaquely (see the `hbone_connect_relay` field).
    pub fn is_hbone_connect_relay(&self) -> bool {
        self.hbone_connect_relay
    }

    /// Mark this request as a mesh CONNECT whose payload is relayed opaquely.
    /// There is deliberately no way to clear the mark.
    pub fn mark_hbone_connect_relay(&mut self) {
        self.hbone_connect_relay = true;
    }

    /// Admit a certificate-derived peer SPIFFE principal together with the
    /// leaf's authorization deadline (GHSA-qqg9-3r2g-fh44).
    ///
    /// The identity and its temporal bound are set together and only together,
    /// so a SPIFFE-only policy chain can never hold an identity the lifetime
    /// machinery does not bound. Crate-private: only the certificate-derived
    /// extraction path may mark this provenance.
    ///
    /// `deadline` is `None` only when the leaf's own `notAfter` is further out
    /// than a monotonic `Instant` can represent (issue #5396). That is not an
    /// unbounded admission: the principal still marks the request
    /// authenticated, so `proxy::auth_lifetime` bounds it by the finite
    /// `FERRUM_AUTHENTICATED_STREAM_MAX_LIFETIME_SECONDS` fallback.
    pub(crate) fn admit_certificate_spiffe_principal(
        &mut self,
        id: crate::identity::SpiffeId,
        deadline: Option<tokio::time::Instant>,
    ) {
        self.peer_spiffe_id = Some(id);
        self.peer_spiffe_certificate_principal = true;
        self.observe_credential_deadline(deadline);
    }

    /// Return the gateway-mapped Consumer username for the backend assertion.
    ///
    /// Returns `None` when a plugin set the shared
    /// [`SUPPRESS_CONSUMER_IDENTITY_HEADERS_KEY`] marker (e.g.
    /// `ai_stream_router` routing to a third-party AI provider), so every
    /// backend-dispatch injection site (H1/H2, gRPC, WebSocket, native H3, H3
    /// WebSocket) skips the identity headers without leaking internal user
    /// identifiers to the external destination. The authenticated principal
    /// itself stays resolved — `effective_identity()` is unaffected, so rate
    /// limiting, logging, and policy plugins keep working.
    pub fn backend_consumer_username(&self) -> Option<&str> {
        if self.suppresses_backend_consumer_identity_headers() {
            return None;
        }
        self.identified_consumer
            .as_ref()
            .map(|consumer| consumer.username.as_str())
    }

    /// Return the external identity for its distinct backend header.
    pub fn backend_authenticated_identity(&self) -> Option<&str> {
        if self.suppresses_backend_consumer_identity_headers() || self.identified_consumer.is_some()
        {
            return None;
        }
        meaningful_identity(self.authenticated_identity_header.as_deref())
            .or_else(|| meaningful_identity(self.authenticated_identity.as_deref()))
    }

    /// Return the Consumer custom ID to forward to the backend, if a gateway
    /// Consumer was resolved. Suppressed together with
    /// [`Self::backend_consumer_username`] — see that method's contract.
    pub fn backend_consumer_custom_id(&self) -> Option<&str> {
        let custom_id = self
            .identified_consumer
            .as_ref()
            .and_then(|consumer| consumer.custom_id.as_deref())?;
        if self.suppresses_backend_consumer_identity_headers() {
            return None;
        }
        Some(custom_id)
    }

    /// Return the GeoIP country value to assert at the backend boundary.
    ///
    /// `geo_restriction` records this packed value privately when header
    /// injection is enabled. Backend dispatch strips every mutable
    /// `x-geo-country` value and restores only this lookup result.
    pub fn backend_geo_country(&self) -> Option<&str> {
        self.backend_geo_country
            .as_ref()
            .and_then(|country| std::str::from_utf8(country).ok())
    }

    pub(crate) fn set_backend_geo_country(&mut self, country: [u8; 2]) {
        self.backend_geo_country = Some(country);
    }

    /// Whether a plugin opted this request out of gateway consumer-identity
    /// header injection (`x-consumer-username` / `x-consumer-custom-id`).
    /// Checked only after a principal resolved, so unauthenticated requests
    /// pay no extra metadata lookup.
    pub(crate) fn suppresses_backend_consumer_identity_headers(&self) -> bool {
        self.metadata
            .get(SUPPRESS_CONSUMER_IDENTITY_HEADERS_KEY)
            .map(String::as_str)
            == Some("true")
    }
}

/// Shared metadata key a plugin sets to `"true"` to suppress gateway
/// consumer-identity header injection (`x-consumer-username` /
/// `x-consumer-custom-id`) toward the backend for this request. Used by
/// plugins that reroute a request to an external third party (e.g.
/// `ai_stream_router` provider overrides) where internal user identifiers
/// must not leak. All injection sites consume this via
/// [`RequestContext::backend_consumer_username`] /
/// [`RequestContext::backend_consumer_custom_id`].
pub const SUPPRESS_CONSUMER_IDENTITY_HEADERS_KEY: &str =
    "suppress_backend_consumer_identity_headers";

/// Separator used when materializing repeated request header field lines.
///
/// RFC 9113 §8.2.3 requires H2/H3 cookie crumbs to be reassembled with
/// `"; "`. Other repeated request fields use the standard comma-list form so
/// materialized plugin headers, backend forwarding, and `Connection`-listed
/// stripping all see the complete value set.
pub(crate) fn repeated_request_header_separator(name: &str) -> &'static str {
    if name.eq_ignore_ascii_case("cookie") {
        "; "
    } else {
        ", "
    }
}

fn dispatch_port_overrides_from_upstream(
    upstream: &Upstream,
) -> Option<HashMap<u16, ResolvedPortOverride>> {
    let overrides: HashMap<u16, ResolvedPortOverride> = upstream
        .port_overrides
        .iter()
        .filter_map(|(port, ovr)| {
            ResolvedPortOverride::from_upstream_override(ovr).map(|resolved| (*port, resolved))
        })
        .collect();
    if overrides.is_empty() {
        None
    } else {
        Some(overrides)
    }
}

/// Strip an HTTP auth scheme prefix from a header value using ASCII
/// case-insensitive matching. Returns the remaining credentials/token when the
/// scheme matches and a non-empty payload follows.
pub(crate) fn strip_auth_scheme<'a>(value: &'a str, scheme: &str) -> Option<&'a str> {
    let boundary = value.find(|c: char| c.is_ascii_whitespace())?;
    let (prefix, remainder) = value.split_at(boundary);
    if !prefix.eq_ignore_ascii_case(scheme) {
        return None;
    }

    let payload = remainder.trim_start_matches(|c: char| c.is_ascii_whitespace());
    (!payload.is_empty()).then_some(payload)
}

/// Result of a plugin execution.
#[derive(Debug)]
pub enum PluginResult {
    /// Continue to the next plugin/phase.
    Continue,
    /// Short-circuit: immediately return this response to the client.
    Reject {
        status_code: u16,
        body: String,
        headers: HashMap<String, String>,
    },
    /// Short-circuit with an arbitrary byte body.
    RejectBinary {
        status_code: u16,
        body: bytes::Bytes,
        headers: HashMap<String, String>,
    },
}

/// Preserve whether a request plugin produced its result or exhausted the
/// client RPC deadline so protocol writers can choose terminal write bias.
pub(crate) enum RequestPluginDeadlineResult {
    Completed(PluginResult),
    DeadlineExceeded,
}

impl RequestPluginDeadlineResult {
    pub(crate) fn into_plugin_result(self, ctx: &mut RequestContext) -> PluginResult {
        match self {
            Self::Completed(result) => result,
            Self::DeadlineExceeded => {
                ctx.mark_gateway_deadline_response_selected();
                grpc_deadline_exceeded_plugin_result()
            }
        }
    }
}

/// The composed absolute bound for one PRE-COMMITMENT response phase, captured
/// together with the authorization plan an expiry must be attributed against
/// (issue #3815).
///
/// Two very different owners can drive the same instant: the client's own
/// `grpc-timeout` (an RPC bound the client chose) and the admitted credential's
/// authorization lifetime (a gateway security decision). Collapsing them into
/// one `Option<Instant>` is what made every bounded phase synthesize
/// `grpc-status: 4 DEADLINE_EXCEEDED`, mark gateway/RPC deadline provenance,
/// and run ordinary rejection handling — blaming the plugin or the backend for
/// the gateway's own expiry, and letting a protected response head continue
/// toward commitment.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct PrecommitResponsePhaseBound {
    bound: crate::proxy::auth_lifetime::ComposedAuthBound,
}

impl PrecommitResponsePhaseBound {
    /// Compose one pre-commitment phase bound, deciding the winning owner where
    /// both instants are known.
    pub(crate) fn compose(
        protocol_deadline_at: Option<tokio::time::Instant>,
        authorization: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
    ) -> Self {
        Self {
            bound: crate::proxy::auth_lifetime::ComposedAuthBound::compose(
                protocol_deadline_at,
                authorization,
            ),
        }
    }

    /// The instant the awaited phase runs under: the earliest of the two.
    pub(crate) fn deadline(self) -> Option<tokio::time::Instant> {
        self.bound.deadline()
    }

    /// The admitted credential's absolute authorization deadline, whether or
    /// not it is the winning bound. This is what bounds work that a phase
    /// legitimately DETACHES at the client's own earlier RPC deadline, which
    /// would otherwise keep holding the cloned request context and the
    /// protected response body past the credential's lifetime.
    pub(crate) fn authorization_deadline_at(self) -> Option<tokio::time::Instant> {
        self.bound.authorization_deadline_at()
    }

    /// The winning bound, once the composed deadline has elapsed. `Some` only
    /// when the authorization lifetime is the bound that established it and
    /// that instant has actually elapsed.
    ///
    /// Attribution comes from the CAPTURED composition, never from re-reading
    /// the clock: a strictly earlier client `grpc-timeout` stays attributed to
    /// the client even when the phase was not polled again until after the
    /// later authorization deadline had also passed. A genuine tie still goes
    /// to authorization, matching the biased select-arm ordering every relay
    /// uses.
    pub(crate) fn expired_authorization(
        self,
    ) -> Option<crate::proxy::auth_lifetime::StreamAuthTermination> {
        self.bound.expired_authorization()
    }

    /// The credential's termination class once its authorization deadline
    /// has elapsed, whether or not it is the winning bound. Gates work that
    /// has not been polled yet; attribution of an ended phase stays with
    /// [`Self::expired_authorization`].
    pub(crate) fn elapsed_authorization(
        self,
    ) -> Option<crate::proxy::auth_lifetime::StreamAuthTermination> {
        self.bound.elapsed_authorization()
    }
}

/// Outcome of one awaited PRE-COMMITMENT response phase.
pub(crate) enum PrecommitPhaseResult<T> {
    /// The phase produced its own result inside the bound.
    Completed(T),
    /// The bound elapsed and the phase was CANCELLED. `Some` names the
    /// authorization termination class when the credential's lifetime is the
    /// winning bound; `None` means only the client's own RPC deadline elapsed.
    Expired(Option<crate::proxy::auth_lifetime::StreamAuthTermination>),
}

/// Await `future` under an optional absolute deadline, refusing to poll it
/// once that deadline has elapsed.
///
/// `tokio::time::timeout_at` (Tokio 1.52.3) polls its inner future before the
/// timer, so an already-elapsed bound still runs immediately-ready protected
/// work. This helper refuses first: an elapsed bound returns `Err` without
/// polling `future`, and a biased `sleep_until` arm wins an exact-deadline
/// tie. No deadline keeps the no-timer hot path.
///
/// Ownership of a fired bound is NOT decided here. The caller already captured
/// a typed composition and attributes from that; this returns only completion
/// vs bound-fired.
pub(crate) async fn await_deadline_first<F, T>(
    deadline: Option<tokio::time::Instant>,
    future: F,
) -> Result<T, ()>
where
    F: std::future::Future<Output = T>,
{
    let Some(deadline) = deadline else {
        return Ok(future.await);
    };
    if tokio::time::Instant::now() >= deadline {
        return Err(());
    }
    tokio::select! {
        biased;
        () = tokio::time::sleep_until(deadline) => Err(()),
        result = future => Ok(result),
    }
}

/// Await one pre-commitment response phase under its composed bound, keeping
/// the provenance of an expiry.
pub(crate) async fn await_precommit_response_phase<F, T>(
    bound: PrecommitResponsePhaseBound,
    future: F,
) -> PrecommitPhaseResult<T>
where
    F: std::future::Future<Output = T>,
{
    match await_deadline_first(bound.deadline(), future).await {
        Ok(value) => PrecommitPhaseResult::Completed(value),
        Err(()) => PrecommitPhaseResult::Expired(bound.expired_authorization()),
    }
}

/// The result [`await_precommit_response_phase`] would give a hook that a
/// dispatcher skipped because the plugin does not implement it
/// ([`Plugin::lifecycle_hooks`], issue #6615), computed without a boxed future
/// or a timer.
///
/// The skipped default completes immediately with `value`, but
/// [`await_deadline_first`] refuses an elapsed bound before polling, so an
/// undeclared hook still observes expiry exactly as calling the no-op did.
pub(crate) fn skipped_precommit_response_phase<T>(
    bound: PrecommitResponsePhaseBound,
    value: T,
) -> PrecommitPhaseResult<T> {
    match bound.deadline() {
        Some(deadline) if tokio::time::Instant::now() >= deadline => {
            PrecommitPhaseResult::Expired(bound.expired_authorization())
        }
        _ => PrecommitPhaseResult::Completed(value),
    }
}

impl PrecommitPhaseResult<PluginResult> {
    /// Resolve an awaited plugin phase into the result the caller must act on.
    ///
    /// * Completed — unchanged.
    /// * Client RPC deadline — unchanged: gateway deadline provenance is marked
    ///   and the canonical `grpc-status: 4` terminal is selected, so client
    ///   `grpc-timeout` behavior is byte for byte what it was.
    /// * Authorization lifetime — the request's shared termination latch is
    ///   recorded exactly once, NO gateway/RPC deadline provenance is marked
    ///   (the plugin and the backend are blameless), and the only terminal
    ///   selectable is the fixed pre-commitment authorization one.
    pub(crate) fn into_plugin_result(self, ctx: &mut RequestContext) -> PluginResult {
        match self {
            Self::Completed(result) => result,
            Self::Expired(Some(termination)) => {
                crate::proxy::settle_precommit_authorization_expiry(ctx, termination)
            }
            Self::Expired(None) => {
                ctx.mark_gateway_deadline_response_selected();
                grpc_deadline_exceeded_plugin_result()
            }
        }
    }
}

/// Await one request-phase plugin hook under the RPC's absolute deadline while
/// preserving typed deadline provenance for protocol-specific finalizers.
pub(crate) async fn await_request_plugin_deadline_with_provenance<F>(
    deadline: Option<tokio::time::Instant>,
    future: F,
) -> RequestPluginDeadlineResult
where
    F: std::future::Future<Output = PluginResult>,
{
    match await_grpc_deadline(deadline, future).await {
        Ok(result) => RequestPluginDeadlineResult::Completed(result),
        Err(()) => RequestPluginDeadlineResult::DeadlineExceeded,
    }
}

pub(crate) async fn await_grpc_deadline<F, T>(
    deadline: Option<tokio::time::Instant>,
    future: F,
) -> Result<T, ()>
where
    F: std::future::Future<Output = T>,
{
    let Some(deadline) = deadline else {
        return Ok(future.await);
    };
    tokio::time::timeout_at(deadline, future)
        .await
        .map_err(|_| ())
}

/// Canonical, fixed terminal for an admitted request whose authorization
/// lifetime elapsed BEFORE any response header was committed (issue #3815).
///
/// Every field is a compiled-in literal: no expiry value, claim, subject,
/// certificate field, issuer, or provider error can reach the client. gRPC
/// keeps its own semantics (`grpc-status: 16` UNAUTHENTICATED over an HTTP 200
/// trailers-only response); everything else gets the plain redacted `401`.
pub(crate) fn authorization_expired_plugin_result(
    is_grpc: bool,
    termination: crate::proxy::auth_lifetime::StreamAuthTermination,
) -> PluginResult {
    if is_grpc {
        return PluginResult::Reject {
            status_code: 200,
            body: String::new(),
            headers: HashMap::from([
                ("content-type".to_string(), "application/grpc".to_string()),
                (
                    "grpc-status".to_string(),
                    crate::proxy::auth_lifetime::AUTHORIZATION_EXPIRED_GRPC_STATUS_HEADER
                        .to_string(),
                ),
                (
                    "grpc-message".to_string(),
                    termination.grpc_message().to_string(),
                ),
            ]),
        };
    }
    PluginResult::Reject {
        status_code: 401,
        body: r#"{"error":"Unauthorized"}"#.to_string(),
        headers: HashMap::from([("content-type".to_string(), "application/json".to_string())]),
    }
}

pub(crate) fn grpc_deadline_exceeded_plugin_result() -> PluginResult {
    PluginResult::Reject {
        status_code: 200,
        body: String::new(),
        headers: HashMap::from([
            ("content-type".to_string(), "application/grpc".to_string()),
            (
                "grpc-status".to_string(),
                GATEWAY_DEADLINE_EXCEEDED_STATUS_HEADER.to_string(),
            ),
            (
                "grpc-message".to_string(),
                GATEWAY_DEADLINE_EXCEEDED_MESSAGE.to_string(),
            ),
        ]),
    }
}

/// Action returned by a [`ResponseStreamInspector`]'s per-chunk/end hooks
/// ([`ResponseStreamInspector::on_chunk`] / [`ResponseStreamInspector::on_end`]),
/// generalizing the WebSocket [`Plugin::on_ws_frame`] model to streaming HTTP
/// response bodies (e.g. SSE) that are never buffered.
///
/// Headers are already committed by the time a body streams, so enforcement on
/// a streamed response can only **truncate** — it cannot change the status or
/// retract bytes already sent downstream.
#[derive(Debug, Clone)]
pub enum ResponseStreamAction {
    /// Release these bytes downstream now. An empty `Bytes` means "hold /
    /// accumulate": emit nothing for this chunk because the plugin is buffering
    /// a window it has not yet cleared for release.
    Forward(bytes::Bytes),
    /// Stop the response stream: emit the optional final bytes (e.g. an SSE
    /// terminal error event) and then end the body. Already-sent bytes are
    /// unrecoverable, so this truncates the response in flight.
    Terminate(Option<bytes::Bytes>),
}

/// Semantic stage for a streaming-response inspector.
///
/// Protocol/provider adapters must run before policy inspectors regardless of
/// the plugins' request-side priorities: a guardrail can only evaluate the
/// representation the client will receive after provider-native framing has
/// been normalized. Ordering remains stable inside each stage, so configured
/// plugin priority and config order still control peers with the same role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ResponseStreamInspectorStage {
    /// Convert provider/protocol-native bytes into the client-visible format.
    Normalize,
    /// Inspect, enforce, audit, or otherwise consume client-visible bytes.
    Inspect,
}

/// A stateful, per-response inspector for a streaming (non-buffered) response
/// body, created by [`Plugin::response_stream_inspector`]. It **owns** its
/// window / accumulator state, so the same type works both inside the async H3
/// streaming loop and inside the detached task that drives the poll-based H1/H2
/// channel body (which cannot borrow the request `ctx`). The proxy drives it
/// chunk-by-chunk and relays the returned [`ResponseStreamAction`] bytes.
///
/// A call can be dropped while it waits: the route deadline or the authorization
/// lifetime of the response ends the stream, and the inspector with it.
///
/// # Terminal payloads
///
/// A `Terminate` payload never carries backend bytes that a later chained
/// inspector has not inspected. The only or last inspector may put bytes it
/// cleared ahead of its terminal event in the payload, since every inspector
/// already passed them. An inspector that a later one follows (see
/// [`Self::set_chained_client_line_open`]) must not: its payload reaches the
/// client around the later inspectors. To cut after bytes it cleared in the
/// same call, it returns them in `Forward` and defers the cut instead (see
/// [`Self::has_deferred_cut`]). The chain passes those bytes through every
/// later inspector, each flushed with [`Self::flush_before_cut`], before it
/// emits the terminal payload, so the client receives each cleared byte once,
/// inspected by every later inspector, followed by the terminal event. One
/// exception: a later inspector that another follows and that releases some
/// of those bytes, then cuts in its flush, has them dropped, since the
/// inspectors after it have not passed them.
#[allow(clippy::double_must_use)] // async-trait adds a bare #[must_use]
#[async_trait]
pub trait ResponseStreamInspector: Send {
    /// Stage used when composing multiple inspectors. Policy inspectors should
    /// keep the default; protocol/provider adapters override with
    /// [`ResponseStreamInspectorStage::Normalize`].
    fn stage(&self) -> ResponseStreamInspectorStage {
        ResponseStreamInspectorStage::Inspect
    }

    /// Inspect the next decoded chunk of the response body.
    ///
    /// The chunk is a shared buffer: an inspector that forwards it unchanged
    /// returns `Forward(chunk.clone())`, a reference-count bump, not a copy.
    async fn on_chunk(&mut self, chunk: &bytes::Bytes) -> ResponseStreamAction;

    /// Flush / inspect the trailing partial window at end of stream. The default
    /// forwards nothing.
    async fn on_end(&mut self) -> ResponseStreamAction {
        ResponseStreamAction::Forward(bytes::Bytes::new())
    }

    /// Flush at a cut that an earlier chained inspector deferred, once this
    /// inspector has received the bytes that inspector cleared: the stream
    /// ends with that cut, not with the backend's end. The chain calls this
    /// instead of [`Self::on_end`] and sends what it releases ahead of the
    /// terminal payload. An inspector that governs whole units at their end
    /// (such as a tool-call batch) should drop an unfinished one here rather
    /// than govern or release it, since the cut truncated it. The default is
    /// [`Self::on_end`].
    async fn flush_before_cut(&mut self) -> ResponseStreamAction {
        self.on_end().await
    }

    /// Called on inspectors that already saw bytes when a later inspector cuts
    /// the chain, and, once flushed, on the inspectors after one whose cut
    /// the chain deferred (see [`Self::has_deferred_cut`]). Inspectors can use
    /// this to discard pre-cut state that no longer represents the
    /// client-visible stream, or to record that the stream ended with a cut
    /// rather than complete.
    fn on_downstream_terminated(&mut self) {}

    /// Called by a chain before each hook on an inspector that a later
    /// inspector follows, with whether the bytes the chain already sent to the
    /// client end mid-line (the last is neither CR nor LF). That inspector's
    /// output is not what the client receives, and its `Terminate` payload
    /// reaches the client without passing the later inspectors, so the payload
    /// must not carry backend bytes. The default ignores it.
    fn set_chained_client_line_open(&mut self, _open: bool) {}

    /// Called once by a chain, before the first chunk, on a
    /// [`ResponseStreamInspectorStage::Inspect`] inspector that a normalizer
    /// runs ahead of. A normalizer releases uncoded text, so the backend's
    /// `Content-Encoding` does not describe the bytes this inspector receives.
    /// The default ignores it.
    fn set_input_normalized(&mut self) {}

    /// Whether the last hook call cut the stream after clearing the bytes it
    /// returned in `Forward`. Only an inspector that a later one follows
    /// defers a cut. The chain then runs those bytes through every later
    /// inspector, each flushed with [`Self::flush_before_cut`] and then told
    /// [`Self::on_downstream_terminated`], and ends the stream with what they
    /// released followed by [`Self::take_deferred_cut`]'s payload. A later
    /// inspector that cuts on those bytes wins. The default never defers.
    fn has_deferred_cut(&self) -> bool {
        false
    }

    /// Take the deferred cut's terminal payload (`None` for a cut without
    /// one), framed for a client whose received bytes end mid-line when
    /// `client_line_open`. Like any chained `Terminate` payload, it must not
    /// carry backend bytes.
    fn take_deferred_cut(&mut self, _client_line_open: bool) -> Option<bytes::Bytes> {
        None
    }

    /// Called immediately before the owning stream task publishes inspector
    /// completion to terminal hooks.
    ///
    /// Inspectors that use a drop-time ownership handoff can publish it here so
    /// [`Plugin::on_response_stream_terminated`] cannot race the inspector's
    /// ordinary field drop. The default is a no-op; this is not a per-chunk
    /// hook.
    fn on_before_drop(&mut self) {}
}

/// Compose the stream inspectors of several plugins into one, so a response with
/// more than one opted-in plugin (e.g. a global and a proxy-scoped
/// `ai_semantic_firewall` with different rules) runs them ALL, not just the
/// first — matching how every other response hook runs for every plugin.
///
/// Normalizers are stably ordered before inspectors; configured plugin order is
/// preserved within each stage. `None` if the list is empty; the single
/// inspector unchanged if there is one; otherwise a
/// [`ChainedResponseStreamInspector`].
pub fn chain_response_stream_inspectors(
    mut inspectors: Vec<Box<dyn ResponseStreamInspector>>,
) -> Option<Box<dyn ResponseStreamInspector>> {
    match inspectors.len() {
        0 => None,
        1 => inspectors.pop(),
        _ => {
            inspectors.sort_by_key(|inspector| inspector.stage());
            let normalizers = inspectors.partition_point(|inspector| {
                inspector.stage() == ResponseStreamInspectorStage::Normalize
            });
            if normalizers > 0 {
                for inspector in &mut inspectors[normalizers..] {
                    inspector.set_input_normalized();
                }
            }
            Some(Box::new(ChainedResponseStreamInspector {
                inspectors,
                client_line_open: false,
            }))
        }
    }
}

static NEXT_RESPONSE_STREAM_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
static NEXT_RESPONSE_STREAM_HANDOFF_ID: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(1);
const MAX_RESPONSE_STREAM_HANDOFFS_PER_REQUEST: usize = 256;

/// Allocate a process-unique key for one plugin instance's typed response
/// stream handoff.
pub fn allocate_response_stream_handoff_id() -> u64 {
    NEXT_RESPONSE_STREAM_HANDOFF_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

type ResponseStreamHandoffEntries = Vec<(u64, Arc<dyn Any + Send + Sync>)>;

struct ResponseStreamCompletion {
    completed: std::sync::atomic::AtomicBool,
    notify: tokio::sync::Notify,
    handoffs: std::sync::Mutex<ResponseStreamHandoffEntries>,
}

impl ResponseStreamCompletion {
    fn new() -> Self {
        Self {
            completed: std::sync::atomic::AtomicBool::new(false),
            notify: tokio::sync::Notify::new(),
            handoffs: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn publish<T: Any + Send + Sync>(&self, key: u64, value: Arc<T>) {
        let Ok(mut handoffs) = self.handoffs.lock() else {
            return;
        };
        if handoffs.iter().any(|(existing, _)| *existing == key) {
            return;
        }
        if handoffs.len() >= MAX_RESPONSE_STREAM_HANDOFFS_PER_REQUEST {
            return;
        }
        handoffs.push((key, value));
    }

    fn take<T: Any + Send + Sync>(&self, key: u64) -> Option<Arc<T>> {
        let value = {
            let mut handoffs = self.handoffs.lock().ok()?;
            let index = handoffs.iter().position(|(existing, _)| *existing == key)?;
            handoffs.swap_remove(index).1
        };
        Arc::downcast::<T>(value).ok()
    }

    fn complete(&self) {
        if !self
            .completed
            .swap(true, std::sync::atomic::Ordering::Release)
        {
            self.notify.notify_waiters();
        }
    }

    fn has_handoffs(&self) -> bool {
        self.handoffs
            .lock()
            .is_ok_and(|handoffs| !handoffs.is_empty())
    }

    async fn wait(&self) {
        loop {
            if self.completed.load(std::sync::atomic::Ordering::Acquire) {
                return;
            }
            let notified = self.notify.notified();
            if self.completed.load(std::sync::atomic::Ordering::Acquire) {
                return;
            }
            notified.await;
        }
    }
}

impl std::fmt::Debug for ResponseStreamCompletion {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ResponseStreamCompletion")
            .field(
                "completed",
                &self.completed.load(std::sync::atomic::Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

/// Cloneable, request-owned terminal-state handoff for response inspectors.
#[derive(Clone)]
pub struct ResponseStreamHandoff {
    completion: Arc<ResponseStreamCompletion>,
}

impl ResponseStreamHandoff {
    pub fn publish<T: Any + Send + Sync>(&self, key: u64, value: Arc<T>) {
        self.completion.publish(key, value);
    }

    pub fn take<T: Any + Send + Sync>(&self, key: u64) -> Option<Arc<T>> {
        self.completion.take(key)
    }
}

struct CompletionNotifyingInspector {
    inner: Box<dyn ResponseStreamInspector>,
    completion: Arc<ResponseStreamCompletion>,
}

#[async_trait]
impl ResponseStreamInspector for CompletionNotifyingInspector {
    fn stage(&self) -> ResponseStreamInspectorStage {
        self.inner.stage()
    }

    async fn on_chunk(&mut self, chunk: &bytes::Bytes) -> ResponseStreamAction {
        self.inner.on_chunk(chunk).await
    }

    async fn on_end(&mut self) -> ResponseStreamAction {
        self.inner.on_end().await
    }

    async fn flush_before_cut(&mut self) -> ResponseStreamAction {
        self.inner.flush_before_cut().await
    }

    fn on_downstream_terminated(&mut self) {
        self.inner.on_downstream_terminated();
    }

    fn set_chained_client_line_open(&mut self, open: bool) {
        self.inner.set_chained_client_line_open(open);
    }

    fn set_input_normalized(&mut self) {
        self.inner.set_input_normalized();
    }

    fn has_deferred_cut(&self) -> bool {
        self.inner.has_deferred_cut()
    }

    fn take_deferred_cut(&mut self, client_line_open: bool) -> Option<bytes::Bytes> {
        self.inner.take_deferred_cut(client_line_open)
    }
}

impl Drop for CompletionNotifyingInspector {
    fn drop(&mut self) {
        // Publish inspector-owned terminal handoffs before waking terminal
        // hooks. Rust drops fields only after this Drop implementation returns,
        // which is too late for inspectors whose fallback correlation is
        // intentionally created at task termination.
        self.inner.on_before_drop();
        self.completion.complete();
    }
}

/// Resolve and compose the inspectors for one streaming response.
///
/// The common path is allocation-free: when no plugin opts into response
/// streaming hooks this returns immediately. The correlation id is assigned
/// only on the opted-in path, and is removed again when every plugin factory
/// declines the concrete response, so terminal hooks cannot mistake an
/// uninspected stream for one with pending write-back state.
///
/// This self-contained variant (which runs its own `requires_response_stream_hooks`
/// scan) is now used only by external test crates; every gateway hot path resolves
/// the capability through the `PluginCache` and calls
/// [`create_response_stream_inspector_for_enabled_plugins`] directly.
#[doc(hidden)]
pub fn create_response_stream_inspector(
    plugins: &[Arc<dyn Plugin>],
    ctx: &mut RequestContext,
    response_status: u16,
    content_type: Option<&str>,
) -> Option<Box<dyn ResponseStreamInspector>> {
    if !plugins
        .iter()
        .any(|plugin| plugin.requires_response_stream_hooks())
    {
        return None;
    }

    create_response_stream_inspector_for_enabled_plugins(
        plugins,
        ctx,
        response_status,
        content_type,
    )
}

/// Resolve inspectors after the caller has checked the PluginCache's
/// precomputed response-stream-hooks capability.
///
/// Unlike [`create_response_stream_inspector`], this skips the redundant
/// per-response capability scan. Request hot paths must use this entry point
/// behind `PluginCacheRequestView::requires_response_stream_hooks()`.
pub(crate) fn create_response_stream_inspector_for_enabled_plugins(
    plugins: &[Arc<dyn Plugin>],
    ctx: &mut RequestContext,
    response_status: u16,
    content_type: Option<&str>,
) -> Option<Box<dyn ResponseStreamInspector>> {
    notify_response_stream_selected(plugins, ctx, response_status, content_type);

    ctx.response_stream_id =
        Some(NEXT_RESPONSE_STREAM_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
    let completion = Arc::new(ResponseStreamCompletion::new());
    // Factories receive `&RequestContext`, so publish the request-owned handoff
    // before invoking them. It is cleared again below when every factory
    // declines the concrete response and none left a value for its terminal hook.
    ctx.response_stream_completion = Some(Arc::clone(&completion));
    let inspectors: Vec<_> = plugins
        .iter()
        .filter_map(|plugin| plugin.response_stream_inspector(ctx, response_status, content_type))
        .collect();
    let inspector = chain_response_stream_inspectors(inspectors);
    if let Some(inspector) = inspector {
        Some(Box::new(CompletionNotifyingInspector {
            inner: inspector,
            completion,
        }))
    } else {
        ctx.response_stream_id = None;
        if completion.has_handoffs() {
            // No inspector will wake the terminal hooks.
            completion.complete();
        } else {
            ctx.response_stream_completion = None;
        }
        None
    }
}

/// Notify opted-in plugins that the final response will use a streaming body,
/// even when the concrete transport cannot attach a chunk inspector.
#[doc(hidden)]
pub fn notify_response_stream_selected(
    plugins: &[Arc<dyn Plugin>],
    ctx: &RequestContext,
    response_status: u16,
    content_type: Option<&str>,
) {
    for plugin in plugins
        .iter()
        .filter(|plugin| plugin.requires_response_stream_hooks())
    {
        plugin.on_response_stream_selected(ctx, response_status, content_type);
    }
}

pub(crate) async fn wait_for_response_stream_inspector(ctx: &RequestContext) {
    if let Some(completion) = &ctx.response_stream_completion {
        completion.wait().await;
    }
}

pub(crate) fn clear_response_stream_inspector_state(ctx: &mut RequestContext) {
    ctx.response_stream_id = None;
    ctx.response_stream_completion = None;
}

/// Run the final response-header phase over the response the proxy actually
/// selected.
///
/// This is the last point at which the client-visible response headers are
/// complete and no longer speculative: every `after_proxy` hook has run and
/// accepted, retry selection is finished, and the same call happens whether the
/// body will be streamed or buffered. Plugins whose only remaining work is
/// decidable from status + headers own it here instead of hiding it behind a
/// buffered-body hook that never runs for a streaming response
/// (GHSA-pwcm-6rh8-f2gh).
///
/// Deliberately non-rejecting and synchronous: it exists to let a plugin
/// *complete* a decision it already made, not to introduce a new terminal
/// boundary after the response has been shaped.
pub(crate) fn run_final_response_header_hooks(
    plugins: &[Arc<dyn Plugin>],
    ctx: &mut RequestContext,
    response_status: u16,
    response_headers: &HashMap<String, String>,
) {
    for plugin in plugins {
        plugin.on_final_response_headers(ctx, response_status, response_headers);
    }
}

/// Decide whether a response-body producer may be invoked, and why not.
///
/// This is the shared precondition for BOTH buffered producer phases
/// (`normalize_response_body_for_inspection` and
/// `transform_buffered_response_body_with_deadline`), so the two cannot drift
/// (GHSA-pwcm-6rh8-f2gh):
///
/// * a plugin that cannot produce is invoked with no window on its account;
/// * a plugin that can produce is invoked ONLY once a full covering window has
///   been re-established. The refill happens here, immediately before the
///   invocation and after the previous replacement was installed (which dropped
///   the body it replaced), so the old body and a fresh full window are never
///   both charged;
/// * a plugin whose replacement-allocation contract the gateway cannot prove is
///   not invoked at all — invoking it is what would let it allocate without a
///   bound.
///
/// `None` means invoke. `Some(reason)` is a fixed-cardinality refusal reason
/// safe to log: it names no route, header, credential, or response content.
pub(crate) fn admit_response_body_producer(
    production: ResponseBodyProduction,
    window: Option<&mut crate::proxy::response_buffer_budget::ResponseTransformWindow<'_>>,
) -> Option<&'static str> {
    match production {
        ResponseBodyProduction::Never => None,
        ResponseBodyProduction::BoundedByRetainedCeiling => match window {
            Some(window) => {
                if window.ensure_covering_window() {
                    None
                } else {
                    Some(PRODUCER_REFUSED_WINDOW_UNAVAILABLE)
                }
            }
            None => Some(PRODUCER_REFUSED_WINDOW_UNAVAILABLE),
        },
        ResponseBodyProduction::Undeclared => Some(PRODUCER_REFUSED_UNDECLARED_CONTRACT),
    }
}

/// A full covering retained-response window could not be re-established, so the
/// producer was not invoked.
pub(crate) const PRODUCER_REFUSED_WINDOW_UNAVAILABLE: &str = "retained_window_unavailable";

/// The plugin declares no bounded replacement-allocation contract, so invoking
/// it could allocate outside the aggregate cap.
pub(crate) const PRODUCER_REFUSED_UNDECLARED_CONTRACT: &str = "undeclared_replacement_contract";

/// Run buffered provider/protocol normalizers before response-body policy
/// inspection. Returns whether any plugin replaced the bytes.
///
/// This is shared by the H1/H2 and all buffered H3 bridge/native paths so a
/// frontend protocol cannot change which representation guardrails inspect.
///
/// `response_status` is `&mut` because a normalizer's replacement can be refused
/// by the aggregate retained-response budget, and that refusal must produce the
/// gateway's own overload response rather than the backend's status over a body
/// the client is not receiving (GHSA-pwcm-6rh8-f2gh).
pub async fn normalize_response_body_for_inspection(
    plugins: &[Arc<dyn Plugin>],
    ctx: &mut RequestContext,
    response_status: &mut u16,
    response_headers: &mut HashMap<String, String>,
    response_body: &mut bytes::Bytes,
    initial_response_header_policy_plugins: &[Arc<dyn Plugin>],
) -> bool {
    let response_status_in = *response_status;
    // Seed provenance before the rewrite gate: a status that forbids body
    // rewrites can still be replaced by the request's gRPC deadline, and an
    // unseeded provenance strips every header from that replacement.
    ctx.ensure_buffered_deadline_response_header_provenance(response_headers);
    // An already-exceeded RPC deadline owns the client-visible outcome. Opening
    // a retained-response window first would compete for the process-wide
    // aggregate budget and, under concurrent load, could install RESOURCE_EXHAUSTED
    // instead of DEADLINE_EXCEEDED — losing the authoritative status and, on
    // gRPC-Web, the deadline trailer frame (GHSA-pwcm-6rh8-f2gh).
    if ctx
        .grpc_deadline_at()
        .is_some_and(|deadline| tokio::time::Instant::now() >= deadline)
    {
        let owned_grpc_web_response_content_type =
            crate::plugins::grpc_web::retained_response_content_type(ctx).map(str::to_owned);
        *response_status = crate::proxy::replace_buffered_grpc_response_with_deadline(
            ctx,
            owned_grpc_web_response_content_type.as_deref(),
            response_headers,
            response_body,
            initial_response_header_policy_plugins,
        )
        .as_u16();
        return true;
    }
    if !response_body_rewrite_allowed(response_status_in) {
        return false;
    }
    let content_type = response_headers.get("content-type").cloned();
    // A normalizer allocates its replacement itself, so the blocks that will pay
    // for that allocation are reserved BEFORE the first hook can run — a charge
    // taken after the fact would let arbitrarily many concurrent replacements
    // exist outside the aggregate cap. The window is sized to this response's
    // retained ceiling, and each accepted replacement transfers its covering
    // blocks out of it (GHSA-pwcm-6rh8-f2gh).
    //
    // Only a chain that can actually produce pays for one. A window is a whole
    // per-response ceiling held for the length of the phase, so opening one for
    // a chain of validators/header-only plugins would halve the buffered
    // concurrency the aggregate budget supports for no bound gained. A plugin
    // that produces WITHOUT being declared has no window to charge out of and is
    // refused below, so the optimisation is fail-closed rather than trusting.
    let mut window = if plugins.iter().any(|plugin| {
        plugin
            .response_body_production()
            .may_replace_response_body()
    }) {
        let ceiling = ctx.effective_max_response_body_size_bytes();
        match crate::proxy::response_buffer_budget::ResponseTransformWindow::open(ceiling) {
            Some(window) => Some(window),
            None => {
                tracing::warn!(
                    "Response normalization refused: aggregate retained-response budget exhausted"
                );
                crate::proxy::replace_buffered_response_with_capacity_refusal(
                    ctx,
                    response_status,
                    response_headers,
                    response_body,
                    initial_response_header_policy_plugins,
                );
                return true;
            }
        }
    } else {
        None
    };
    let mut normalized = false;
    for plugin in plugins {
        // Precondition, checked immediately before every producer invocation and
        // never after an allocation: an out-of-tree plugin that could rewrite
        // the body without declaring a bounded construction contract is refused
        // rather than invoked, and a producer is only invoked once a FULL
        // covering window has been re-established over the body it will read
        // from. `ensure_covering_window` runs here (not inside `charge`) because
        // the previous replacement has by now been installed and the body it
        // replaced has dropped its charge — refilling any earlier would hold
        // both at once.
        let production = plugin.response_body_production();
        if let Some(reason) = admit_response_body_producer(production, window.as_mut()) {
            tracing::warn!(
                plugin = plugin.name(),
                reason,
                "Response normalization refused before invoking the producer"
            );
            crate::proxy::replace_buffered_response_with_capacity_refusal(
                ctx,
                response_status,
                response_headers,
                response_body,
                initial_response_header_policy_plugins,
            );
            return true;
        }
        let deadline = ctx.grpc_deadline_at();
        let body = match await_grpc_deadline(
            deadline,
            plugin.normalize_response_body_with_context(
                ctx,
                response_status_in,
                response_body,
                content_type.as_deref(),
                response_headers,
            ),
        )
        .await
        {
            Ok(body) => body,
            Err(()) => {
                let owned_grpc_web_response_content_type =
                    crate::plugins::grpc_web::retained_response_content_type(ctx)
                        .map(str::to_owned);
                let grpc_web_response_content_type =
                    owned_grpc_web_response_content_type.as_deref();
                crate::proxy::replace_buffered_grpc_response_with_deadline(
                    ctx,
                    grpc_web_response_content_type,
                    response_headers,
                    response_body,
                    initial_response_header_policy_plugins,
                );
                normalized = true;
                break;
            }
        };
        // A status selected by this normalizer applies only to the replacement
        // it produced, so it is consumed on every pass and honored only below,
        // once that replacement is installed.
        let selected_status = ctx.normalized_response_status.take();
        if let Some(body) = body {
            // A normalizer installs a DIFFERENT allocation than the one the
            // collector charged, so the replacement carries its OWN charge,
            // transferred out of the window reserved above and attached to the
            // replacement allocation rather than to this request: the permit is
            // returned when the last handle to those bytes drops, wherever they
            // end up (GHSA-pwcm-6rh8-f2gh). A replacement larger than the
            // window — i.e. larger than this response's retained ceiling — is
            // refused for the same reason a backend body that size would be.
            //
            // Refusal fails closed through the SAME gateway-authored terminal
            // machinery the deadline and representation-error replacements use,
            // so a gRPC-Web refusal is body-framed and no header describing the
            // discarded representation survives.
            //
            // A plugin declared as a non-producer that returned bytes anyway is
            // refused per plugin, not per chain: a producing peer may have
            // opened a window this plugin never reserved for, and installing
            // its bytes there would honour a contract it declared it does not
            // have. A pure-Never chain, which opens no window at all, is refused
            // here the same way.
            let body_len = body.len();
            if !production.may_replace_response_body() {
                tracing::warn!(
                    plugin = plugin.name(),
                    replacement_bytes = body_len,
                    "Response normalization refused: a plugin declared as a non-producer \
                     returned a replacement body"
                );
                crate::proxy::replace_buffered_response_with_capacity_refusal(
                    ctx,
                    response_status,
                    response_headers,
                    response_body,
                    initial_response_header_policy_plugins,
                );
                return true;
            }
            let Some(charged) = window.as_mut().and_then(|window| window.charge(body)) else {
                tracing::warn!(
                    plugin = plugin.name(),
                    replacement_bytes = body_len,
                    "Response normalization refused: replacement body is not covered by a \
                     reserved retained-response window"
                );
                crate::proxy::replace_buffered_response_with_capacity_refusal(
                    ctx,
                    response_status,
                    response_headers,
                    response_body,
                    initial_response_header_policy_plugins,
                );
                return true;
            };
            response_headers.insert("content-length".to_string(), body_len.to_string());
            *response_body = charged;
            if let Some(status) = selected_status {
                *response_status = status;
            }
            normalized = true;
        }
        ctx.record_deadline_response_header_mutations(response_headers);
    }
    normalized
}

/// Pipes each chunk through a chain of [`ResponseStreamInspector`]s: inspector
/// *i*'s `Forward` output is the input to inspector *i+1*, so each plugin sees
/// the (frame-aligned) bytes its predecessors released. Policy-inspector
/// `Terminate` actions short-circuit and cut the stream. A normalizer's terminal
/// payload is different: it is the final client-visible window, so it is passed
/// through every downstream inspector and their end-of-stream flushes before
/// the chain returns `Terminate`. A policy cut drops what earlier inspectors
/// released in the same call, since the cutting and later inspectors have not
/// passed it; bytes the last inspector released earlier in the same call leave
/// ahead of its terminal payload. An inspector that cuts after clearing bytes
/// defers its cut instead: those bytes pass every later inspector and their
/// flushes before the cut, then its terminal payload follows what they
/// released, unless a later inspector cuts first. The chain tracks whether the
/// bytes it sent end mid-line and tells each inspector that a later one
/// follows, so a cut there frames its terminal payload after what the client
/// actually received.
struct ChainedResponseStreamInspector {
    inspectors: Vec<Box<dyn ResponseStreamInspector>>,
    /// Whether the bytes this chain returned so far end mid-line.
    client_line_open: bool,
}

/// How the stream ended ahead of a chain flush.
#[derive(Clone, Copy)]
enum ChainFlushEnd {
    /// The backend stream ended; the flush forwards what it released.
    Eof,
    /// A normalizer ended the stream with its final window.
    Normalized,
    /// The inspector at this index cut after clearing the flushed bytes and
    /// deferred its terminal payload.
    Cut(usize),
}

impl ChainFlushEnd {
    /// The end after a normalizer terminates; a deferred cut still stands.
    fn normalized(self) -> Self {
        match self {
            Self::Eof => Self::Normalized,
            end => end,
        }
    }
}

#[async_trait]
impl ResponseStreamInspector for ChainedResponseStreamInspector {
    async fn on_chunk(&mut self, chunk: &bytes::Bytes) -> ResponseStreamAction {
        let action = self.chunk_through(chunk).await;
        self.note_sent(&action);
        action
    }

    async fn on_end(&mut self) -> ResponseStreamAction {
        // Flush each inspector in order; bytes flushed by inspector *i* are fed to
        // inspector *i+1* as a final chunk before *i+1* is itself flushed.
        let action = self
            .flush_from(0, bytes::Bytes::new(), ChainFlushEnd::Eof)
            .await;
        self.note_sent(&action);
        action
    }

    fn on_before_drop(&mut self) {
        for inspector in &mut self.inspectors {
            inspector.on_before_drop();
        }
    }
}

impl ChainedResponseStreamInspector {
    async fn chunk_through(&mut self, chunk: &bytes::Bytes) -> ResponseStreamAction {
        // The first inspector reads the caller's chunk; each later one reads
        // what the previous inspector released. Both are shared buffers, so
        // handing them on never copies bytes.
        let mut released: Option<bytes::Bytes> = None;
        for index in 0..self.inspectors.len() {
            let input: &bytes::Bytes = released.as_ref().unwrap_or(chunk);
            if input.is_empty() {
                // An upstream inspector is holding this window; nothing yet for
                // the rest of the chain to see.
                return ResponseStreamAction::Forward(bytes::Bytes::new());
            }
            self.prime(index);
            match self.inspectors[index].on_chunk(input).await {
                ResponseStreamAction::Forward(out) => released = Some(out),
                ResponseStreamAction::Terminate(final_bytes)
                    if self.inspectors[index].stage()
                        == ResponseStreamInspectorStage::Normalize =>
                {
                    self.notify_prior_downstream_terminated(index);
                    let carry = final_bytes.unwrap_or_default();
                    return self
                        .flush_from(index + 1, carry, ChainFlushEnd::Normalized)
                        .await;
                }
                terminate @ ResponseStreamAction::Terminate(_) => {
                    self.notify_prior_downstream_terminated(index);
                    return terminate;
                }
            }
            if self.inspectors[index].has_deferred_cut() {
                self.notify_prior_downstream_terminated(index);
                let carry = released.take().unwrap_or_default();
                return self
                    .flush_from(index + 1, carry, ChainFlushEnd::Cut(index))
                    .await;
            }
        }
        // A chain always holds at least one inspector, so `released` is set.
        ResponseStreamAction::Forward(released.unwrap_or_else(|| chunk.clone()))
    }

    /// Flush inspectors `from..` as the end of the stream: each receives
    /// `carry`, what the inspectors before it released, as a final chunk, and
    /// is then flushed, with [`ResponseStreamInspector::flush_before_cut`]
    /// once an earlier inspector deferred a cut. `end` says how the stream
    /// ended ahead of `from`.
    async fn flush_from(
        &mut self,
        from: usize,
        mut carry: bytes::Bytes,
        mut end: ChainFlushEnd,
    ) -> ResponseStreamAction {
        for index in from..self.inspectors.len() {
            let stage = self.inspectors[index].stage();
            let mut released = bytes::BytesMut::new();
            if !carry.is_empty() {
                self.prime(index);
                match self.inspectors[index].on_chunk(&carry).await {
                    ResponseStreamAction::Forward(out) => released.extend_from_slice(&out),
                    ResponseStreamAction::Terminate(final_bytes)
                        if stage == ResponseStreamInspectorStage::Normalize =>
                    {
                        self.notify_prior_downstream_terminated(index);
                        end = end.normalized();
                        carry = final_bytes.unwrap_or_default();
                        continue;
                    }
                    terminate @ ResponseStreamAction::Terminate(_) => {
                        self.notify_prior_downstream_terminated(index);
                        return terminate;
                    }
                }
                if self.inspectors[index].has_deferred_cut() {
                    // Its cut follows what it just released; it has nothing
                    // left to flush.
                    self.notify_prior_downstream_terminated(index);
                    end = ChainFlushEnd::Cut(index);
                    carry = released.freeze();
                    continue;
                }
            }
            self.prime(index);
            let flushed = match end {
                ChainFlushEnd::Cut(_) => self.inspectors[index].flush_before_cut().await,
                _ => self.inspectors[index].on_end().await,
            };
            match flushed {
                ResponseStreamAction::Forward(out) => released.extend_from_slice(&out),
                ResponseStreamAction::Terminate(final_bytes)
                    if stage == ResponseStreamInspectorStage::Normalize =>
                {
                    self.notify_prior_downstream_terminated(index);
                    end = end.normalized();
                    if let Some(final_bytes) = final_bytes {
                        released.extend_from_slice(&final_bytes);
                    }
                    carry = released.freeze();
                    continue;
                }
                terminate @ ResponseStreamAction::Terminate(_) => {
                    self.notify_prior_downstream_terminated(index);
                    return self.cut_after_last_released(index, released, terminate);
                }
            }
            if self.inspectors[index].has_deferred_cut() {
                self.notify_prior_downstream_terminated(index);
                end = ChainFlushEnd::Cut(index);
            }
            carry = released.freeze();
        }
        match end {
            ChainFlushEnd::Eof => ResponseStreamAction::Forward(carry),
            ChainFlushEnd::Normalized if carry.is_empty() => ResponseStreamAction::Terminate(None),
            ChainFlushEnd::Normalized => ResponseStreamAction::Terminate(Some(carry)),
            ChainFlushEnd::Cut(owner) => self.emit_deferred_cut(owner, carry),
        }
    }

    /// Tell inspector `index` whether the client's line is open when a later
    /// inspector still sees its output.
    fn prime(&mut self, index: usize) {
        if index + 1 < self.inspectors.len() {
            self.inspectors[index].set_chained_client_line_open(self.client_line_open);
        }
    }

    /// Record whether `action` leaves the client mid-line.
    fn note_sent(&mut self, action: &ResponseStreamAction) {
        if let ResponseStreamAction::Forward(bytes) = action
            && let Some(&last) = bytes.last()
        {
            self.client_line_open = !matches!(last, b'\n' | b'\r');
        }
    }

    /// A policy cut from the last inspector's `on_end` follows `released`, the
    /// bytes its `on_chunk` released in the same call. Every inspector cleared
    /// them and the cutting one framed its payload after them, so they leave
    /// first, even when the cut has no payload of its own; an earlier
    /// inspector's release has not passed the later ones and stays dropped.
    fn cut_after_last_released(
        &self,
        index: usize,
        mut released: bytes::BytesMut,
        action: ResponseStreamAction,
    ) -> ResponseStreamAction {
        match action {
            ResponseStreamAction::Terminate(final_bytes)
                if index + 1 == self.inspectors.len() && !released.is_empty() =>
            {
                if let Some(final_bytes) = final_bytes {
                    released.extend_from_slice(&final_bytes);
                }
                ResponseStreamAction::Terminate(Some(released.freeze()))
            }
            action => action,
        }
    }

    /// End the stream with `carry`, what every inspector after `owner`
    /// released of the bytes it cleared before its deferred cut, followed by
    /// that cut's terminal payload framed after what the client then holds.
    /// The inspectors after `owner`, now flushed, learn that the stream ended
    /// with a cut rather than complete. Allocates only here, on a cut.
    fn emit_deferred_cut(&mut self, owner: usize, carry: bytes::Bytes) -> ResponseStreamAction {
        for inspector in &mut self.inspectors[owner + 1..] {
            inspector.on_downstream_terminated();
        }
        let client_line_open = match carry.last() {
            Some(&last) => !matches!(last, b'\n' | b'\r'),
            None => self.client_line_open,
        };
        let payload = self.inspectors[owner].take_deferred_cut(client_line_open);
        match payload {
            None if carry.is_empty() => ResponseStreamAction::Terminate(None),
            None => ResponseStreamAction::Terminate(Some(carry)),
            Some(payload) if carry.is_empty() => ResponseStreamAction::Terminate(Some(payload)),
            Some(payload) => {
                let mut out = bytes::BytesMut::with_capacity(carry.len() + payload.len());
                out.extend_from_slice(&carry);
                out.extend_from_slice(&payload);
                ResponseStreamAction::Terminate(Some(out.freeze()))
            }
        }
    }

    fn notify_prior_downstream_terminated(&mut self, index: usize) {
        for inspector in &mut self.inspectors[..index] {
            inspector.on_downstream_terminated();
        }
    }
}

#[cfg(test)]
mod chained_inspector_tests {
    //! Focused tests for [`ChainedResponseStreamInspector`]'s threading — the
    //! struct is private, so these stay inline. The non-trivial part is `on_end`,
    //! where one inspector's flushed bytes must pass through the next inspector's
    //! `on_chunk` AND `on_end` before being released.
    use super::*;

    /// Passes chunks through unchanged; emits `tag` once at end-of-stream.
    struct TagAtEnd {
        tag: &'static str,
    }
    #[async_trait]
    impl ResponseStreamInspector for TagAtEnd {
        async fn on_chunk(&mut self, chunk: &bytes::Bytes) -> ResponseStreamAction {
            ResponseStreamAction::Forward(chunk.clone())
        }
        async fn on_end(&mut self) -> ResponseStreamAction {
            ResponseStreamAction::Forward(bytes::Bytes::copy_from_slice(self.tag.as_bytes()))
        }
    }

    /// Cuts immediately on the first chunk.
    struct CutNow;
    #[async_trait]
    impl ResponseStreamInspector for CutNow {
        async fn on_chunk(&mut self, _chunk: &bytes::Bytes) -> ResponseStreamAction {
            ResponseStreamAction::Terminate(Some(bytes::Bytes::from_static(b"CUT")))
        }
    }

    /// Emits a final normalized window and asks the driver to stop upstream.
    struct NormalizeAndCut;
    #[async_trait]
    impl ResponseStreamInspector for NormalizeAndCut {
        fn stage(&self) -> ResponseStreamInspectorStage {
            ResponseStreamInspectorStage::Normalize
        }

        async fn on_chunk(&mut self, _chunk: &bytes::Bytes) -> ResponseStreamAction {
            ResponseStreamAction::Terminate(Some(bytes::Bytes::from_static(b"FINAL")))
        }
    }

    /// Passes chunks through unchanged; cuts at end-of-stream with `payload`.
    struct CutAtEnd {
        payload: Option<&'static [u8]>,
    }
    #[async_trait]
    impl ResponseStreamInspector for CutAtEnd {
        async fn on_chunk(&mut self, chunk: &bytes::Bytes) -> ResponseStreamAction {
            ResponseStreamAction::Forward(chunk.clone())
        }
        async fn on_end(&mut self) -> ResponseStreamAction {
            ResponseStreamAction::Terminate(self.payload.map(bytes::Bytes::from_static))
        }
    }

    /// Holds everything (never releases) — Forward(empty).
    struct HoldAll;
    #[async_trait]
    impl ResponseStreamInspector for HoldAll {
        async fn on_chunk(&mut self, _chunk: &bytes::Bytes) -> ResponseStreamAction {
            ResponseStreamAction::Forward(bytes::Bytes::new())
        }
    }

    fn forwarded(action: ResponseStreamAction) -> bytes::Bytes {
        match action {
            ResponseStreamAction::Forward(b) => b,
            ResponseStreamAction::Terminate(_) => panic!("expected Forward, got Terminate"),
        }
    }

    #[tokio::test]
    async fn single_inspector_is_returned_unwrapped() {
        let chain = chain_response_stream_inspectors(vec![Box::new(TagAtEnd { tag: "A" })]);
        assert!(chain.is_some());
        // len 0 -> None
        assert!(chain_response_stream_inspectors(vec![]).is_none());
    }

    #[tokio::test]
    async fn on_chunk_threads_through_all_and_on_end_carries() {
        let mut chain = chain_response_stream_inspectors(vec![
            Box::new(TagAtEnd { tag: "A" }),
            Box::new(TagAtEnd { tag: "B" }),
        ])
        .expect("two inspectors chain");
        // A chunk passes through both unchanged.
        assert_eq!(
            &forwarded(chain.on_chunk(&bytes::Bytes::from_static(b"hi")).await)[..],
            b"hi"
        );
        // on_end: A flushes "A" -> fed through B.on_chunk ("A") -> then B flushes
        // "B"; result is "A" ++ "B".
        assert_eq!(&forwarded(chain.on_end().await)[..], b"AB");
    }

    #[tokio::test]
    async fn first_terminate_short_circuits() {
        let mut chain = chain_response_stream_inspectors(vec![
            Box::new(CutNow),
            Box::new(TagAtEnd { tag: "B" }),
        ])
        .expect("chain");
        assert!(matches!(
            chain.on_chunk(&bytes::Bytes::from_static(b"x")).await,
            ResponseStreamAction::Terminate(Some(_))
        ));
    }

    #[tokio::test]
    async fn normalizer_terminal_window_reaches_downstream_inspector_and_flush() {
        let mut chain = chain_response_stream_inspectors(vec![
            Box::new(TagAtEnd { tag: "B" }),
            Box::new(NormalizeAndCut),
        ])
        .expect("chain");
        match chain
            .on_chunk(&bytes::Bytes::from_static(b"provider-native"))
            .await
        {
            ResponseStreamAction::Terminate(Some(bytes)) => {
                assert_eq!(bytes.as_ref(), b"FINALB");
            }
            other => panic!("expected terminal downstream output, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn non_last_end_cut_drops_what_its_carry_chunk_released() {
        // "A" flushed by the first inspector passes the cutting one's
        // `on_chunk`, but the last inspector never saw it, so the cut must not
        // carry it around that inspector.
        for payload in [Some(&b"CUT"[..]), None] {
            let mut chain = chain_response_stream_inspectors(vec![
                Box::new(TagAtEnd { tag: "A" }),
                Box::new(CutAtEnd { payload }),
                Box::new(TagAtEnd { tag: "B" }),
            ])
            .expect("chain");
            match chain.on_end().await {
                ResponseStreamAction::Terminate(final_bytes) => {
                    assert_eq!(final_bytes.as_deref(), payload, "no backend bytes");
                }
                other => panic!("expected Terminate, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn last_end_cut_emits_what_its_carry_chunk_released_first() {
        // As the last inspector, what the cutting one released every inspector
        // passed, so it leaves ahead of the payload, or alone on a silent cut.
        let cases: [(Option<&'static [u8]>, &[u8]); 2] = [(Some(b"CUT"), b"ACUT"), (None, b"A")];
        for (payload, expected) in cases {
            let mut chain = chain_response_stream_inspectors(vec![
                Box::new(TagAtEnd { tag: "A" }),
                Box::new(CutAtEnd { payload }),
            ])
            .expect("chain");
            match chain.on_end().await {
                ResponseStreamAction::Terminate(Some(bytes)) => {
                    assert_eq!(bytes.as_ref(), expected);
                }
                other => panic!("expected terminal output, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn upstream_hold_stops_the_chain() {
        let mut chain = chain_response_stream_inspectors(vec![
            Box::new(HoldAll),
            Box::new(TagAtEnd { tag: "B" }),
        ])
        .expect("chain");
        // First inspector holds → nothing reaches the second this chunk.
        assert!(forwarded(chain.on_chunk(&bytes::Bytes::from_static(b"x")).await).is_empty());
    }
}

/// Mirror response metadata from the `request_mirror` plugin's spawned task.
///
/// Communicated via `tokio::sync::watch` channel from the spawned mirror task
/// to the proxy handler, which builds a second `TransactionSummary` (with
/// `mirror: true`) and logs it through the normal plugin pipeline. When several
/// `request_mirror` instances dispatch on one request, each produces an
/// independently attributable record (plugin config id + query-stripped
/// destination URL) rather than overwriting a singleton slot.
#[derive(Debug, Clone)]
pub struct MirrorResponseMeta {
    /// Stable plugin-config resource id of the originating `request_mirror`
    /// instance when known (never a secret). `None` for synthetic/test
    /// construction without a config id.
    pub mirror_plugin_id: Option<String>,
    /// URL the mirror request was sent to (query string stripped so credentials
    /// in the original request query cannot leak into logs).
    pub mirror_target_url: String,
    /// HTTP status code from the mirror target. `None` when the request failed
    /// before a response was received or was dropped/cancelled (DNS, connect,
    /// timeout, task, and concurrency errors).
    pub mirror_response_status_code: Option<u16>,
    /// Response body size in bytes observed after a bounded drain of the
    /// mirror response (or the truncated count when the drain cap fired).
    pub mirror_response_size_bytes: Option<u64>,
    /// Advertised `Content-Length` from the mirror response when present.
    /// Recorded independently of [`Self::mirror_response_size_bytes`] so
    /// operators can compare advertised vs observed after bounded drain.
    pub mirror_response_advertised_size_bytes: Option<u64>,
    /// Wall-clock latency of the mirror request in milliseconds.
    pub mirror_latency_ms: f64,
    /// Human-readable error message when the mirror request failed.
    pub mirror_error: Option<String>,
}

/// Which direction of a bidirectional stream experienced a failure first.
///
/// Used by TCP/UDP/WebSocket disconnect logging so operators can tell whether
/// the client or the backend initiated the disconnect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// Error originated on the client→backend half of the stream.
    ClientToBackend,
    /// Error originated on the backend→client half of the stream.
    BackendToClient,
    /// Direction could not be determined (both halves failed simultaneously,
    /// or the error occurred outside the copy loop).
    Unknown,
}

/// Cause of a stream (TCP/UDP) disconnect.
///
/// Disambiguates idle-timeout expiry from read/write errors so log consumers
/// don't have to rely on `error_class: None` as an implicit timeout signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisconnectCause {
    /// Session exceeded the configured idle timeout without traffic.
    IdleTimeout,
    /// Frontend (client-side) recv/read returned an error.
    RecvError,
    /// Backend recv/read returned an error (e.g., backend closed the socket).
    BackendError,
    /// Clean shutdown initiated by either peer (e.g., FIN, graceful close frame).
    GracefulShutdown,
    /// The gateway terminated the session by its own decision: an admission or
    /// dispatch-policy refusal before a backend was selected, dialed, or
    /// health-scored (issue #4407), or the end of an established UDP or DTLS
    /// session whose target left the route's pool. Distinct from
    /// [`Self::RecvError`] (a client-socket read failed) and
    /// [`Self::BackendError`] (a backend socket failed).
    GatewayPolicy,
}

/// Shared latency sentinel for unknown or not-applicable observations.
///
/// Used for:
/// * no-backend TTFB / backend total on reject paths
/// * streaming `latency_backend_total_ms` when concurrent backend-body and
///   client-delivery lifetime cannot be separated
/// * streaming `latency_gateway_processing_ms` /
///   `latency_gateway_overhead_ms` when those fields cannot be derived
///   without inventing a backend duration (never substitute TTFB)
///
/// StatsD timers and Prometheus histograms omit samples `< 0`. JSON sinks
/// still emit the sentinel so consumers can distinguish "unknown" from
/// "zero".
pub const LATENCY_UNKNOWN_MS: f64 = -1.0;

/// What a [`TransactionSummary`] observed of its response's delivery to the
/// client (issue #6769). Serialized as `response_delivery` on every HTTP-family
/// transaction record.
///
/// The value names the boundary at which the record was finalized, which is
/// what bounds the meaning of [`TransactionSummary::client_disconnected`] and
/// [`TransactionSummary::body_completed`]:
///
/// * [`Self::NotObserved`] — the record was finalized before the frontend
///   transport took the response: every buffered H1/H2 response, H1/H2
///   gateway rejections and Trailers-Only gRPC errors, a streamed H1/H2
///   response whose builder failed before hyper saw it, and any record built
///   before an HTTP/3 send (HTTP/3 records built after the send settled are
///   [`Self::Observed`]). A
///   `false` `client_disconnected` then means only that no disconnect was seen
///   before the hand-off. It is not evidence that the response reached the
///   client, and a client that leaves while the transport writes the response
///   is not reflected.
/// * [`Self::Observed`] — the record was finalized at the response's terminal
///   transport boundary: a streamed body ended, failed, or was dropped by the
///   transport (`DeferredTransactionLogger`), an HTTP/3 send (buffered,
///   streamed, or a rejection) settled, an HBONE relay ended, or the transport
///   ended an H1/H2 request
///   before any response was produced (the client-abort `499`, the
///   protocol-reset `400`, or the gateway-close `444`).
///   `client_disconnected` and `body_completed` describe
///   that boundary. Even then the gateway only knows what the transport
///   accepted: bytes the transport accepted can still be lost before the client
///   reads them, so `Observed` is not proof of end-to-end receipt.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseDelivery {
    #[default]
    NotObserved,
    Observed,
}

impl ResponseDelivery {
    /// The serialized spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotObserved => "not_observed",
            Self::Observed => "observed",
        }
    }
}

/// Transaction summary for logging plugins.
///
/// Implements [`Default`] so call sites that build partial summaries
/// (early-return error paths, rejected requests, etc.) can use struct
/// update syntax — `..TransactionSummary::default()` — instead of
/// hardcoding every field. Future additions to this struct get an
/// automatic default value at all update-syntax call sites; old call
/// sites that enumerate every field still require a manual edit, which
/// is also fine because it flags the deliberate choice.
///
/// Prefer the update syntax when adding new log sites:
/// ```ignore
/// TransactionSummary {
///     namespace: proxy.namespace.clone(),
///     timestamp_received: ctx.timestamp_received.to_rfc3339(),
///     client_ip: ctx.client_ip.clone(),
///     http_method: method,
///     request_path: path,
///     response_status_code: status,
///     error_class: Some(class),
///     ..TransactionSummary::default()
/// }
/// ```
#[derive(Debug, Clone, Default)]
pub struct TransactionSummary {
    /// Namespace of the matched proxy.
    pub namespace: String,
    pub timestamp_received: String,
    pub client_ip: String,
    pub consumer_username: Option<String>,
    pub auth_method: Option<&'static str>,
    pub http_method: String,
    pub request_path: String,
    /// ID of the proxy that matched this request, or `None` when the request
    /// was rejected before routing (no proxy matched the host/path). Same
    /// JSON key as `StreamTransactionSummary.proxy_id` so log consumers see
    /// a single `proxy_id` field across HTTP, gRPC, WebSocket, TCP, UDP, and
    /// DTLS transactions.
    pub proxy_id: Option<String>,
    /// Human-friendly proxy name; same JSON key as
    /// `StreamTransactionSummary.proxy_name`.
    pub proxy_name: Option<String>,
    /// Backend the request was forwarded to. For HTTP this is the full URL
    /// (`scheme://host:port/path`); `None` when the request was rejected
    /// before backend selection. Same JSON key as
    /// `StreamTransactionSummary.backend_target` (which is always set and
    /// uses `host:port` form, since stream proxies have no path).
    pub backend_target: Option<String>,
    /// The DNS-resolved IP address of the backend that was connected to.
    pub backend_resolved_ip: Option<String>,
    pub response_status_code: u16,
    pub latency_total_ms: f64,
    /// Total time excluding attributed backend communication.
    ///
    /// * **Buffered / known backend total**: `total - backend_total`.
    /// * **Rejected (no backend)**: equals `latency_total_ms`.
    /// * **Streaming with unknown backend total**: [`LATENCY_UNKNOWN_MS`].
    ///   Concurrent backend-body and client-delivery lifetime must not be
    ///   reported as gateway processing by substituting TTFB.
    pub latency_gateway_processing_ms: f64,
    pub latency_backend_ttfb_ms: f64,
    /// Total backend time from connection start to the final response frame.
    ///
    /// Semantics by response type:
    /// * **Buffered responses**: exact — set synchronously when the body has
    ///   been fully received, before the summary is logged.
    /// * **Streaming responses**: [`LATENCY_UNKNOWN_MS`]. Deferred logging
    ///   refreshes `latency_total_ms` at body termination but does not invent
    ///   a backend total from TTFB; concurrent backend-body production and
    ///   client delivery cannot be separated on the default streaming path.
    ///   Prefer `latency_backend_ttfb_ms` for streaming alerting when a
    ///   guaranteed non-sentinel backend observation is required.
    pub latency_backend_total_ms: f64,
    /// Wall-clock time spent executing all plugin hooks (on_request_received
    /// through after_proxy/on_response_body/transform_response_body/
    /// on_final_response_body).
    /// Includes any external I/O that plugins performed synchronously.
    pub latency_plugin_execution_ms: f64,
    /// Subset of plugin execution time spent on external HTTP calls
    /// (via `PluginHttpClient::execute_tracked`). 0.0 when no plugin
    /// makes tracked external calls during the request lifecycle.
    pub latency_plugin_external_io_ms: f64,
    /// Pure gateway overhead: routing, header parsing, URL building,
    /// connection pool checkout, response framing, etc.
    ///
    /// * **Buffered / known backend total**:
    ///   `total - backend_total - plugin_execution`.
    /// * **Rejected (no backend call)**: `total - plugin_execution`.
    /// * **Streaming with unknown backend total**: [`LATENCY_UNKNOWN_MS`] —
    ///   never derived by treating TTFB as full backend duration.
    pub latency_gateway_overhead_ms: f64,
    pub request_user_agent: Option<String>,
    /// True when the response body was streamed (not buffered).
    /// When true and `latency_backend_total_ms` is [`LATENCY_UNKNOWN_MS`],
    /// gateway processing/overhead are also unknown (see those fields).
    pub response_streamed: bool,
    /// True when the client disconnected before receiving the full response.
    ///
    /// Read it together with [`Self::response_delivery`]:
    /// * **Streaming responses** (`response_delivery: observed`): set by the
    ///   deferred-logging path when the response body wrapper (`ProxyBody`)
    ///   observes a disconnect error frame, or when the wrapper is dropped
    ///   before reaching end-of-stream (see
    ///   `deferred_log::DeferredTransactionLogger`).
    /// * **Client abort before any response** (`response_delivery: observed`):
    ///   `true`, with the `499` status and `client_disconnect` error class, when
    ///   an H1/H2 client reset the stream or closed the connection while the
    ///   handler was still pending (`proxy::client_abort_scope`).
    /// * **Buffered responses and rejections** (`response_delivery:
    ///   not_observed`): the summary is emitted before the transport takes the
    ///   response, so a disconnect while the transport writes it is not
    ///   observable here. `false` means "no disconnect seen before the
    ///   hand-off", never "delivered".
    pub client_disconnected: bool,
    /// Human-friendly classification of the error when the gateway itself
    /// failed to communicate with the backend. `None` for successful requests
    /// and normal HTTP error responses from the backend.
    pub error_class: Option<crate::retry::ErrorClass>,
    /// Classification of an error that occurred while streaming the response
    /// body to the client (e.g., client RST after headers were sent). `None`
    /// when the body streamed successfully or when no streaming occurred.
    ///
    /// Distinct from `error_class`, which covers errors reaching the backend.
    /// Populated by the deferred-logging path when the response body wrapper
    /// returns an error frame or is dropped before completion.
    pub body_error_class: Option<crate::retry::ErrorClass>,
    /// True when the response body finished streaming all frames successfully.
    /// False when streaming was interrupted (client disconnect, backend RST,
    /// body size limit exceeded) or when no streaming occurred.
    pub body_completed: bool,
    /// Which delivery boundary this record observed; see [`ResponseDelivery`].
    /// Always serialized as `response_delivery`.
    pub response_delivery: ResponseDelivery,
    /// Bytes of the request body relayed from the client to the backend
    /// (gateway-perspective: bytes it sent onward on the client's behalf).
    /// Same JSON key as `StreamTransactionSummary.bytes_sent`.
    ///
    /// Accuracy by request type:
    /// * **Buffered requests** (plugins required the body, or retries were
    ///   configured): exact — populated from the collected body length after
    ///   `Incoming::collect().await` (or through the counter shared with
    ///   `SizeLimitedIncoming` when a size limit is in force).
    /// * **Streaming requests** (body forwarded frame-by-frame without
    ///   collection): exact — populated via `CountingIncoming`, which shares
    ///   an `Arc<AtomicU64>` between the forwarded body and the summary
    ///   builder so the final byte count is visible once hyper has consumed
    ///   the body.
    /// * **Empty / GET / HEAD / size-zero requests**: zero (omitted by the
    ///   transaction summary serializer).
    pub bytes_sent: u64,
    /// Bytes of the response body relayed from the backend to the client
    /// (gateway-perspective: bytes it received and forwarded back). Unified
    /// streaming + buffered counter. Same JSON key as
    /// `StreamTransactionSummary.bytes_received`.
    ///
    /// Population sites:
    /// * **Buffered responses** (`ResponseBody::Buffered`, plugin rejects,
    ///   gRPC trailers-only error, gRPC buffered-success, H3 buffered path,
    ///   WS error path): populated synchronously from the final `Bytes::len()`
    ///   before the summary is logged.
    /// * **Streaming responses**: populated at deferred-log fire time from
    ///   the body counter. On a client disconnect mid-stream this reflects
    ///   bytes actually flushed before the disconnect.
    pub bytes_received: u64,
    /// Complete gRPC length-prefixed request messages observed for this
    /// transaction. Zero for non-gRPC traffic. Populated from buffered body
    /// frame counts or the streaming scanner shared on `RequestContext`.
    pub grpc_request_messages: u64,
    /// Complete gRPC length-prefixed response messages observed for this
    /// transaction. Zero for non-gRPC traffic.
    pub grpc_response_messages: u64,
    /// True when this summary represents a mirror (shadow) request, not the
    /// actual client-facing proxy traffic. Logged as a separate entry with the
    /// same schema so existing log queries and dashboards work without changes.
    pub mirror: bool,
    /// Plugin-injected metadata. Sensitive keys (authorization, cookie,
    /// credential/session tokens, secrets — see
    /// `plugins::utils::metadata_redaction::DEFAULT_SENSITIVE_METADATA_KEYS`
    /// plus operator extras from `FERRUM_LOG_REDACT_METADATA_KEYS`) are
    /// replaced with `[REDACTED]` at serialize time. The in-memory value is
    /// untouched so other plugin phases can still read the original.
    pub metadata: MetadataMap,
    /// Built-in AI usage provenance for Prometheus. This is intentionally not
    /// serialized into transaction logs; the operator-visible usage metadata
    /// remains in `metadata` while trust stays typed and private to the request
    /// pipeline.
    #[doc(hidden)]
    pub ai_usage_export: Option<AiUsageExport>,
    /// Namespace of `consumer_username`: a mapped Consumer, or an unmapped
    /// external principal with the realm that verified it. `None` when the
    /// summary has no principal (or a builder did not record one, which
    /// billing treats as an external principal with no realm). Not serialized,
    /// so log output and schemas are unchanged; `api_chargeback` and
    /// `api_chargeback_sink` key billing rows on it (GHSA-q9vj-rf66-3j58).
    #[doc(hidden)]
    pub principal_origin: Option<utils::principal::PrincipalOrigin>,
    /// Ownership generation captured at HTTP/gRPC/WebSocket admission. Not
    /// serialized; used by `proxy_alerts` to reject samples from a prior
    /// delete→recreate incarnation of the same proxy ID.
    #[doc(hidden)]
    pub proxy_lifecycle_generation: Option<u64>,
    /// Per-instance execution-trigger decisions memoized on the authoritative
    /// `RequestContext`, carried so the terminal `log` / `log_with_mesh_key`
    /// hooks agree with the request/response hooks of the same instance. Not
    /// serialized, so log output and schemas are unchanged.
    ///
    /// The value is opaque: outside this crate the only constructible form is
    /// the empty [`PluginTriggerDecisions::default()`], which fails closed to
    /// "the instance runs". A plugin therefore cannot restate, forge, or erase
    /// another instance's decision here, and a summary produced by a path that
    /// predates trigger evaluation keeps the historical "always log" behavior.
    ///
    /// Stamped centrally by [`log_with_mirror`], which is the single terminal
    /// funnel for every HTTP-family path (buffered, streaming/deferred, early
    /// and synthetic rejects, native gRPC including trailers-only, gRPC-Web,
    /// H1/H2/H3, HBONE relay, WebSocket upgrade summaries, and mirror
    /// completion/timeout).
    #[doc(hidden)]
    pub plugin_trigger_decisions: PluginTriggerDecisions,
}

impl Serialize for TransactionSummary {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use crate::plugins::utils::metadata_redaction::RedactedSummaryMetadata;

        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("namespace", &self.namespace)?;
        map.serialize_entry("timestamp_received", &self.timestamp_received)?;
        map.serialize_entry("client_ip", &self.client_ip)?;
        map.serialize_entry("consumer_username", &self.consumer_username)?;
        if let Some(auth_method) = self.auth_method {
            map.serialize_entry("auth_method", auth_method)?;
        }
        map.serialize_entry("http_method", &self.http_method)?;
        map.serialize_entry("request_path", &self.request_path)?;
        if let Some(proxy_id) = &self.proxy_id {
            map.serialize_entry("proxy_id", proxy_id)?;
        }
        if let Some(proxy_name) = &self.proxy_name {
            map.serialize_entry("proxy_name", proxy_name)?;
        }
        map.serialize_entry("backend_target", &self.backend_target)?;
        if let Some(backend_resolved_ip) = &self.backend_resolved_ip {
            map.serialize_entry("backend_resolved_ip", backend_resolved_ip)?;
        }
        map.serialize_entry("response_status_code", &self.response_status_code)?;
        if let Some(grpc_status) = self.grpc_status() {
            map.serialize_entry("grpc_status", &grpc_status)?;
        }
        map.serialize_entry("latency_total_ms", &self.latency_total_ms)?;
        map.serialize_entry(
            "latency_gateway_processing_ms",
            &self.latency_gateway_processing_ms,
        )?;
        map.serialize_entry("latency_backend_ttfb_ms", &self.latency_backend_ttfb_ms)?;
        map.serialize_entry("latency_backend_total_ms", &self.latency_backend_total_ms)?;
        map.serialize_entry(
            "latency_plugin_execution_ms",
            &self.latency_plugin_execution_ms,
        )?;
        map.serialize_entry(
            "latency_plugin_external_io_ms",
            &self.latency_plugin_external_io_ms,
        )?;
        map.serialize_entry(
            "latency_gateway_overhead_ms",
            &self.latency_gateway_overhead_ms,
        )?;
        map.serialize_entry("request_user_agent", &self.request_user_agent)?;
        if self.response_streamed {
            map.serialize_entry("response_streamed", &true)?;
        }
        if self.client_disconnected {
            map.serialize_entry("client_disconnected", &true)?;
        }
        if let Some(error_class) = self.error_class {
            map.serialize_entry("error_class", &error_class)?;
        }
        if let Some(body_error_class) = self.body_error_class {
            map.serialize_entry("body_error_class", &body_error_class)?;
        }
        if self.body_completed {
            map.serialize_entry("body_completed", &true)?;
        }
        map.serialize_entry("response_delivery", &self.response_delivery)?;
        if self.bytes_sent != 0 {
            map.serialize_entry("bytes_sent", &self.bytes_sent)?;
        }
        if self.bytes_received != 0 {
            map.serialize_entry("bytes_received", &self.bytes_received)?;
        }
        if self.grpc_request_messages != 0 {
            map.serialize_entry("grpc_request_messages", &self.grpc_request_messages)?;
        }
        if self.grpc_response_messages != 0 {
            map.serialize_entry("grpc_response_messages", &self.grpc_response_messages)?;
        }
        if self.mirror {
            map.serialize_entry("mirror", &true)?;
        }
        map.serialize_entry(
            "metadata",
            &RedactedSummaryMetadata {
                metadata: &self.metadata,
                mirror: self.mirror,
            },
        )?;
        map.end()
    }
}

impl TransactionSummary {
    /// Authoritative final gRPC application status, kept separate from the
    /// HTTP transport status. Missing or malformed terminal status on a known
    /// gRPC transaction remains a failure: missing is UNKNOWN (2), while
    /// malformed input uses the existing `u32::MAX` invalid-status sentinel.
    /// A status that is present on the wire but unreadable by the gateway
    /// ([`crate::proxy::grpc_proxy::GRPC_STATUS_UNREADABLE_METADATA_KEY`]) is
    /// not missing, so it stays `None` rather than UNKNOWN.
    /// Translated gRPC-Web requests are stamped as `request_protocol="grpc"`
    /// by the H1/H2 and H3 dispatchers; no runtime path currently produces
    /// `request_protocol="grpc-web"` (mesh uses `mesh.request_protocol`).
    pub fn grpc_status(&self) -> Option<u32> {
        match self.metadata.get("grpc_status") {
            Some(status) => Some(crate::proxy::grpc_proxy::parse_grpc_status_value(status)),
            None if self.grpc_status_missing() => {
                Some(crate::proxy::grpc_proxy::grpc_status::UNKNOWN)
            }
            None => None,
        }
    }

    /// Whether this is a gRPC transaction whose terminal status never reached
    /// the log. A status present on the wire but unreadable by the gateway is
    /// not missing.
    fn grpc_status_missing(&self) -> bool {
        let is_grpc = self
            .metadata
            .get("request_protocol")
            .is_some_and(|protocol| protocol == "grpc");
        let unreadable = crate::proxy::grpc_proxy::GRPC_STATUS_UNREADABLE_METADATA_KEY;
        is_grpc && !self.metadata.contains_key(unreadable)
    }

    /// Gateway-authored rejection phase (`circuit_breaker_open`,
    /// `adaptive_concurrency`, …) when a plugin/fence stamped one. Used to
    /// intern the HTTP metrics `error_class` token when there is no
    /// [`crate::retry::ErrorClass`].
    pub fn rejection_phase(&self) -> Option<&str> {
        self.metadata.get("rejection_phase").map(String::as_str)
    }

    /// Closed `ferrum_requests_total{error_class}` label: granular
    /// [`crate::retry::ErrorClass::as_str`] on 5xx when a class exists,
    /// otherwise a gateway-authored token. `None` on 2xx/3xx/4xx.
    pub fn metrics_error_class_label(&self) -> Option<&'static str> {
        crate::retry::http_metrics_error_class(
            self.error_class,
            self.response_status_code,
            self.rejection_phase(),
        )
    }

    /// Access-log `error_class`: always the granular
    /// [`crate::retry::ErrorClass::as_str`]. Omitted when unset.
    pub fn serialized_error_class(&self) -> Option<&'static str> {
        crate::retry::http_log_error_class(self.error_class)
    }

    /// One authoritative terminal-failure predicate for transaction loggers.
    ///
    /// HTTP status filters remain independent: an upstream HTTP 5xx without a
    /// gateway/terminal failure is not implicitly an `errors_only` match.
    pub fn is_terminal_failure(&self) -> bool {
        self.error_class.is_some()
            || self.body_error_class.is_some()
            || self.client_disconnected
            || (self.response_streamed && !self.body_completed)
            || self.metadata.contains_key("rejection_phase")
            || self.metadata.contains_key("mirror_error")
            || self.grpc_status().is_some_and(|status| status != 0)
    }

    /// Derive gateway processing and overhead from terminal latency observations.
    ///
    /// Terminal streaming contract:
    /// * `latency_total_ms` — wall-clock request receipt → body terminal
    /// * `latency_backend_ttfb_ms` — preserved first-byte observation
    /// * `latency_backend_total_ms` — known (`>= 0`) or [`LATENCY_UNKNOWN_MS`]
    /// * plugin execution / external I/O — preserved pre-stream observations
    /// * gateway fields — derived only when backend total is known; otherwise
    ///   [`LATENCY_UNKNOWN_MS`] so streamed body lifetime is never labeled as
    ///   pure gateway work by substituting TTFB
    ///
    /// Reject paths (`response_streamed == false`, backend total unknown)
    /// keep the historical attribution: all non-plugin time is gateway work.
    pub fn derive_gateway_latencies(
        total_ms: f64,
        backend_total_ms: f64,
        plugin_execution_ms: f64,
        response_streamed: bool,
    ) -> (f64, f64) {
        if response_streamed && backend_total_ms < 0.0 {
            return (LATENCY_UNKNOWN_MS, LATENCY_UNKNOWN_MS);
        }
        if backend_total_ms < 0.0 {
            let processing = total_ms.max(0.0);
            let overhead = (total_ms - plugin_execution_ms).max(0.0);
            return (processing, overhead);
        }
        let processing = (total_ms - backend_total_ms).max(0.0);
        let overhead = (total_ms - backend_total_ms - plugin_execution_ms).max(0.0);
        (processing, overhead)
    }

    /// Apply [`Self::derive_gateway_latencies`] onto this summary using its
    /// current total / backend-total / plugin-execution / streamed flags.
    pub fn refresh_gateway_latencies(&mut self) {
        let (processing, overhead) = Self::derive_gateway_latencies(
            self.latency_total_ms,
            self.latency_backend_total_ms,
            self.latency_plugin_execution_ms,
            self.response_streamed,
        );
        self.latency_gateway_processing_ms = processing;
        self.latency_gateway_overhead_ms = overhead;
    }

    /// Build a mirror transaction summary from this summary and a mirror result.
    ///
    /// Clones the original request context fields (client_ip, method, path, proxy,
    /// consumer) and overlays the mirror response metadata (status, latency, target
    /// URL). Response size and error details go into metadata since there are no
    /// dedicated fields for them in the standard schema.
    pub fn as_mirror_entry(&self, result: MirrorResponseMeta) -> Self {
        self.clone().into_mirror_entry(result)
    }

    /// [`Self::as_mirror_entry`] for a caller that already owns its copy of the
    /// primary summary, such as a detached mirror collector: the request
    /// context fields are reused in place rather than cloned a second time.
    pub fn into_mirror_entry(self, result: MirrorResponseMeta) -> Self {
        let mut mirror = self;
        mirror.mirror = true;
        mirror.backend_target = Some(result.mirror_target_url);
        mirror.response_status_code = result.mirror_response_status_code.unwrap_or(0);
        mirror.backend_resolved_ip = None;
        mirror.latency_total_ms = result.mirror_latency_ms;
        mirror.latency_backend_ttfb_ms = result.mirror_latency_ms;
        mirror.latency_backend_total_ms = result.mirror_latency_ms;
        mirror.latency_gateway_processing_ms = 0.0;
        mirror.latency_plugin_execution_ms = 0.0;
        mirror.latency_plugin_external_io_ms = 0.0;
        mirror.latency_gateway_overhead_ms = 0.0;
        mirror.response_streamed = false;
        mirror.client_disconnected = false;
        mirror.error_class = None;
        mirror.body_error_class = None;
        mirror.body_completed = false;
        mirror.response_delivery = ResponseDelivery::NotObserved;
        // The inherited metadata describes the primary response. Clear every
        // response-only key that participates in terminal classification or
        // mirror serialization before applying the mirror task's own outcome.
        // In particular, retaining request_protocol="grpc" without a mirror
        // grpc-status would synthesize UNKNOWN, while retaining grpc_status
        // would report and filter on the primary backend's status.
        for key in [
            "request_protocol",
            "grpc_status",
            crate::proxy::grpc_proxy::GRPC_STATUS_UNREADABLE_METADATA_KEY,
            crate::proxy::grpc_proxy::NON_GRPC_RESPONSE_METADATA_KEY,
            "grpc_message",
            "rejection_phase",
            "mirror_error",
            "mirror_plugin_id",
            "response_size_bytes",
            "mirror_response_advertised_size_bytes",
        ] {
            mirror.metadata.remove(key);
        }
        // Mirror traffic is fire-and-forget from the client's perspective — body
        // byte counters from the primary transaction are not meaningful on the
        // mirror summary. Mirror response size goes into metadata instead.
        mirror.bytes_sent = 0;
        mirror.bytes_received = 0;
        if let Some(size) = result.mirror_response_size_bytes {
            mirror
                .metadata
                .insert("response_size_bytes".to_string(), size.to_string());
        }
        if let Some(advertised) = result.mirror_response_advertised_size_bytes {
            mirror.metadata.insert(
                "mirror_response_advertised_size_bytes".to_string(),
                advertised.to_string(),
            );
        }
        if let Some(err) = result.mirror_error {
            mirror.metadata.insert("mirror_error".to_string(), err);
        }
        if let Some(plugin_id) = result.mirror_plugin_id {
            mirror
                .metadata
                .insert("mirror_plugin_id".to_string(), plugin_id);
        }
        mirror
    }
}

/// Log a transaction summary through all logging plugins, then log one mirror
/// summary per dispatched `request_mirror` instance.
///
/// Mirror results are collected after the main summary is logged, giving each
/// spawned mirror task maximum time to complete. Each mirror entry uses the
/// same `TransactionSummary` schema with `mirror: true` so existing log
/// pipelines work without changes. Mixed completion order and mixed
/// success/failure across instances do not drop earlier results.
///
/// Some proxy paths call this with an empty plugin slice so runtime transaction
/// metrics still see no-plugin error and streaming-disconnect outcomes.
pub async fn log_with_mirror(
    plugins: &[Arc<dyn Plugin>],
    summary: &TransactionSummary,
    ctx: &RequestContext,
) {
    log_with_mirror_inner(plugins, summary, ctx, true).await;
}

/// [`log_with_mirror`] for detached delivery that already runs under its own
/// finite cleanup timeout. When that timeout cancels a blocked sink, the
/// summary must not be resumed in further, unbounded detached work.
pub(crate) async fn log_with_mirror_bounded(
    plugins: &[Arc<dyn Plugin>],
    summary: &TransactionSummary,
    ctx: &RequestContext,
) {
    log_with_mirror_inner(plugins, summary, ctx, false).await;
}

async fn log_with_mirror_inner(
    plugins: &[Arc<dyn Plugin>],
    summary: &TransactionSummary,
    ctx: &RequestContext,
    resume_on_cancel: bool,
) {
    // The request's terminal record is now in flight. Latch it before the
    // first suspension point so a client abort that drops the handler while a
    // logging plugin awaits cannot add a second, client-abort record for the
    // same request (issue #6768).
    ctx.mark_terminal_record_started(summary.response_status_code);
    // Copy the memoized per-instance execution-trigger decisions from the
    // authoritative request context onto the terminal summary, so `log` /
    // `log_with_mesh_key` decide exactly as the instance's request and response
    // hooks did. This is the single funnel every HTTP-family terminal path
    // reaches — buffered, streaming/deferred, early and synthetic rejects,
    // auth/policy failures, backend error and timeout, native gRPC (including
    // trailers-only), gRPC-Web, H1/H2/H3, the HBONE relay, and the WebSocket
    // upgrade summary — so no call site has to remember to carry it.
    //
    // Clone only to stamp a missing trigger carrier, detected WebSocket flavor,
    // a gateway output-policy refusal, or the delivered bytes of a `HEAD`
    // response. Ordinary HTTP stays allocation-free.
    // Keep the conditional clone out of this async future's inline state. A
    // `TransactionSummary` is deliberately broad; storing it inline here grows
    // every request future (including the allocation-free, untriggered case)
    // and can exhaust a worker stack under instrumentation. The triggered path
    // already clones owned summary data, so one box does not change the common
    // path and bounds the future itself to a pointer-sized optional value.
    let stamp_triggers =
        ctx.has_plugin_trigger_decisions() && summary.plugin_trigger_decisions.is_empty();
    let stamp_websocket = matches!(ctx.request_http_flavor(), HttpFlavor::WebSocket);
    let policy_error_class = ctx.response_policy_error_class(summary.error_class);
    let stamp_policy = policy_error_class != summary.error_class;
    // A response to `HEAD` delivers no body bytes (RFC 9110 §9.3.2): every
    // frontend omits them at its final boundary, which can run after a path
    // built this summary from the representation it was about to send. Decide
    // delivered bytes here, from the trusted client method, for every path.
    // Exact match: methods are case-sensitive (RFC 9110 §9.1), and the wire
    // boundaries omit the body only for exactly `HEAD`; an extension method
    // such as `head` still delivers its body and keeps its accounting.
    let stamp_head_bytes = summary.bytes_received != 0 && ctx.method == "HEAD";
    let mut stamped = if stamp_triggers || stamp_websocket || stamp_policy || stamp_head_bytes {
        Some(Box::new(summary.clone()))
    } else {
        None
    };
    if let Some(stamped) = stamped.as_deref_mut() {
        stamped.error_class = policy_error_class;
        if stamp_head_bytes {
            stamped.bytes_received = 0;
        }
        if stamp_triggers {
            stamped.plugin_trigger_decisions = ctx.plugin_trigger_decisions();
        }
        if stamp_websocket {
            // H2/H3 Extended CONNECT succeeds with 2xx, not H1's 101. Carry
            // the private, detected flavor through the shared terminal funnel.
            stamped
                .metadata
                .insert("request_protocol".to_string(), "ws".to_string());
        }
    }
    let summary = stamped.as_deref().unwrap_or(summary);
    // Gateway diagnostic reference (issue #5767): the terminal summary is the
    // authoritative description of the client-visible outcome, so it is the
    // detail a reference minted for this response resolves to. The first record
    // wins: a detached delivery already recorded it before spawning.
    if let Some(slot) = ctx.diagnostic_slot()
        && slot.detail().is_none()
    {
        crate::diagnostic_ref::record_request_detail(slot, summary, ctx);
    }
    let precompute_mesh_key = plugins.iter().any(|plugin| plugin.uses_mesh_request_key());
    // Built from the request's typed mesh label projection when it is
    // authoritative for this summary (issue #6793); parsed from the metadata
    // strings otherwise.
    let mesh_key = if precompute_mesh_key {
        crate::plugins::mesh::prometheus_helpers::mesh_request_key_for_request(summary, ctx)
    } else {
        None
    };
    if plugins
        .iter()
        .any(|plugin| plugin.records_mesh_service_graph(summary))
    {
        crate::plugins::mesh::service_graph::record_transaction_with_mesh_key(
            summary,
            mesh_key.as_ref(),
        );
    }
    // Cancellation-safe delivery (issue #6768): when the request task is
    // dropped while a sink awaits — hyper drops an H1/H2 handler whose client
    // reset or disconnected during an awaited buffered log — the guard hands
    // this summary to detached terminal delivery so the remaining sinks, the
    // runtime transaction counters, and the mirror collectors still run once.
    let mut delivery = TerminalDeliveryGuard {
        plugins,
        summary,
        ctx,
        next: 0,
        armed: resume_on_cancel,
    };
    for (index, plugin) in plugins.iter().enumerate() {
        // This sink's invocation starts now. If it is cancelled mid-call it is
        // NOT invoked again: it may already have persisted or enqueued the
        // record, and a dropped record beats a duplicate audit entry.
        delivery.next = index + 1;
        // Transaction logging is gateway cleanup after the client-visible
        // outcome is final. A client RPC deadline must bound request handling,
        // but it must not suppress the audit/transaction record for the
        // deadline outcome itself.
        if plugin.lifecycle_hooks().contains(PluginHooks::LOG) {
            plugin.log_with_mesh_key(summary, mesh_key.as_ref()).await;
        }
    }
    delivery.armed = false;
    finish_terminal_delivery(plugins, summary, ctx, precompute_mesh_key);
    ctx.mark_terminal_record_finished();
}

/// Settle what follows the primary sinks of one terminal summary: the runtime
/// transaction counters and the detached mirror collectors.
fn finish_terminal_delivery(
    plugins: &[Arc<dyn Plugin>],
    summary: &TransactionSummary,
    ctx: &RequestContext,
    precompute_mesh_key: bool,
) {
    crate::runtime_metrics::global_ref().record_transaction(summary);

    // Mirror completion and mirror-summary logging stay detached from the
    // primary transaction, but the structured delivery lifecycle owns each
    // collector through shutdown. Buffered response paths call
    // `log_with_mirror` before handing the response to hyper, so awaiting
    // mirror receivers here would make a stalled shadow target client-visible.
    // Do not clone the summary or plugin list when this request was not mirrored.
    if ctx.mirror_result_rxs.is_empty() {
        return;
    }
    let plugins: Arc<[Arc<dyn Plugin>]> = Arc::from(plugins.to_vec());
    // Register one detached collector per instance before returning so mixed
    // completion order cannot drop an earlier destination's summary.
    for mirror_result_rx in ctx.mirror_result_rxs.iter().cloned() {
        let summary = summary.clone();
        let plugins = Arc::clone(&plugins);
        let _ = crate::observability_delivery::spawn_mirror(async move {
            let Some(mirror_result) = collect_mirror_result(mirror_result_rx).await else {
                return;
            };
            let mirror_summary = summary.into_mirror_entry(mirror_result);
            let mirror_mesh_key = if precompute_mesh_key {
                crate::plugins::mesh::prometheus_helpers::mesh_request_key(&mirror_summary)
            } else {
                None
            };
            for plugin in plugins.iter() {
                if !plugin.lifecycle_hooks().contains(PluginHooks::LOG) {
                    continue;
                }
                plugin
                    .log_with_mesh_key(&mirror_summary, mirror_mesh_key.as_ref())
                    .await;
            }
        });
    }
}

/// Continues one terminal summary's delivery if [`log_with_mirror`] is
/// cancelled mid-way (issue #6768).
///
/// Holds only borrows on the normal path, so it costs nothing until it fires.
/// On drop while armed it clones the summary, context, and plugin list into a
/// detached terminal-delivery task that invokes only the sinks whose `log` had
/// not started (at most once per sink: the interrupted sink is never invoked
/// again), then settles the runtime counters and mirrors exactly as the inline
/// path does.
struct TerminalDeliveryGuard<'a> {
    plugins: &'a [Arc<dyn Plugin>],
    summary: &'a TransactionSummary,
    ctx: &'a RequestContext,
    next: usize,
    armed: bool,
}

impl Drop for TerminalDeliveryGuard<'_> {
    fn drop(&mut self) {
        if !self.armed || std::thread::panicking() {
            return;
        }
        let plugins: Vec<Arc<dyn Plugin>> = self.plugins.to_vec();
        let next = self.next.min(plugins.len());
        let summary = self.summary.clone();
        let ctx = self.ctx.clone();
        let _ = crate::observability_delivery::spawn_terminal(async move {
            let precompute_mesh_key = plugins.iter().any(|plugin| plugin.uses_mesh_request_key());
            let mesh_key = if precompute_mesh_key {
                crate::plugins::mesh::prometheus_helpers::mesh_request_key_for_request(
                    &summary, &ctx,
                )
            } else {
                None
            };
            for plugin in plugins.iter().skip(next) {
                if plugin.lifecycle_hooks().contains(PluginHooks::LOG) {
                    plugin.log_with_mesh_key(&summary, mesh_key.as_ref()).await;
                }
            }
            finish_terminal_delivery(&plugins, &summary, &ctx, precompute_mesh_key);
        });
    }
}

/// Run terminal transaction logging before a buffered H1/H2 response is handed
/// to hyper without allowing logging cleanup to extend an active gRPC deadline.
///
/// Ordinary requests preserve the historical sequential, awaited logging
/// contract. Once an absolute RPC deadline is installed, the client-visible
/// response owns the deadline and logging continues on cloned state under a
/// finite cleanup bound. This keeps audit delivery best-effort without letting
/// a blocked sink suppress the terminal response.
///
/// The main buffered terminal path of `handle_proxy_request_inner` reaches this
/// only for a request with NO authorization plan — an unauthenticated request,
/// whose credential cannot expire behind the wait. An authenticated request goes
/// through [`spawn_bounded_terminal_summary_log`] directly instead, because
/// awaiting any logging plugin AFTER that path's authoritative authorization
/// gate would let the credential expire once earlier plugins had already
/// recorded the protected outcome (issue #3815).
pub async fn log_with_mirror_before_buffered_response(
    plugins: &[Arc<dyn Plugin>],
    summary: TransactionSummary,
    ctx: &RequestContext,
) {
    if ctx.grpc_deadline_at().is_none() {
        log_with_mirror(plugins, &summary, ctx).await;
        return;
    }
    spawn_bounded_terminal_summary_log(plugins, summary, ctx);
}

/// Hand ONE terminal transaction summary to bounded, detached observability
/// delivery instead of awaiting it (issue #3815).
///
/// Every applicable logging plugin still receives exactly this summary, exactly
/// once, in configured order; the ordering happens inside the single spawned
/// task rather than on the request task. Nothing is awaited on the caller's
/// side, so no time passes — and therefore no credential can expire — between an
/// authorization commitment gate and the client-visible response that gate
/// selected. The summary handed in is the one that describes that response, so
/// the audit record and the client-visible security decision cannot disagree.
///
/// Delivery is admitted through the shared observability-delivery lifecycle, so
/// the task counts against `FERRUM_LOG_DELIVERY_MAX_TASKS`, is drained at
/// shutdown, and is capped by a finite cleanup timeout: nothing detached here is
/// unbounded. A rejected admission drops the record rather than spawning further
/// work to report it.
pub fn spawn_bounded_terminal_summary_log(
    plugins: &[Arc<dyn Plugin>],
    summary: TransactionSummary,
    ctx: &RequestContext,
) {
    // The detached task logs a clone, so latch the authoritative context here:
    // this summary is the request's terminal record, handed off whole, and the
    // caller counts it synchronously next (issue #6768).
    ctx.mark_terminal_record_started(summary.response_status_code);
    ctx.mark_terminal_record_finished();
    // Gateway diagnostic reference (issue #5767): record the detail on the
    // request task, before admission, so a delivery refused by
    // `FERRUM_LOG_DELIVERY_MAX_TASKS` cannot leave the client's reference
    // without its detail. The spawned `log_with_mirror` then finds it set.
    if let Some(slot) = ctx.diagnostic_slot() {
        crate::diagnostic_ref::record_request_detail(slot, &summary, ctx);
    }
    let plugins = plugins.to_vec();
    let ctx = ctx.clone_for_detached_terminal_log();
    let _ = crate::observability_delivery::spawn_deadline_cleanup(async move {
        if tokio::time::timeout(
            std::time::Duration::from_secs(5),
            log_with_mirror_bounded(&plugins, &summary, &ctx),
        )
        .await
        .is_err()
        {
            tracing::warn!(
                "Detached transaction logging exceeded the post-response cleanup timeout"
            );
        }
    });
}

async fn collect_mirror_result(
    mut rx: tokio::sync::watch::Receiver<Option<MirrorResponseMeta>>,
) -> Option<MirrorResponseMeta> {
    // The request task itself is bounded by backend_read_timeout_ms when that
    // proxy timeout is configured. Waiting here stays fully detached from the
    // client response and preserves late-but-valid results. Production mirror
    // channels are seeded with a sanitized failure outcome, so sender closure
    // (task cancellation/panic) remains observable too. Tokio runtime shutdown
    // cancels both detached tasks together rather than extending shutdown.
    let _ = rx.changed().await;
    rx.borrow().clone()
}

/// Opaque release action for state acquired by a stream admission plugin.
///
/// The constructor is crate-private so plugins can attach permits without
/// exposing their keys or counter identities through transaction metadata.
/// Each permit invokes its release action exactly once, either when the stream
/// runner releases it at rejection/teardown or when the connection context is
/// dropped as a fallback.
pub struct StreamAdmissionPermit {
    release: Option<Box<dyn FnOnce() + Send + Sync + 'static>>,
}

impl StreamAdmissionPermit {
    pub(crate) fn new(release: impl FnOnce() + Send + Sync + 'static) -> Self {
        Self {
            release: Some(Box::new(release)),
        }
    }
}

impl Drop for StreamAdmissionPermit {
    fn drop(&mut self) {
        if let Some(release) = self.release.take() {
            release();
        }
    }
}

/// Context for stream proxy (TCP/UDP) plugin hooks.
///
/// Fields like `proxy_id`, `proxy_name`, `listen_port`, and `backend_scheme`
/// are available for custom plugins to use in their `on_stream_connect` logic.
#[allow(dead_code)]
pub struct StreamConnectionContext {
    /// Gateway-resolved client IP. For TCP stream proxies with inbound PROXY
    /// protocol enabled and a trusted upstream peer, this is the forwarded
    /// source address reported in the PROXY header — the real originating
    /// client IP, analogous to XFF-resolved `client_ip` on the HTTP path.
    /// When PROXY protocol is disabled or the peer is not trusted, this equals
    /// `direct_client_ip` (the raw socket peer).
    pub client_ip: String,
    /// Client TCP port paired with [`Self::client_ip`].
    ///
    /// When inbound PROXY protocol supplies a forwarded source address this is
    /// the port from that header; otherwise it is the accept-time socket peer
    /// port. Used when emitting outbound PROXY v2 headers so backends see the
    /// same client 4-tuple Ferrum resolved for stream plugins.
    pub client_port: u16,
    /// Immediate socket-peer IP captured at accept(), before any PROXY-protocol
    /// header is applied. For stream proxies without inbound PROXY protocol
    /// this is always equal to `client_ip`. For proxies behind a trusted L4
    /// load balancer using PROXY protocol, this is the LB's own IP.
    /// Mirrors `RequestContext::direct_client_ip` on the HTTP path. Used by
    /// `mesh_authz` to populate Istio's `source.ip` principal (socket peer)
    /// separately from `remote.ip` (forwarded/resolved address).
    pub direct_client_ip: String,
    /// Shared typed client-IP cache for stream policy instances.
    /// Replacing this cache after changing `client_ip` invalidates only typed
    /// client-IP parsing; authoritative correlation ownership is independent.
    #[doc(hidden)]
    pub canonical_client_ip: CanonicalClientIpCache,
    /// Authoritative per-instance and canonical stream correlation values.
    ///
    /// This must remain private and non-replaceable by custom plugins. Public
    /// metadata is only a compatibility projection of this lifecycle state.
    correlation_ids: CorrelationIdState,
    pub proxy_id: String,
    /// Namespace owning `proxy_id` for this connection/session.
    ///
    /// Proxy IDs are unique only within a namespace, so every proxy-keyed
    /// runtime lookup (plugin cache, lifecycle generation, adaptive buffer)
    /// must be qualified by this. Stamped by the TCP/UDP accept paths from the
    /// listener's exact identity, and replaced with the matched candidate's
    /// namespace when SNI resolves a shared passthrough port. Defaults to the
    /// gateway default namespace for externally constructed contexts.
    pub proxy_namespace: String,
    pub proxy_name: Option<String>,
    /// Ownership generation captured at stream admission. Carried into
    /// [`StreamTransactionSummary`] so `proxy_alerts` can reject disconnect
    /// samples from a prior delete→recreate incarnation.
    #[doc(hidden)]
    pub proxy_lifecycle_generation: Option<u64>,
    pub listen_port: u16,
    /// Authoritative client-facing stream transport stamped by the listener.
    /// Independent of [`Self::backend_scheme`], which describes the outbound
    /// backend connection.
    pub frontend_transport: StreamFrontendTransport,
    /// Wire-level scheme the proxy uses to talk to its backend.
    /// Always one of the stream variants (`Tcp`, `Tcps`, `Udp`, `Dtls`) —
    /// validation guarantees stream proxies have a scheme set before any
    /// listener is bound, so this is non-optional.
    pub backend_scheme: BackendScheme,
    /// Pre-built consumer index shared across stream connections.
    pub consumer_index: Arc<ConsumerIndex>,
    /// Gateway Consumer identified for this stream connection, if any.
    pub identified_consumer: Option<Arc<Consumer>>,
    /// Identity string set by external stream auth plugins when no gateway
    /// Consumer was mapped. Mirrors `RequestContext::authenticated_identity`.
    pub authenticated_identity: Option<String>,
    /// Authentication mechanism that succeeded for this stream connection.
    /// Mirrors `RequestContext::auth_method`.
    pub auth_method: Option<&'static str>,
    /// Monotonic authorization deadline supplied by the accepted stream
    /// credential — for `mtls_auth`, the leaf certificate's `notAfter`.
    /// Mirrors `RequestContext::credential_deadline_at`.
    ///
    /// Private so a later hook cannot LENGTHEN a bound an earlier admitting
    /// mechanism already established; use [`Self::observe_credential_deadline`]
    /// (earliest wins) to contribute one and
    /// [`Self::credential_deadline_at`] to read it. Contains no certificate,
    /// DN, SAN, serial, fingerprint, or absolute expiry.
    credential_deadline_at: Option<tokio::time::Instant>,
    /// Set when `spiffe_identity` derived the `peer_spiffe_id` metadata on this
    /// connection from the peer's X.509 SVID (GHSA-qqg9-3r2g-fh44).
    ///
    /// Mirrors `RequestContext::peer_spiffe_certificate_principal`, and is
    /// private and crate-set for the same reason: a pre-stamped kernel-attested
    /// (node-waypoint eBPF) or HBONE-asserted `peer_spiffe_id` carries no leaf
    /// validity window and must not be treated as certificate-bounded. A marked
    /// session counts as authenticated for [`Self::is_authenticated`], so the
    /// TCP/TLS and UDP/DTLS relays bound it by the deadline admitted alongside
    /// it. Carries no certificate, DN, SAN, serial, or absolute expiry.
    peer_spiffe_certificate_principal: bool,
    /// Plugin metadata. Lazily allocated on first write to avoid a HashMap allocation
    /// for stream connections that have no metadata-writing plugins configured.
    pub metadata: Option<MetadataMap>,
    /// Core-owned admission permits. External plugins should leave this empty
    /// and use metadata for their own connection state. Built-in admission
    /// plugins attach opaque permits through `add_admission_permit()` so state
    /// release does not depend on mutable metadata keys.
    #[doc(hidden)]
    pub admission_permits: Vec<StreamAdmissionPermit>,
    /// DER-encoded client certificate from frontend TLS handshake (first cert in chain).
    /// Populated for TCP/TLS proxies after the TLS handshake completes.
    /// Used by plugins like `tcp_connection_throttle` for consumer-based throttling.
    pub tls_client_cert_der: Option<Arc<Vec<u8>>>,
    /// DER-encoded CA/intermediate certificates from the client's certificate chain.
    /// Contains all certificates after the peer cert (index 1+) sent during the handshake.
    pub tls_client_cert_chain_der: Option<Arc<Vec<Vec<u8>>>>,
    /// SNI hostname from the frontend TLS/DTLS ClientHello (passthrough peek or
    /// terminating handshake) when available. Available to plugins for logging,
    /// routing, or access control. The same value is carried into
    /// `StreamTransactionSummary.sni_hostname` on disconnect.
    pub sni_hostname: Option<String>,
    /// Mesh traffic direction stamped by the stream listener that accepted this
    /// connection. Mirrors `RequestContext::mesh_direction`; `None` for stream
    /// proxies that are not part of a mesh listener.
    pub mesh_direction: Option<MeshTrafficDirection>,
    /// Pre-resolved per-pod policy scope for node-waypoint topology.
    /// Mirrors `RequestContext::node_waypoint_policy_scope`; `None` for
    /// non-waypoint stream proxies.
    pub node_waypoint_policy_scope: Option<Arc<crate::modes::mesh::runtime::PolicyScopeCache>>,
    /// Opening client bytes captured for stream-aware inspection plugins (e.g.
    /// the WAF). Populated by the stream proxy only when some plugin opts in via
    /// `requires_stream_first_bytes()`, before `on_stream_connect` runs; `None`
    /// otherwise. `first_bytes_kind` describes whether these are plaintext,
    /// encrypted passthrough, or post-termination decrypted bytes.
    pub first_bytes: Option<bytes::Bytes>,
    /// Nature of `first_bytes`. This may be `Some` even when `first_bytes` is
    /// `None` if a timed first-byte capture observed no data: raw TCP sets the
    /// expected wire kind so enforcing plugins can fail closed on missing
    /// plaintext while still recognizing encrypted passthrough as not
    /// L7-inspectable; TLS/DTLS-terminating frontends set `DecryptedApp` to
    /// record that the transport was terminated even when no application bytes
    /// were read.
    pub first_bytes_kind: Option<StreamBytesKind>,
    /// Original destination IP from a trusted inbound PROXY tuple,
    /// `SO_ORIGINAL_DST`, or capture metadata when available. Used by
    /// VirtualService L4 `destinationSubnets` matching. Never inferred from an
    /// untrusted direct client's application data.
    pub destination_ip: Option<std::net::IpAddr>,
    /// TCP port paired with [`Self::destination_ip`]. For a trusted inbound
    /// PROXY header this is the forwarded destination port; otherwise it comes
    /// from `SO_ORIGINAL_DST` / node-waypoint capture metadata. Kept separate
    /// from `listen_port` because transparent capture listeners commonly bind
    /// a fixed interception port that is not the connection's original port.
    pub destination_port: Option<u16>,
    /// Destination IP of the accepted transport connection. This prefers the
    /// same trusted original-destination evidence as [`Self::destination_ip`]
    /// and otherwise falls back to the accepted socket's local address.
    ///
    /// Mesh authorization uses this connection fact for Istio
    /// `destination.ip`. L4 `stream_match.destination_subnets` deliberately
    /// does not: routing may use only [`Self::destination_ip`], so an ordinary
    /// listener's bind address cannot masquerade as captured original-
    /// destination evidence.
    pub connection_destination_ip: Option<std::net::IpAddr>,
    /// TCP port paired with [`Self::connection_destination_ip`]. For a direct
    /// listener this is the accepted socket's local port; for capture and
    /// trusted PROXY paths it is the original destination port. Mesh authz uses
    /// it ahead of `listen_port`, while L4 route selection ignores it.
    pub connection_destination_port: Option<u16>,
    /// Listener-configured gateway binding for VirtualService L4 `gateways`
    /// matching (`mesh` or `namespace/name`). Never inferred from untrusted
    /// wire data.
    pub trusted_gateway_ref: Option<Arc<str>>,
    /// Memoized per-instance execution-trigger decisions for this connection.
    /// Mirrors `RequestContext::plugin_trigger_decisions`; private so a plugin
    /// cannot restate another instance's admission decision.
    plugin_trigger_decisions: Vec<(u64, bool)>,
}

impl StreamConnectionContext {
    /// Create a stream plugin context with empty optional lifecycle state.
    ///
    /// External plugins and tests must use this constructor rather than a
    /// struct literal because authoritative correlation ownership is private.
    /// The public fields may still be populated or updated before hooks run;
    /// if `client_ip` changes, replace `canonical_client_ip` with its default
    /// value to force an independent typed-IP reparse.
    pub fn new(
        client_ip: String,
        direct_client_ip: String,
        proxy_id: String,
        proxy_name: Option<String>,
        listen_port: u16,
        backend_scheme: BackendScheme,
        consumer_index: Arc<ConsumerIndex>,
    ) -> Self {
        Self {
            client_ip,
            direct_client_ip,
            canonical_client_ip: CanonicalClientIpCache::default(),
            correlation_ids: CorrelationIdState::default(),
            proxy_id,
            proxy_namespace: crate::config::types::default_namespace(),
            proxy_name,
            proxy_lifecycle_generation: None,
            listen_port,
            // Preserve the natural direct mapping for ordinary constructors;
            // a UDP listener whose frontend and backend transports differ
            // overwrites this from its listener-owned fact before hooks run.
            frontend_transport: match backend_scheme {
                BackendScheme::Dtls => StreamFrontendTransport::Dtls,
                BackendScheme::Udp => StreamFrontendTransport::Udp,
                _ => StreamFrontendTransport::Tcp,
            },
            backend_scheme,
            consumer_index,
            identified_consumer: None,
            authenticated_identity: None,
            auth_method: None,
            credential_deadline_at: None,
            peer_spiffe_certificate_principal: false,
            metadata: None,
            admission_permits: Vec::new(),
            tls_client_cert_der: None,
            tls_client_cert_chain_der: None,
            sni_hostname: None,
            mesh_direction: None,
            node_waypoint_policy_scope: None,
            first_bytes: None,
            first_bytes_kind: None,
            destination_ip: None,
            destination_port: None,
            connection_destination_ip: None,
            connection_destination_port: None,
            trusted_gateway_ref: None,
            // Callers that know the peer/forwarded port (TCP accept path) set
            // this after construction; UDP/DTLS leave it at 0.
            client_port: 0,
            plugin_trigger_decisions: Vec::new(),
        }
    }

    /// Return the authoritative stream client IP as a canonical typed address.
    ///
    /// The value is parsed at most once per TCP connection or UDP/DTLS session
    /// and reused by every attached policy instance.
    pub fn canonical_client_ip(&self) -> Option<IpAddr> {
        self.canonical_client_ip.get_or_parse(&self.client_ip)
    }

    /// Whether [`Self::canonical_client_ip`] has initialized the shared cache.
    #[doc(hidden)]
    pub fn canonical_client_ip_is_initialized(&self) -> bool {
        self.canonical_client_ip.is_initialized()
    }

    pub(crate) fn publish_correlation_id(
        &mut self,
        instance_key: &str,
        header_name: &str,
        request_id: String,
        generated: bool,
    ) {
        let publish_canonical = self.correlation_ids.publish_correlation_id(
            instance_key,
            header_name,
            request_id.clone(),
            generated,
        );
        let metadata = self.metadata.get_or_insert_with(MetadataMap::default);
        if publish_canonical {
            metadata.insert(REQUEST_ID_METADATA_KEY.to_string(), request_id.clone());
        }
        metadata.insert(instance_key.to_string(), request_id);
    }

    /// Previously memoized execution-trigger decision for `token`, if any.
    pub(crate) fn plugin_trigger_decision(&self, token: u64) -> Option<bool> {
        self.plugin_trigger_decisions
            .iter()
            .find(|(candidate, _)| *candidate == token)
            .map(|(_, decision)| *decision)
    }

    /// Memoize an execution-trigger decision for this connection. Write-once
    /// per token so connect and disconnect always agree.
    pub(crate) fn record_plugin_trigger_decision(&mut self, token: u64, run: bool) -> bool {
        if let Some(existing) = self.plugin_trigger_decision(token) {
            return existing;
        }
        self.plugin_trigger_decisions.push((token, run));
        run
    }

    /// Snapshot the connection's execution-trigger decisions for the disconnect
    /// summary.
    ///
    /// `on_stream_disconnect` sees only a [`StreamTransactionSummary`], so this
    /// is how a connect-time skip reaches it. Every production summary-building
    /// path must carry it; the carrier is opaque and crate-constructed so a
    /// plugin cannot author or erase another instance's admission decision.
    pub(crate) fn plugin_trigger_decisions(&self) -> StreamTriggerDecisions {
        StreamTriggerDecisions(PluginTriggerDecisions::from_pairs(
            &self.plugin_trigger_decisions,
        ))
    }

    /// Return the stable authenticated identity for stream policies. A mapped
    /// Consumer username takes precedence over any external authenticated identity.
    pub fn effective_identity(&self) -> Option<&str> {
        self.identified_consumer
            .as_ref()
            .map(|consumer| consumer.username.as_str())
            .or_else(|| meaningful_identity(self.authenticated_identity.as_deref()))
    }

    /// Namespace of [`Self::effective_identity`] (see
    /// [`RequestContext::principal_origin`]); stream connections carry no
    /// committed realm.
    pub fn principal_origin(&self) -> Option<utils::principal::PrincipalOrigin> {
        utils::principal::PrincipalOrigin::of_stream(self)
    }

    /// The stream summary's `(consumer_username, principal_origin)` pair (see
    /// [`RequestContext::summary_identity`]).
    pub fn summary_identity(&self) -> (Option<String>, Option<utils::principal::PrincipalOrigin>) {
        (
            self.effective_identity().map(str::to_owned),
            self.principal_origin(),
        )
    }

    /// Contribute an authorization deadline observed by an admitting stream
    /// authentication mechanism (issue #3816).
    ///
    /// Earliest wins and the bound is monotonic: a later hook can only tighten
    /// it, never lengthen it, and `None` is a no-op rather than a reset. That
    /// makes the field safe to expose to the plugin chain while keeping a
    /// second, longer-lived credential from widening a bound already
    /// established by a short-lived one.
    pub fn observe_credential_deadline(&mut self, deadline: Option<tokio::time::Instant>) {
        let Some(deadline) = deadline else {
            return;
        };
        self.credential_deadline_at = Some(match self.credential_deadline_at {
            Some(existing) => existing.min(deadline),
            None => deadline,
        });
    }

    /// The accepted stream credential's authorization deadline, if any.
    pub fn credential_deadline_at(&self) -> Option<tokio::time::Instant> {
        self.credential_deadline_at
    }

    /// Whether this connection admitted an authenticated principal. Mirrors the
    /// HTTP-side predicate in `proxy::auth_lifetime::request_is_authenticated`.
    pub fn is_authenticated(&self) -> bool {
        self.identified_consumer.is_some()
            || self.authenticated_identity.is_some()
            || self.peer_spiffe_certificate_principal
    }

    /// Whether an X.509-derived SPIFFE principal was admitted for this session.
    /// True only for a `peer_spiffe_id` `spiffe_identity` derived from the peer
    /// certificate, never for a pre-stamped attested or asserted identity.
    pub fn has_certificate_spiffe_principal(&self) -> bool {
        self.peer_spiffe_certificate_principal
    }

    /// Admit a certificate-derived peer SPIFFE principal on this session
    /// together with the leaf's authorization deadline (GHSA-qqg9-3r2g-fh44).
    ///
    /// The metadata identity and its temporal bound are written together and
    /// only together, so a SPIFFE-only stream policy chain can never hold an
    /// identity the lifetime machinery does not bound. Crate-private: only the
    /// certificate-derived extraction path may mark this provenance.
    ///
    /// `deadline` is `None` only for a leaf whose `notAfter` outruns the
    /// representable monotonic range (issue #5396); the session is then bounded
    /// by the finite authenticated-stream maximum instead.
    pub(crate) fn admit_certificate_spiffe_principal(
        &mut self,
        id: &crate::identity::SpiffeId,
        deadline: Option<tokio::time::Instant>,
    ) {
        self.insert_metadata("peer_spiffe_id".to_string(), id.to_string());
        self.peer_spiffe_certificate_principal = true;
        self.observe_credential_deadline(deadline);
    }

    /// Insert a metadata value, lazily allocating the map on first write.
    pub fn insert_metadata(&mut self, key: String, value: String) {
        self.metadata
            .get_or_insert_with(MetadataMap::default)
            .insert(key, value);
    }

    /// Take the metadata map, returning an empty map if never allocated.
    pub fn take_metadata(&mut self) -> MetadataMap {
        let mut metadata = self.metadata.take().unwrap_or_default();
        self.correlation_ids.project_correlation_ids(&mut metadata);
        metadata
    }

    /// Transfer plugin-writable metadata and private correlation ownership to a
    /// session that can receive additional metadata before its terminal summary.
    ///
    /// UDP and DTLS keep the correlation state immutable after admission, then
    /// re-project it after all per-datagram metadata has been merged. This avoids
    /// cloning correlation values per datagram while preventing those hooks from
    /// replacing the authoritative terminal values.
    pub(crate) fn take_metadata_with_correlation_ids(
        &mut self,
    ) -> (MetadataMap, CorrelationIdState) {
        (
            self.metadata.take().unwrap_or_default(),
            std::mem::take(&mut self.correlation_ids),
        )
    }

    /// Non-consuming snapshot of this connection's summary metadata, with
    /// authoritative correlation ownership reprojected exactly as
    /// `finalize_stream_summary_metadata` does for a session-owned summary.
    ///
    /// Used by setup-failure paths that must describe an admitted-but-never-
    /// published stream while the context is still owned by the setup chain.
    pub(crate) fn snapshot_summary_metadata(&self) -> MetadataMap {
        let mut metadata = self.metadata.clone().unwrap_or_default();
        self.correlation_ids.project_correlation_ids(&mut metadata);
        metadata
    }

    pub(crate) fn add_admission_permit(&mut self, permit: StreamAdmissionPermit) {
        self.admission_permits.push(permit);
    }

    /// Release every admission permit acquired so far, in reverse plugin order.
    ///
    /// TCP runners call this immediately when a later plugin rejects and when
    /// transport teardown completes, before awaiting disconnect observers.
    /// Draining the vector is idempotent, and dropping the context remains the
    /// fallback for exceptional exit paths.
    pub fn release_admission_permits(&mut self) {
        while let Some(permit) = self.admission_permits.pop() {
            drop(permit);
        }
    }
}

/// Opaque, non-serialized carrier for the per-instance execution-trigger
/// decisions taken at the one authoritative admission point of a request,
/// connection, WebSocket session, or UDP/DTLS flow.
///
/// Deliberately not constructible with real content outside this crate: the only
/// public way to make one is [`Default`] (no decisions, which fails closed to
/// "the instance runs"). The tokens inside are process-local, opaque, and never
/// serialized, so this carries an admission authority that a plugin can neither
/// read as configuration nor forge — unlike a summary's public `metadata` map.
///
/// Keying is by the compiled gate's process-local token, which is minted once
/// per compiled instance per plugin generation. Chain position, load order, and
/// plugin name are never part of the key, so two instances of the same plugin
/// stay independent and a reload can never bind a retired generation's decision
/// to a new instance: the replacement gate carries a different token and simply
/// finds no decision (which fails closed to "runs").
///
/// Cardinality is bounded by the number of triggered instances that actually
/// evaluated for that request/session, which is bounded by the configured
/// instance count.
#[derive(Debug, Clone, Default)]
pub struct PluginTriggerDecisions(Vec<(u64, bool)>);

impl PluginTriggerDecisions {
    pub(crate) fn from_pairs(pairs: &[(u64, bool)]) -> Self {
        Self(pairs.to_vec())
    }

    /// The decision recorded for `token`, or `None` when this request/session
    /// never evaluated that instance's trigger.
    pub(crate) fn decision(&self, token: u64) -> Option<bool> {
        self.0
            .iter()
            .find(|(candidate, _)| *candidate == token)
            .map(|(_, decision)| *decision)
    }

    /// Whether any decision is carried. Used only to keep the terminal-logging
    /// funnel allocation-free for the untriggered default configuration.
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Opaque carrier for the per-instance execution-trigger decisions taken during
/// `on_stream_connect`, so `on_stream_disconnect` and every per-datagram hook of
/// that flow agree with them.
///
/// A thin newtype over [`PluginTriggerDecisions`] so stream/UDP call sites keep
/// their explicit type while sharing one implementation.
#[derive(Debug, Clone, Default)]
pub struct StreamTriggerDecisions(PluginTriggerDecisions);

impl StreamTriggerDecisions {
    /// The decision recorded for `token`, or `None` when this connection never
    /// evaluated that instance's trigger.
    pub(crate) fn decision(&self, token: u64) -> Option<bool> {
        self.0.decision(token)
    }
}

/// Bind a UDP/DTLS flow's datagram-hook list to the decisions taken by the
/// `on_stream_connect` admission chain for that session (issue #3734).
///
/// Called exactly ONCE per session, at first-datagram admission, before any
/// datagram hook runs and before the session's hook-ingress channel is even
/// created. Every later datagram then traverses an already-filtered list: no
/// predicate is re-evaluated, no fact is re-read, and nothing is allocated,
/// hashed, or locked on the per-packet path.
///
/// The common case — no triggered instance, or every instance admitted —
/// returns the original `Arc` without allocating.
///
/// Retirement is structural: the list belongs to the session, the session
/// belongs to one plugin generation, and a reload builds a new session from the
/// new generation's gates. A reused client tuple gets a new session and a fresh
/// admission chain, so no decision can leak across flows or generations.
pub(crate) fn admitted_datagram_plugins(
    datagram_plugins: &Arc<[Arc<dyn Plugin>]>,
    decisions: &StreamTriggerDecisions,
) -> Arc<[Arc<dyn Plugin>]> {
    if datagram_plugins.is_empty() {
        return Arc::clone(datagram_plugins);
    }
    let Some(first_rejected) = datagram_plugins
        .iter()
        .position(|plugin| !plugin.admits_stream_session_hooks(decisions))
    else {
        return Arc::clone(datagram_plugins);
    };
    let mut admitted = Vec::with_capacity(datagram_plugins.len().saturating_sub(1));
    admitted.extend(datagram_plugins[..first_rejected].iter().cloned());
    admitted.extend(
        datagram_plugins[first_rejected + 1..]
            .iter()
            .filter(|plugin| plugin.admits_stream_session_hooks(decisions))
            .cloned(),
    );
    Arc::from(admitted)
}

/// Transaction summary for stream proxy (TCP/UDP) logging plugins.
#[derive(Debug, Clone, serde::Serialize)]
pub struct StreamTransactionSummary {
    /// Namespace of the matched proxy.
    pub namespace: String,
    pub proxy_id: String,
    pub proxy_name: Option<String>,
    pub client_ip: String,
    /// Identified consumer username (from gateway Consumer mapping) or external
    /// authenticated identity (e.g., JWKS subject) set by stream auth plugins.
    /// `None` when no authentication plugin identified the client.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consumer_username: Option<String>,
    /// Namespace of `consumer_username` (mapped Consumer or external
    /// principal); see `TransactionSummary::principal_origin`. Not serialized
    /// (GHSA-q9vj-rf66-3j58).
    #[doc(hidden)]
    #[serde(skip)]
    pub principal_origin: Option<utils::principal::PrincipalOrigin>,
    /// Authentication mechanism that succeeded for this stream connection.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_method: Option<&'static str>,
    pub backend_target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend_resolved_ip: Option<String>,
    pub protocol: String,
    pub listen_port: u16,
    pub duration_ms: f64,
    /// Bytes relayed from the client to the backend
    /// (gateway-perspective: bytes it sent onward on the client's behalf).
    pub bytes_sent: u64,
    /// Bytes relayed from the backend to the client
    /// (gateway-perspective: bytes it received and forwarded back).
    pub bytes_received: u64,
    pub connection_error: Option<String>,
    /// Human-friendly classification of the connection error, if any.
    /// Mirrors the `ErrorClass` used for HTTP/gRPC transactions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_class: Option<crate::retry::ErrorClass>,
    /// Which direction of the bidirectional stream failed first.
    /// `None` for clean shutdowns or timeouts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disconnect_direction: Option<Direction>,
    /// Cause of the disconnect (idle timeout vs. recv error vs. graceful shutdown).
    /// Disambiguates the implicit `error_class: None` timeout convention.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disconnect_cause: Option<DisconnectCause>,
    pub timestamp_connected: String,
    pub timestamp_disconnected: String,
    /// SNI hostname from the frontend TLS/DTLS ClientHello when available.
    /// Populated for TCP TLS termination, DTLS termination, and TLS/DTLS
    /// passthrough (ClientHello peek). Omitted from JSON when null so sinks
    /// that serialize `StreamTransactionSummary` unchanged (e.g. `http_logging`,
    /// `loki_logging`) retain connect/disconnect parity for every stream path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sni_hostname: Option<String>,
    /// Plugin-injected metadata (e.g., correlation ID, trace ID) carried
    /// from `on_stream_connect` to `on_stream_disconnect`. Sensitive keys
    /// (authorization, cookie, credential/session tokens, secrets — see
    /// `plugins::utils::metadata_redaction::DEFAULT_SENSITIVE_METADATA_KEYS`
    /// plus operator extras from `FERRUM_LOG_REDACT_METADATA_KEYS`) are
    /// replaced with `[REDACTED]` at serialize time.
    #[serde(
        skip_serializing_if = "HashMap::is_empty",
        serialize_with = "crate::plugins::utils::metadata_redaction::serialize_redacted_metadata"
    )]
    pub metadata: MetadataMap,
    /// Ownership generation captured at stream admission. Not serialized;
    /// used by `proxy_alerts` to reject samples from a prior delete→recreate
    /// incarnation of the same proxy ID.
    #[doc(hidden)]
    #[serde(skip)]
    pub proxy_lifecycle_generation: Option<u64>,
    /// Per-instance execution-trigger decisions taken during
    /// `on_stream_connect`, carried so the wrapped disconnect hook agrees with
    /// the connect hook. Not serialized, so the log/schema output is unchanged.
    ///
    /// The value is opaque: outside this crate the only constructible form is
    /// the empty [`StreamTriggerDecisions::default()`], which fails closed to
    /// "the instance runs". A plugin therefore cannot restate, forge, or erase
    /// another instance's admission decision here.
    #[doc(hidden)]
    #[serde(skip)]
    pub plugin_trigger_decisions: StreamTriggerDecisions,
}

/// Plugin execution priority bands.
///
/// Plugins are sorted by priority (lowest runs first) within each lifecycle
/// phase. Plugins at the same priority have no guaranteed relative order.
/// Gaps between bands leave room for future plugins to slot in.
///
/// | Band      | Range       | Purpose                                   | Plugins |
/// |-----------|-------------|-------------------------------------------|---------|
/// | Early     | 0–949       | Matched-request tracing and preflight     | otel_tracing (25), correlation_id (50), cors (100), request_termination (125), mesh_outbound_registry (130), ip_restriction (150), geo_restriction (175), bot_detection (200), spec_expose (210), sse (250), grpc_web (260), grpc_method_router (275), spiffe_identity (940) |
/// | AuthN     | 950–1999    | Authentication / identity verification    | mtls_auth (950), jwks_auth (1000), oauth2_introspection (1050), oidc_relying_party (1075), jwt_auth (1100), key_auth (1200), ldap_auth (1250), basic_auth (1300), hmac_auth (1400), soap_ws_security (1500) |
/// | AuthZ     | 2000–2999   | Authorization and admission control       | access_control (2000), tcp_connection_throttle (2050), mesh_authz (2075), opa (2080), adaptive_concurrency (2090), ai_transcript_audit (2740), request_size_limiting (2800), ws_message_size_limiting (2810), graphql (2850), rate_limiting (2900), ws_rate_limiting (2910), udp_rate_limiting (2915), ai_prompt_shield (2925), waf (2930), fault_injection (2940), body_validator (2950), openapi_validator (2960), ai_semantic_firewall (2968), ai_request_guard (2975), ai_tool_governor (2978), ai_stream_router (2984), mcp_gateway (2992), a2a_gateway (2993), mesh_route_dispatch (2995) |
/// | Transform | 3000–3999   | Request shaping and response buffering    | request_transformer (3000), request_deduplication (3010), serverless_function (3025), response_mock (3030), grpc_deadline (3050), load_testing (3070), request_mirror (3075), response_size_limiting (3490), response_caching (3500) |
/// | Response  | 4000–4999   | Response transformation, security headers, and AI accounting | response_transformer (4000), compression (4050), ai_prompt_compressor (4055), ai_semantic_cache (4057), ai_federation (4060), ai_token_metrics (4070), ai_response_guard (4075), security_headers (4080), ai_rate_limiter (4200) |
/// | Logging   | 9000–9999   | Observability and frame logging           | stdout_logging (9000), ws_frame_logging (9050), statsd_logging (9075), http_logging (9100), tcp_logging (9125), kafka_logging (9150), loki_logging (9155), udp_logging (9160), ws_logging (9175), transaction_debugger (9200), proxy_alerts (9250), prometheus_metrics (9300), api_chargeback (9350), api_chargeback_sink (9351), workload_metrics (9360), __mesh_bpf_metrics (9365), transaction_log_schema (9999, config-only) |
#[allow(dead_code)]
pub mod priority {
    pub const OTEL_TRACING: u16 = 25;
    pub const CORRELATION_ID: u16 = 50;
    pub const CORS: u16 = 100;
    pub const REQUEST_TERMINATION: u16 = 125;
    /// `mesh_outbound_registry`: rejects outbound requests whose
    /// destination is not in the mesh registry. Auto-injected only when
    /// `MeshConfig.outbound_traffic_policy == RegistryOnly`. Runs in the
    /// `on_request_received` band so the rejection is visible to all
    /// downstream observability without engaging the auth pipeline.
    pub const MESH_OUTBOUND_REGISTRY: u16 = 130;
    pub const IP_RESTRICTION: u16 = 150;
    pub const GEO_RESTRICTION: u16 = 175;
    pub const BOT_DETECTION: u16 = 200;
    pub const SPEC_EXPOSE: u16 = 210;
    pub const SSE: u16 = 250;
    pub const GRPC_WEB: u16 = 260;
    pub const GRPC_METHOD_ROUTER: u16 = 275;
    pub const SPIFFE_IDENTITY: u16 = 940;
    pub const MTLS_AUTH: u16 = 950;
    pub const JWKS_AUTH: u16 = 1000;
    pub const OAUTH2_INTROSPECTION: u16 = 1050;
    pub const OIDC_RELYING_PARTY: u16 = 1075;
    pub const JWT_AUTH: u16 = 1100;
    pub const KEY_AUTH: u16 = 1200;
    pub const LDAP_AUTH: u16 = 1250;
    pub const BASIC_AUTH: u16 = 1300;
    pub const HMAC_AUTH: u16 = 1400;
    pub const SOAP_WS_SECURITY: u16 = 1500;
    pub const ACCESS_CONTROL: u16 = 2000;
    pub const TCP_CONNECTION_THROTTLE: u16 = 2050;
    pub const MESH_AUTHZ: u16 = 2075;
    pub const OPA: u16 = 2080;
    pub const ADAPTIVE_CONCURRENCY: u16 = 2090;
    pub const REQUEST_SIZE_LIMITING: u16 = 2800;
    pub const GRAPHQL: u16 = 2850;
    pub const RATE_LIMITING: u16 = 2900;
    /// Runs before request deduplication and reject-capable AI guardrails so
    /// cached replays and blocked prompts are staged for audit, while final
    /// request-body hooks refresh the capture after downstream transforms.
    pub const AI_TRANSCRIPT_AUDIT: u16 = 2740;
    pub const AI_PROMPT_SHIELD: u16 = 2925;
    pub const WAF: u16 = 2930;
    pub const FAULT_INJECTION: u16 = 2940;
    pub const BODY_VALIDATOR: u16 = 2950;
    pub const OPENAPI_VALIDATOR: u16 = 2960;
    pub const AI_SEMANTIC_FIREWALL: u16 = 2968;
    pub const AI_REQUEST_GUARD: u16 = 2975;
    /// `ai_tool_governor`: deterministic allow/deny/approval policy on AI tool /
    /// function calls (names, arguments, JSON Schema, regex, identity, approval).
    /// Runs after semantic/request admission but before `ai_semantic_cache` and
    /// `ai_federation` so disallowed tool schemas are screened before caching or
    /// federation routing.
    pub const AI_TOOL_GOVERNOR: u16 = 2978;
    /// `ai_stream_router`: claims streaming (`"stream": true`) OpenAI Chat
    /// Completions requests, rewrites `route_override_*` to the matched provider,
    /// and normalizes provider-native SSE to OpenAI `chat.completion.chunk` SSE.
    /// Runs before `ai_semantic_cache` (and before `ai_federation` at 4060) so
    /// cache lookup observes the effective provider destination for streaming
    /// claims while the non-streaming federation path can still defer on the
    /// private claim (`RequestContext::has_ai_stream_router_claim`).
    pub const AI_STREAM_ROUTER: u16 = 2984;
    /// `mcp_gateway`: parses MCP JSON-RPC bodies and applies MCP-aware route
    /// overrides after generic admission/auth plugins but before final dispatch.
    pub const MCP_GATEWAY: u16 = 2992;
    /// `a2a_gateway`: detects A2A HTTP/REST/gRPC traffic, applies lightweight
    /// method policy, rewrites HTTP and gRPC Agent Cards, and emits `a2a.*` metadata.
    pub const A2A_GATEWAY: u16 = 2993;
    /// `mesh_route_dispatch`: rewrites `route_override_*` on `RequestContext`
    /// based on Istio VirtualService method/header/query-param predicates.
    /// Runs after admission plugins so `ai_semantic_cache` can bind the
    /// post-routing effective destination; backend dispatch applies the
    /// override after `before_proxy`.
    pub const MESH_ROUTE_DISPATCH: u16 = 2995;
    pub const REQUEST_TRANSFORMER: u16 = 3000;
    /// Runs after ordinary admission, route dispatch, and request header/query
    /// transformation so the idempotency fingerprint observes their effective
    /// output, while remaining before terminate-mode serverless execution.
    pub const REQUEST_DEDUPLICATION: u16 = 3010;
    pub const SERVERLESS_FUNCTION: u16 = 3025;
    pub const RESPONSE_MOCK: u16 = 3030;
    pub const GRPC_DEADLINE: u16 = 3050;
    /// `load_testing`: strips the reserved trigger header on every path before
    /// later deferred transforms (notably `request_mirror`) can observe it.
    pub const LOAD_TESTING: u16 = 3070;
    pub const REQUEST_MIRROR: u16 = 3075;
    pub const RESPONSE_SIZE_LIMITING: u16 = 3490;
    pub const RESPONSE_CACHING: u16 = 3500;
    pub const RESPONSE_TRANSFORMER: u16 = 4000;
    pub const COMPRESSION: u16 = 4050;
    /// `ai_prompt_compressor`: shortens prompt text to cut LLM token usage.
    /// Runs after `compression` so opt-in request decompression exposes
    /// plaintext prompt JSON before this plugin rewrites the backend body.
    pub const AI_PROMPT_COMPRESSOR: u16 = 4055;
    /// `ai_semantic_cache`: exact/semantic LLM response cache.
    ///
    /// Lookup runs in `on_final_request_body_with_context`, not `before_proxy`,
    /// so the replay partition is derived from the request the provider would
    /// actually receive: the finalized outbound headers, the effective query,
    /// the post-routing destination, and the **fully transformed** request body
    /// (every `transform_request_body` hook has run by then, including
    /// `request_transformer` at 3000, `compression` at 4050, and
    /// `ai_prompt_compressor` at 4055).
    ///
    /// The priority is pinned between `ai_prompt_compressor` (4055) and
    /// `ai_federation` (4060) for two reasons that both fail closed:
    ///
    /// * **after 4055** — `ai_prompt_compressor` stages a marker-sanitization
    ///   rejection in its body transform and enforces it in its final hook. A
    ///   cache hit ordered ahead of that hook would return a retained response
    ///   for a request the gateway had already decided to refuse;
    /// * **before 4060** — `ai_federation` performs provider I/O in the
    ///   unconditional finalized-request-egress phase after the complete final
    ///   hook pass. The lookup must remain the earlier final-body decision so a
    ///   hit short-circuits before that later external side effect.
    pub const AI_SEMANTIC_CACHE: u16 = 4057;
    pub const AI_FEDERATION: u16 = 4060;
    /// `ai_token_metrics`: observability-only usage extraction. Pinned after
    /// `ai_federation` (4060), which stages its typed usage first, and BEFORE
    /// `ai_response_guard` (4075): a guard rejection breaks the
    /// `on_response_body` loop and replaces a provider-consumed 2xx body, and
    /// on a stream a guard cut stops later inspectors from seeing the terminal
    /// usage event. Observing first keeps the billed generation's tokens and
    /// cost in metadata and Prometheus even when policy then refuses it.
    pub const AI_TOKEN_METRICS: u16 = 4070;
    pub const AI_RESPONSE_GUARD: u16 = 4075;
    /// `security_headers`: injects response security headers and strips
    /// fingerprinting headers in `after_proxy`. Runs late in the response band
    /// so it is authoritative over `response_transformer` (4000) and
    /// `compression` (4050) header changes.
    pub const SECURITY_HEADERS: u16 = 4080;
    pub const AI_RATE_LIMITER: u16 = 4200;
    pub const STDOUT_LOGGING: u16 = 9000;
    pub const STATSD_LOGGING: u16 = 9075;
    pub const HTTP_LOGGING: u16 = 9100;
    pub const TCP_LOGGING: u16 = 9125;
    pub const KAFKA_LOGGING: u16 = 9150;
    pub const LOKI_LOGGING: u16 = 9155;
    pub const UDP_LOGGING: u16 = 9160;
    pub const TRANSACTION_DEBUGGER: u16 = 9200;
    pub const PROXY_ALERTS: u16 = 9250;
    pub const PROMETHEUS_METRICS: u16 = 9300;
    pub const API_CHARGEBACK: u16 = 9350;
    pub const API_CHARGEBACK_SINK: u16 = 9351;
    pub const WORKLOAD_METRICS: u16 = 9360;
    /// `__mesh_bpf_metrics`: exposes TCP-layer counters (Connect, Accept,
    /// Rst, Fin, SRTT/SYN→ACK latency histograms, BPF drop reasons,
    /// ringbuf overrun) from the SOCK_OPS event consumer. Auto-injected
    /// only when topology is `NodeWaypoint`. Lives in the observability
    /// band alongside other metric-emitter plugins so its `log` hook
    /// runs after all transaction-summary serialization.
    pub const MESH_BPF_METRICS: u16 = 9365;
    /// `transaction_log_schema` is a config-only plugin with no lifecycle
    /// hooks; its priority is irrelevant in practice but is kept at the
    /// top of the logging band so any future hook would run after all
    /// observability sinks.
    pub const TRANSACTION_LOG_SCHEMA: u16 = 9999;
    pub const WS_MESSAGE_SIZE_LIMITING: u16 = 2810;
    pub const WS_RATE_LIMITING: u16 = 2910;
    pub const WS_LOGGING: u16 = 9175;
    pub const WS_FRAME_LOGGING: u16 = 9050;
    pub const UDP_RATE_LIMITING: u16 = 2915;
    /// Default priority for unknown/custom plugins — runs after transforms, before logging.
    pub const DEFAULT: u16 = 5000;
}

#[derive(Clone, Copy, Debug)]
pub struct BackendAdmissionOutcome {
    pub response_status: u16,
    pub connection_error: bool,
    pub error_class: Option<crate::retry::ErrorClass>,
    pub backend_elapsed: Duration,
}

pub trait BackendAdmissionPermit: Send + Sync {
    fn record_backend_outcome(&self, outcome: BackendAdmissionOutcome);

    /// Record an outcome for an admission whose in-flight slot is still held
    /// after this call returns — long-lived sessions such as WebSocket, where
    /// the permit lives for the entire session rather than a single
    /// request/response. Feeds the same latency/failure signals as
    /// [`Self::record_backend_outcome`] but must never grow the limit: with the
    /// slot still occupied, every concurrent handshake observes the limiter at
    /// capacity, so growing here would ratchet the limit upward and defeat the
    /// in-flight session cap. Defaults to `record_backend_outcome` for permits
    /// that do not distinguish the two.
    fn record_backend_outcome_holding(&self, outcome: BackendAdmissionOutcome) {
        self.record_backend_outcome(outcome);
    }
}

#[derive(Clone, Default)]
pub struct BackendAdmissionPermitSet {
    permits: Vec<Arc<dyn BackendAdmissionPermit>>,
}

impl BackendAdmissionPermitSet {
    pub fn new(permits: Vec<Arc<dyn BackendAdmissionPermit>>) -> Option<Self> {
        (!permits.is_empty()).then_some(Self { permits })
    }

    pub fn record_backend_outcome(&self, outcome: BackendAdmissionOutcome) {
        for permit in &self.permits {
            permit.record_backend_outcome(outcome);
        }
    }

    /// Record an outcome while the in-flight slot stays held (long-lived
    /// sessions such as WebSocket). See
    /// [`BackendAdmissionPermit::record_backend_outcome_holding`].
    pub fn record_backend_outcome_holding(&self, outcome: BackendAdmissionOutcome) {
        for permit in &self.permits {
            permit.record_backend_outcome_holding(outcome);
        }
    }
}

pub struct BackendAdmissionContext<'a> {
    pub proxy: &'a Proxy,
    pub upstream_target: Option<&'a UpstreamTarget>,
    pub protocol: ProxyProtocol,
}

impl<'a> BackendAdmissionContext<'a> {
    pub fn backend_host(&self) -> &'a str {
        self.upstream_target
            .map(|target| target.host.as_str())
            .unwrap_or(self.proxy.backend_host.as_str())
    }

    pub fn backend_port(&self) -> u16 {
        self.upstream_target
            .map(|target| target.port)
            .unwrap_or(self.proxy.backend_port)
    }
}

pub enum BackendAdmissionDecision {
    Continue,
    Admit(Arc<dyn BackendAdmissionPermit>),
    Reject {
        status_code: u16,
        body: Vec<u8>,
        headers: HashMap<String, String>,
    },
}

/// The always-dispatched request lifecycle hooks a plugin implements, returned
/// by [`Plugin::lifecycle_hooks`] (issue #6615).
///
/// These four hooks have no other participation predicate, so without this
/// declaration every request awaits a boxed `async_trait` no-op for every
/// plugin in each phase. A dispatcher skips the call for a plugin whose
/// declaration omits the hook and substitutes the result the skipped default
/// would have produced (`Continue`, or nothing for `log`).
///
/// Skipping is sound only because an omitted hook is the trait's default
/// no-op. Declaring a hook the plugin does not override costs one wasted
/// call; omitting one it does override silently disables it, which for
/// `before_proxy` / `after_proxy` can be a security hook. The default is
/// therefore [`PluginHooks::ALL`], and
/// `tests/unit/plugins/plugin_lifecycle_hooks_tests.rs` requires every
/// built-in `impl Plugin` block to declare exactly the hooks it overrides.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PluginHooks(u8);

impl PluginHooks {
    /// No always-dispatched hook.
    pub const NONE: Self = Self(0);
    /// [`Plugin::on_request_received`].
    pub const ON_REQUEST_RECEIVED: Self = Self(1 << 0);
    /// [`Plugin::before_proxy`].
    pub const BEFORE_PROXY: Self = Self(1 << 1);
    /// [`Plugin::after_proxy`].
    pub const AFTER_PROXY: Self = Self(1 << 2);
    /// [`Plugin::log`] or [`Plugin::log_with_mesh_key`] (whose default calls
    /// `log`).
    pub const LOG: Self = Self(1 << 3);
    /// [`Plugin::on_response_stream_terminated`].
    pub const ON_RESPONSE_STREAM_TERMINATED: Self = Self(1 << 4);
    /// Every hook: the default for custom and undeclared plugins.
    pub const ALL: Self = Self(
        Self::ON_REQUEST_RECEIVED.0
            | Self::BEFORE_PROXY.0
            | Self::AFTER_PROXY.0
            | Self::LOG.0
            | Self::ON_RESPONSE_STREAM_TERMINATED.0,
    );

    /// The union of two declarations, usable in `const` context.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether every hook in `hooks` is declared.
    #[inline]
    pub const fn contains(self, hooks: Self) -> bool {
        self.0 & hooks.0 == hooks.0
    }
}

impl std::ops::BitOr for PluginHooks {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        self.union(rhs)
    }
}

impl std::ops::BitOrAssign for PluginHooks {
    fn bitor_assign(&mut self, rhs: Self) {
        *self = self.union(rhs);
    }
}

/// Reduce every backend-equivalence class (ASCII case-insensitive, `_` read
/// as `-`) of the owned request header `names` in `headers` to at most ONE
/// entry: the current install of an admitted owning instance
/// ([`RequestContext::record_installed_request_assertion`]), under the exact
/// header-map key that owner wrote. Every other entry of the class is removed,
/// including an equal-valued copy under another spelling (a later writer such
/// as `correlation_id` preserving a client `x_app_user`), because the backend
/// boundaries would emit each spelling as its own field line. A class whose
/// owner's entry was dropped or rewritten, or that was cleared or never
/// decided for this request, is removed entirely.
///
/// The final gateway-assertion pass over the outbound map
/// (`proxy::enforce_route_owned_request_assertions`) applies it to the
/// route's whole owned set; the claim plugins, `opa` and `spiffe_identity`
/// apply it to their own names when their trigger skips a request. It never
/// allocates.
pub(crate) fn strip_uninstalled_request_assertions<N: AsRef<str>>(
    ctx: &RequestContext,
    headers: &mut HashMap<String, String>,
    names: &[N],
) {
    use crate::proxy::headers::field_names_equivalent_for_backends;

    let is_owned = |header: &str| {
        let mut owned = names.iter().map(|name| name.as_ref());
        owned.any(|name| field_names_equivalent_for_backends(header, name))
    };
    if !headers.keys().any(|header| is_owned(header.as_str())) {
        return;
    }
    let state = ctx
        .plugin_state()
        .map(|state| state.request_assertion_state.as_slice())
        .unwrap_or_default();
    // Header-map keys are unique, so keeping only the owner's exact key leaves
    // at most one entry per class.
    headers.retain(|header, value| {
        if !is_owned(header.as_str()) {
            return true;
        }
        state
            .iter()
            .find(|(folded, _)| field_names_equivalent_for_backends(folded, header))
            .and_then(|(_, current)| current.as_ref())
            .is_some_and(|(wire_name, installed)| header == wire_name && *value == *installed)
    });
}

/// Plugin lifecycle hooks.
///
/// `Any` is a supertrait so built-in trust can be keyed on the concrete type a
/// plugin was registered with rather than the name it reports (issue #6022).
#[allow(clippy::double_must_use)] // async-trait adds a bare #[must_use]
#[async_trait]
pub trait Plugin: Any + Send + Sync {
    /// Returns the plugin name.
    fn name(&self) -> &str;

    /// Returns the immutable country-MMDB snapshot retained by this plugin.
    ///
    /// Plugin-cache generation construction uses this cold-path hook to enforce
    /// the aggregate live-snapshot budget across both rebuilt and retained geo
    /// instances. Ordinary plugins retain the allocation-free default.
    fn country_mmdb_snapshot(&self) -> Option<&crate::config::types::CountryMmdbSnapshot> {
        None
    }

    /// Cold-path: publish the active per-proxy ownership generations and drop
    /// lifecycle rows for proxies absent from that map.
    ///
    /// Incremental plugin-cache commits call this on preserved global and
    /// proxy-group instances after the new generation is published so delete,
    /// rename, group-membership churn, and ID reuse cannot inherit prior
    /// cooldown/recovery ownership. Values are ownership generations (not a
    /// bare active-ID set) so an in-flight sample from a prior incarnation of
    /// the same proxy ID cannot repopulate state after retain. Must not run on
    /// the request hot path. Ordinary plugins retain the no-op default.
    fn retain_active_proxy_state(&self, _active_proxy_generations: &HashMap<&str, u64>) {}

    /// Test helper: seed per-proxy lifecycle state owned by this plugin under
    /// `generation`.
    #[doc(hidden)]
    fn seed_proxy_lifecycle_state_for_test(&self, _proxy_id: &str, _generation: u64) {}

    /// Test helper: whether this plugin currently holds lifecycle state for
    /// `proxy_id`.
    #[doc(hidden)]
    fn has_proxy_lifecycle_state_for_test(&self, _proxy_id: &str) -> bool {
        false
    }

    /// Test helper: whether this plugin holds lifecycle state for
    /// `(proxy_id, generation)`.
    #[doc(hidden)]
    fn has_proxy_lifecycle_state_for_generation_for_test(
        &self,
        _proxy_id: &str,
        _generation: u64,
    ) -> bool {
        false
    }

    /// Test helper: write lifecycle state under `generation`, bypassing the
    /// admission precheck (race-contract tests).
    #[doc(hidden)]
    fn write_proxy_lifecycle_state_for_test(&self, _proxy_id: &str, _generation: u64) {}

    /// Return the node-local `.mmdb` path this instance was built from together
    /// with the validated snapshot it currently holds, or `None` when it holds
    /// no snapshot.
    ///
    /// The DP node-local refresh path uses this cold-path hook to carry a
    /// last-known-good snapshot across a transient file outage. Retention is
    /// keyed on the path so a configuration that repoints `db_path` never
    /// inherits the previous file's data. Ordinary plugins retain the default.
    #[doc(hidden)]
    fn country_mmdb_retained_load(
        &self,
    ) -> Option<(&str, Arc<crate::config::types::CountryMmdbSnapshot>)> {
        None
    }

    /// Return the non-empty correlation header owned by this instance, or
    /// `None` when it owns no correlation header. Plugin-cache admission trims
    /// and ASCII-case-folds claims before rejecting empty, deployment-owned
    /// `FERRUM_REAL_IP_HEADER`, or ambiguous writers.
    #[doc(hidden)]
    fn correlation_id_header_name(&self) -> Option<&str> {
        None
    }

    /// Whether this transaction contributes to the shared mesh service graph.
    /// Wrappers must honor the same memoized decision as terminal logging.
    fn records_mesh_service_graph(&self, _summary: &TransactionSummary) -> bool {
        false
    }

    /// Whether this plugin's terminal logging reads the precomputed mesh RED
    /// key that [`Self::log_with_mesh_key`] receives. Terminal delivery builds
    /// the key once per transaction only when a plugin in the chain says so,
    /// instead of discovering consumers by name. Wrappers must forward it.
    fn uses_mesh_request_key(&self) -> bool {
        false
    }

    /// Cold-path custom trace tag names used to bound effective mesh chains.
    fn workload_custom_trace_attributes(&self) -> Option<&str> {
        None
    }

    /// Cold-path: encoded per-family tag-override plans this instance stamps
    /// into request/stream metadata.
    ///
    /// Plugin-cache admission composes surviving plans across effective
    /// `workload_metrics` instances (later same-family plans replace; other
    /// families survive) and rejects chains whose aggregate stamped bytes
    /// exceed the publication budget. Ordinary plugins retain the empty
    /// default. Must not run on the request hot path.
    fn metric_tag_override_plans(
        &self,
    ) -> &[(
        crate::plugins::mesh::prometheus_helpers::MeshMetricFamily,
        String,
    )] {
        &[]
    }

    /// Cold-path: whether this instance may be skipped by an execution gate.
    ///
    /// A conditional later plan cannot unconditionally retire an earlier plan
    /// from PluginCache's worst-case publication budget: when the gate skips,
    /// the earlier same-family plan remains in request metadata. Ordinary and
    /// unwrapped plugin instances always execute and retain the `false`
    /// default. Must not run on the request hot path.
    fn metric_tag_override_plans_are_conditional(&self) -> bool {
        false
    }

    /// Cold-path scrape exporter for `__mesh_bpf_metrics`.
    ///
    /// Plugin-cache generations extract this once from the constructed global
    /// instance so authenticated `GET /metrics` can append the BPF surface
    /// without scanning plugins or allocating a new representation per scrape.
    /// Ordinary plugins retain the allocation-free default.
    fn mesh_bpf_metrics_exporter(
        &self,
    ) -> Option<crate::plugins::mesh::bpf_metrics::MeshBpfMetricsExporter> {
        None
    }

    /// Cold-path: this instance as an `mcp_gateway`, for the Admin API tool
    /// catalog read (`GET /proxies/{id}/mcp/tools`). Only `mcp_gateway`
    /// overrides it, and wrappers must delegate. Never called on a request
    /// path.
    fn mcp_gateway(&self) -> Option<&crate::plugins::mcp_gateway::McpGateway> {
        None
    }

    /// Returns the execution priority (lower = runs first).
    ///
    /// Plugins are sorted by priority within each lifecycle phase.
    /// See [`priority`] module for standard bands and assignments.
    fn priority(&self) -> u16 {
        priority::DEFAULT
    }

    /// The always-dispatched lifecycle hooks this plugin overrides
    /// (`on_request_received`, `before_proxy`, `after_proxy`, `log` /
    /// `log_with_mesh_key`). Dispatchers skip the hooks it omits (issue #6615).
    ///
    /// The default, [`PluginHooks::ALL`], keeps every hook running, so a custom
    /// plugin does not need to override this. A plugin that does override it
    /// must include every one of those hooks it implements: the ordinary
    /// request dispatchers never call an omitted hook. (The rarer rejection,
    /// charged-terminal, and cache-replay `after_proxy` passes still call
    /// every eligible plugin, so an omission there is inconsistent, not
    /// safe.) Wrappers must report the hooks their own implementation needs,
    /// not only the wrapped plugin's.
    fn lifecycle_hooks(&self) -> PluginHooks {
        PluginHooks::ALL
    }

    /// Apply a request-receipt gRPC deadline policy synchronously, before any
    /// plugin or request-body await. Only `grpc_deadline` overrides this hook.
    /// It must not perform I/O or mutate the forwarded header; `before_proxy`
    /// emits the relative upstream value from the typed absolute state.
    fn prepare_grpc_deadline(&self, _ctx: &mut RequestContext) -> PluginResult {
        PluginResult::Continue
    }

    /// Returns `true` when this plugin participates in the synchronous gRPC
    /// deadline preflight. The plugin cache uses this to build a dedicated
    /// phase list so ordinary gRPC requests do not scan the full plugin chain
    /// before the first asynchronous hook.
    fn requires_grpc_deadline_preflight(&self) -> bool {
        false
    }

    /// Called after routing and per-proxy allowed-method admission succeed.
    /// Native gRPC requests must also use `POST` before this hook runs.
    ///
    /// The hook receives a context whose `matched_proxy` is populated and runs
    /// over the resolved plugin view for that proxy (applicable global plugins
    /// plus proxy/proxy-group-scoped plugins). An unmatched route returns 404,
    /// and a matched route with a disallowed method returns 405, before any
    /// `on_request_received` hook runs. Consequently neither global nor scoped
    /// implementations observe those two early terminal paths on H1, H2, or H3.
    /// Matched-proxy `allowed_methods` 405 responses still emit one terminal
    /// transaction summary (`rejection_phase = "allowed_methods"`) without
    /// running this or other ordinary request-policy hooks. Terminal
    /// transaction logging is a separate lifecycle concern and must not be
    /// inferred from whether this ordinary request hook ran.
    async fn on_request_received(&self, _ctx: &mut RequestContext) -> PluginResult {
        PluginResult::Continue
    }

    /// Identifies the cache-internal wrapper used to defer a composed CORS
    /// chain. This prevents incremental cache rebuilds from nesting wrappers.
    fn is_deferred_cors_wrapper(&self) -> bool {
        false
    }

    /// Whether this plugin instance carries a non-wildcard CORS origin policy.
    /// Used by plugin-cache composition diagnostics for WebSocket Origin gaps.
    fn cors_uses_strict_origin_policy(&self) -> bool {
        false
    }

    /// Whether this instance answers a matched CORS preflight itself rather
    /// than forwarding it upstream (the `cors` plugin without
    /// `preflight_continue`). The plain HTTP view of a gRPC-intended route
    /// exempts a CORS preflight from its route-admission refusal only when the
    /// view carries such an instance, and refuses an exempted preflight that
    /// no plugin answered (issue #6110,
    /// `PluginCapabilities::ANSWERS_CORS_PREFLIGHTS`).
    fn answers_cors_preflights(&self) -> bool {
        false
    }

    /// Authentication phase. Uses ConsumerIndex for O(1) credential lookups.
    async fn authenticate(
        &self,
        _ctx: &mut RequestContext,
        _consumer_index: &ConsumerIndex,
    ) -> PluginResult {
        PluginResult::Continue
    }

    /// Marks configured query credential locations before authentication
    /// starts. The authentication dispatcher calls this for every configured
    /// auth plugin before multi-auth can stop at the first success, allowing
    /// later authorization plugins to omit every possible query credential.
    fn mark_query_credentials_for_redaction(&self, _ctx: &mut RequestContext) {}

    /// Whether this plugin's configuration reads a credential from a query
    /// parameter. The authentication dispatcher records a built-in plugin's
    /// discovery scans for reuse only when this is `true`, so for a header- or
    /// certificate-only plugin it skips the built-in type lookup, the scan
    /// recording, and the plugin reference an entry would hold.
    fn has_query_credential_locations(&self) -> bool {
        false
    }

    /// This plugin's rejection when one of its configured query credential
    /// names occurs in more than one `&`-separated pair of the request's raw
    /// query, or `None`. Ferrum and the backend can read different
    /// occurrences as the credential, so the authentication dispatcher
    /// refuses such a request before any mechanism can authenticate it. The
    /// dispatcher consults every configured auth plugin, including an
    /// instance an execution trigger skips, because a skipped instance's
    /// query names still reach the backend.
    fn repeated_query_credential_rejection(&self, _ctx: &RequestContext) -> Option<PluginResult> {
        None
    }

    /// Request header names whose values contain reusable credentials and must
    /// be omitted from diagnostics and policy calls. Names are collected once
    /// when the plugin cache is built, not rediscovered on the request hot path.
    fn request_headers_to_redact(&self) -> &[String] {
        &[]
    }

    /// Authorization phase (after authentication).
    async fn authorize(&self, _ctx: &mut RequestContext) -> PluginResult {
        PluginResult::Continue
    }

    /// Returns `true` if this plugin may change backend-visible request
    /// headers at or after its effective priority. The gateway uses this
    /// capability both for replay/cache ordering admission and to decide
    /// whether the `before_proxy` header map needs cloning.
    ///
    /// Plugins that insert, remove, or modify headers during `before_proxy`
    /// must return `true`. A plugin that publishes a later backend-header
    /// overlay must also return `true` so earlier replay/cache plugins cannot
    /// bind a request before its final backend-visible headers exist; the
    /// resulting conservative clone is an accepted cost. A change made from
    /// `authenticate`, `authorize`, or the pre-`before_proxy` body
    /// normalization must be declared too (issue #6008).
    fn modifies_request_headers(&self) -> bool {
        false
    }

    /// Returns `true` when this built-in plugin never reads `ctx.headers`
    /// (inspecting `ctx.raw_headers` / `ctx.effective_request_header` instead),
    /// does not mutate query parameters, and has no `BEFORE_PROXY` hook (with
    /// the sole exception of registered built-in `key_auth`, whose
    /// `before_proxy` only strips `request_headers_to_redact()`, elided into
    /// the passthrough strip overlay). `PluginCache` honors this only for
    /// registered built-in plugins (`is_builtin_plugin`); custom plugins always
    /// run on the materialized path.
    fn supports_request_header_passthrough(&self) -> bool {
        false
    }

    /// Returns `true` if this plugin may rewrite the backend-visible query
    /// string during `before_proxy` (or any earlier pre-proxy phase).
    ///
    /// Replay plugins use this independently from header mutation: a
    /// query-only transformer still changes the operation even when it does not
    /// require a cloned header map.
    fn modifies_request_query(&self) -> bool {
        false
    }

    /// Returns `true` if this plugin may rewrite the effective backend,
    /// upstream, authority, or path during `before_proxy` (or any earlier
    /// pre-proxy phase).
    ///
    /// Replay plugins use this to ensure their destination partition is built
    /// only after routing has reached its final state.
    fn modifies_request_destination(&self) -> bool {
        false
    }

    /// The lower-case names of every request header this plugin may change,
    /// when that set is fixed at construction. Consulted only when
    /// [`Self::modifies_request_headers`] is `true`; `None` (the default) means
    /// any header may change.
    ///
    /// The early route-total preview (issue #6008) uses it to keep deciding
    /// `mesh_route_dispatch` rules that match on other headers. Declare a name
    /// here only when the plugin can never change any other header.
    fn modified_request_header_names(&self) -> Option<Vec<String>> {
        None
    }

    /// Returns `true` when this plugin's request-input declarations
    /// ([`Self::modifies_request_headers`], [`Self::modified_request_header_names`],
    /// [`Self::modifies_request_query`], and [`Self::modifies_request_destination`])
    /// cover every header, query, path, or destination change it makes in ANY
    /// phase before backend dispatch: `authenticate`, `authorize`, the
    /// pre-`before_proxy` body normalization, and `before_proxy`.
    ///
    /// Built-in plugins are audited and always treated as declared; a plugin
    /// is built-in by its registered type, never by the name it reports
    /// ([`is_builtin_plugin`], issue #6022). A custom
    /// plugin that returns `false` (the default) is treated as able to change
    /// any request input in any of those phases, so a body collected before
    /// `before_proxy` gets no early route-total bound from a
    /// `mesh_route_dispatch` rule matching on those inputs (issue #6008).
    fn declares_request_input_mutations(&self) -> bool {
        false
    }

    /// Returns `true` if this plugin may transform the request body before
    /// it is sent to the backend. The gateway uses this hint to call
    /// `transform_request_body` only when needed.
    ///
    /// Default is `false`. Override in plugins that rewrite JSON fields,
    /// rename body keys, etc.
    fn modifies_request_body(&self) -> bool {
        false
    }

    /// Returns `true` when this plugin sends the buffered request body to an
    /// external service during `before_proxy`, before request-body transforms
    /// and final-body policy hooks run. Cache validation rejects a same-protocol
    /// transformer in that chain so policy cannot govern different bytes than
    /// the backend receives.
    ///
    /// Built-in egress plugins no longer do this: they declare
    /// [`dispatches_finalized_request_egress`] instead and run in the
    /// finalized-request-egress phase. The capability is retained because a
    /// registered custom plugin may still egress from `before_proxy`, and
    /// composition admission must keep failing that chain closed.
    fn egresses_request_body_before_finalization(&self) -> bool {
        false
    }

    /// Returns `true` when this plugin's enforcement decision is taken in the
    /// final request-body phase (`on_final_request_body*`) over the exact
    /// backend-visible representation. This includes protocol framing and
    /// integrity validation, WAF/OpenAPI/body/size policy, AI request
    /// guardrails, and mandatory audit admission.
    ///
    /// Composition admission uses this to refuse an HTTP/gRPC request-body
    /// protocol chain in which a plugin egresses BEFORE finalization
    /// (`egresses_request_body_before_finalization`) alongside a validator that
    /// only decides afterwards — the operator would otherwise be promised a
    /// fail-closed body policy that a mirror, function, or provider had already
    /// bypassed. TCP/UDP stream protocols are outside this body-lifecycle gate.
    fn enforces_finalized_request_policy(&self) -> bool {
        false
    }

    /// Returns `true` when this plugin owns a backend-boundary HEADER policy
    /// that must be re-asserted over the FINAL backend-visible header map,
    /// after every generic `before_proxy` header transform has run
    /// (`GHSA-xhp5-hqj8-3mwg`).
    ///
    /// `before_proxy` is a shared, ordered phase: a plugin that strips client
    /// credentials and installs its own third-party credential there is only
    /// protected against plugins that run BEFORE it. A later generic header
    /// rule (`request_transformer` at 3000, a `pre_proxy` function's backend
    /// header overlay, a deferred routing-header hook) can still add, replace,
    /// or rename that header. Declaring this capability moves the decisive
    /// application of the policy to the finalized header map instead, so the
    /// guarantee no longer depends on relative priority.
    fn enforces_final_backend_header_policy(&self) -> bool {
        false
    }

    /// Re-assert this plugin's backend-boundary header policy over the
    /// finalized outbound header map.
    ///
    /// The gateway calls this for plugins that declare
    /// [`Plugin::enforces_final_backend_header_policy`], in configured priority
    /// order, at every point where the backend-visible header map is complete:
    /// after the `before_proxy` pass, after each deferred routing/remaining
    /// `before_proxy` pass, and after a finalized-request-egress header overlay
    /// is merged. All of those sites run after gateway-owned assertion refresh
    /// and the egress baggage strip, so this hook has the last word.
    ///
    /// The hook is deliberately synchronous and NON-REJECTING: it exists to
    /// re-apply a decision the plugin already committed, not to make a new one.
    /// A plugin that must fail the request on finalized state decides that in
    /// `on_final_request_body*`, which has the full rejection plumbing on every
    /// dispatcher. Implementations must be idempotent (the hook runs more than
    /// once on the deferred ladders), allocation-light, and must never log
    /// header values.
    ///
    /// `ctx` is the real request context, read-only. Mutating the outbound
    /// header map is the hook's only effect.
    fn enforce_final_backend_header_policy(
        &self,
        _ctx: &RequestContext,
        _headers: &mut HashMap<String, String>,
    ) {
    }

    /// Returns `true` when this plugin performs irreversible outbound request
    /// egress — or any other external side effect that cannot be retracted —
    /// and must therefore observe the exact backend-visible request
    /// representation (GHSA-4vr5-4wm3-x5xv).
    ///
    /// The gateway calls [`dispatch_finalized_request_egress`] for these
    /// plugins, in configured priority order, only after request-body
    /// collection, canonical `transform_request_body` rewrites, and every
    /// `on_final_request_body` policy hook have accepted that representation.
    /// A plugin declaring this must not perform any part of that egress from
    /// `before_proxy`: the built-in egress plugins have no `before_proxy` hook
    /// at all, precisely so the earlier phase cannot be reintroduced by
    /// accident.
    fn dispatches_finalized_request_egress(&self) -> bool {
        false
    }

    /// Irreversible outbound request egress over the finalized representation.
    ///
    /// `headers` and `body` are an immutable snapshot of the finalized request:
    /// request-body transforms have run, and every applicable final
    /// request-policy hook (WAF body rules, OpenAPI request schema, body
    /// validation, the post-transform request-size ceiling) has already accepted
    /// these bytes. The body is exactly what the backend would receive. The
    /// header map is the finalized pre-egress baseline; a `pre_proxy` function
    /// may subsequently add the explicitly supported backend header overlay
    /// described below. Consuming any pre-transform body source such as
    /// `ctx.metadata["request_body"]` reintroduces the advisory.
    ///
    /// A plugin that must add request headers for the primary backend (the
    /// `serverless_function` `pre_proxy` contract) writes them into
    /// `backend_header_overlay` rather than mutating the snapshot. The proxy
    /// merges that overlay into the outbound header map after the phase and
    /// re-applies gateway-owned assertion and egress-baggage policy, so an
    /// externally supplied header can never impersonate a gateway assertion or
    /// re-add a stripped baggage key.
    ///
    /// Returning a rejection terminates the request with that representation;
    /// this is how `serverless_function` `terminate` mode answers the client.
    async fn dispatch_finalized_request_egress(
        &self,
        _ctx: &mut RequestContext,
        _headers: &HashMap<String, String>,
        _body: &[u8],
        _backend_header_overlay: &mut HashMap<String, String>,
    ) -> PluginResult {
        PluginResult::Continue
    }

    /// Returns `true` when this plugin can execute an external side effect and
    /// then terminate the request from `before_proxy`.
    ///
    /// A configured `request_deduplication` instance must have a strictly lower
    /// effective priority so it acquires replay/in-flight ownership before the
    /// side effect can run. This capability does not require deduplication to be
    /// configured; it only makes an attached deduplication chain fail closed on
    /// an unsafe ordering.
    fn requires_prior_request_deduplication(&self) -> bool {
        false
    }

    /// Returns `true` if this plugin needs the raw request body to be available
    /// during `before_proxy`.
    ///
    /// This is narrower than `requires_request_body_buffering()`: body
    /// transformers can buffer later, after `before_proxy` rejects have had a
    /// chance to short-circuit. Override this only for plugins that inspect
    /// `ctx.metadata["request_body"]` or `ctx.request_body_bytes` inside
    /// `before_proxy`.
    fn requires_request_body_before_before_proxy(&self) -> bool {
        false
    }

    /// Returns `true` when this plugin rewrites the prebuffered request body
    /// after the pre-`before_proxy` buffer is stored and before any
    /// `before_proxy` hook runs.
    ///
    /// Use this for gateway-owned request-body normalization that later
    /// `before_proxy` consumers must observe (for example configured gzip/Brotli
    /// request decompression so `soap_ws_security` validates plaintext XML).
    /// Ordinary body transforms that only need to affect the backend-visible
    /// bytes should keep using `transform_request_body` instead.
    fn normalizes_buffered_request_body_before_before_proxy(&self) -> bool {
        false
    }

    /// Returns `true` when every `Reject`/`RejectBinary` this plugin returns
    /// is an origin-authored representation (a cached backend response, a
    /// federated provider response) rather than a rejection of its own.
    ///
    /// Gateway diagnostic references (issue #5846) never mark such a response
    /// as a gateway rejection, whatever its status. Plugins whose short-circuit
    /// is origin content only on some paths mark the request instead
    /// (`RequestContext::serves_origin_representation`).
    fn rejects_with_origin_response(&self) -> bool {
        false
    }

    /// Returns `true` when this plugin's early normalization produces exactly
    /// the bytes its later request-body transform will forward.
    ///
    /// This is a narrow replay-safety capability, not a general declaration
    /// that normalization occurs. A plugin must return `true` only when every
    /// successful later transform is the already-published normalized body,
    /// with no request-time policy or mutable state able to rewrite it again.
    fn final_request_body_matches_pre_before_proxy_normalization(&self) -> bool {
        false
    }

    /// Optionally rewrite `body` (and related request headers) before the
    /// `before_proxy` phase.
    ///
    /// The proxy invokes this only for plugins that return `true` from
    /// [`normalizes_buffered_request_body_before_before_proxy`] after the
    /// pre-`before_proxy` buffer is stored on H1/H2 and native H3. Successful
    /// rewrites must leave `body` as the authoritative plaintext that later
    /// `before_proxy` hooks and the eventual backend forward path observe.
    /// Reject to fail closed on malformed or over-limit input before header
    /// normalization commits.
    async fn normalize_buffered_request_body_before_before_proxy(
        &self,
        _ctx: &mut RequestContext,
        _headers: &mut HashMap<String, String>,
        _body: &mut Vec<u8>,
    ) -> PluginResult {
        PluginResult::Continue
    }

    /// Returns `true` when this plugin enforces a CLIENT-facing request-body
    /// contract that must be decided over the original client representation.
    ///
    /// A plugin that opts in also has to declare
    /// [`Plugin::requires_request_body_before_before_proxy`] so the pre-
    /// `before_proxy` buffer actually exists. That is not documentation-only:
    /// `plugin_cache::validate_plugin_security_composition` rejects a plugin
    /// that declares this capability without it at admission and at every cache
    /// construction, because the phase runs only over that buffer and the
    /// declared contract would otherwise be silently inert. The plugin must also
    /// select buffering in
    /// [`Plugin::should_buffer_request_body`] from request properties it
    /// controls — never from an attacker-supplied representation hint such as a
    /// `Content-Type` it may simply omit (`GHSA-6p78-6x8c-9g9x`).
    fn validates_client_request_body_contract(&self) -> bool {
        false
    }

    /// Decide the client-facing request contract over the ORIGINAL client body.
    ///
    /// The proxy invokes this only for plugins that return `true` from
    /// [`Plugin::validates_client_request_body_contract`], after the pre-
    /// `before_proxy` buffer and its gateway-owned normalization
    /// (bounded `Content-Encoding` decoding) and before any `before_proxy` or
    /// `transform_request_body` hook can reshape the body. `headers` and `body`
    /// are read-only here: this is an admission decision, not a rewrite point.
    ///
    /// This phase is deliberately distinct from `on_final_request_body`, which
    /// sees the final backend-visible representation. A plugin that decides here
    /// must not also decide, reject, or log the same request in the final hook
    /// (`GHSA-896v-jx23-9g6p`).
    async fn validate_client_request_body_contract(
        &self,
        _ctx: &mut RequestContext,
        _headers: &HashMap<String, String>,
        _body: &[u8],
    ) -> PluginResult {
        PluginResult::Continue
    }

    /// Returns `true` if this plugin needs the raw request body to be available
    /// during the `authenticate` phase.
    ///
    /// This is even narrower than `requires_request_body_before_before_proxy()`:
    /// it forces request body buffering BEFORE the authenticate phase runs, so
    /// auth plugins can verify body integrity (e.g., a Ferrum HMAC signing
    /// string that covers RFC 9530 `Content-Digest` or legacy `Digest`).
    ///
    /// Override this only for auth plugins that perform body integrity checks
    /// at authentication time (e.g., `hmac_auth`).
    fn requires_request_body_before_authenticate(&self) -> bool {
        false
    }

    /// Return whether this request should be buffered before authentication
    /// after credential checks that do not require body bytes.
    ///
    /// The default preserves the ordinary request-time buffering predicate.
    /// Body-authentication plugins can override this to reject malformed,
    /// expired, or unknown credentials without first collecting an attacker-
    /// controlled request body.
    fn should_buffer_request_body_before_authenticate(
        &self,
        ctx: &RequestContext,
        _consumer_index: &ConsumerIndex,
    ) -> bool {
        self.should_buffer_request_body(ctx)
    }

    /// Returns `true` if this plugin needs the raw request body to be available
    /// during the `authorize` phase.
    ///
    /// This buffers only after authentication has succeeded, so authorization
    /// plugins cannot make unauthenticated clients upload and retain a body
    /// before an authentication plugin has had a chance to reject them.
    fn requires_request_body_before_authorize(&self) -> bool {
        false
    }

    /// Returns `true` if this plugin needs binary-safe access to the raw
    /// request body bytes via `ctx.request_body_bytes`.
    ///
    /// Most plugins read the body from `ctx.metadata["request_body"]` which
    /// is UTF-8 only. This flag gates a `Bytes::copy_from_slice` allocation
    /// that would otherwise run on every buffered request. Only override
    /// this for plugins that handle non-UTF-8 payloads (e.g., gRPC protobuf).
    fn needs_request_body_bytes(&self) -> bool {
        false
    }

    /// Returns `true` when the plugin needs SHA-256 and SHA-512 snapshots of
    /// the body but does not need to retain the body itself.
    fn needs_request_body_digests(&self) -> bool {
        false
    }

    /// Returns `true` if this plugin needs the UTF-8 request-body copy in
    /// `ctx.metadata["request_body"]`.
    ///
    /// The compatibility default is `true`; binary-only consumers can override
    /// it to avoid retaining a second full body representation.
    fn needs_request_body_text(&self) -> bool {
        true
    }

    /// Optional plugin-local request body ceiling. The proxy combines every
    /// applicable plugin ceiling with the global request-body limit and uses
    /// the strictest positive value. This keeps body-aware plugins bounded even
    /// when the global limit is configured as unlimited (`0`).
    fn request_body_buffer_limit(&self) -> Option<usize> {
        None
    }

    /// Route-scoped request-body ceiling this plugin *enforces* against the
    /// client, in bytes. `None` means the plugin declares no client-facing
    /// request ceiling.
    ///
    /// Distinct from [`Plugin::request_body_buffer_limit`], which only bounds
    /// how much body the plugin itself retains for its own inspection (a
    /// mirror's copy budget, an OPA input cap). Those caps are deliberately
    /// fail-open for the primary request and must never shorten the bytes the
    /// gateway is willing to forward. A value returned here is the opposite: it
    /// is a policy the client is held to, so the proxy folds it into the
    /// effective streaming/buffering ceiling of every request path *before*
    /// bytes are forwarded or retained (`GHSA-xrfj-852f-645j`).
    ///
    /// The proxy takes the minimum of every active nonzero ceiling across the
    /// matched plugin set and the global limit, and an unlimited global (`0`)
    /// never disables an active route ceiling — see
    /// `crate::proxy::effective_request_body_limit`.
    fn enforced_request_body_limit(&self) -> Option<u64> {
        None
    }

    /// Route-scoped response-body ceiling this plugin *enforces* against the
    /// client, in bytes. `None` means the plugin declares no client-facing
    /// response ceiling.
    ///
    /// Folded the same way as [`Plugin::enforced_request_body_limit`]: buffered
    /// response collection aborts at this ceiling instead of retaining up to the
    /// generally larger global allowance, and an already-buffered synthetic body
    /// is checked against it without depending on another plugin to activate the
    /// response body-hook gate (`GHSA-xrfj-852f-645j`).
    fn enforced_response_body_limit(&self) -> Option<u64> {
        None
    }

    /// Whole-body response ceiling this plugin must PROVE before an
    /// indefinite-length, gateway-generated response stream commits, in bytes.
    /// `None` (the default) means the plugin accepts such a stream under the
    /// incremental ceiling it publishes through
    /// [`Plugin::enforced_response_body_limit`].
    ///
    /// The aggregate MCP SSE listener is staged behind an empty `200`
    /// placeholder, so neither the backend `after_proxy` refusal of a genuine
    /// event stream nor the synthetic byte check can see its body. The core
    /// asks this predicate at that one adoption boundary, before either the
    /// H1/H2 or the native H3 writer commits the stream, and refuses the
    /// listener with a `502` naming the returned limit when any active
    /// instance answers `Some`.
    fn refuses_unprovable_response_stream(&self, _ctx: &RequestContext) -> Option<u64> {
        None
    }

    /// Returns `true` if this plugin may require the request body to be
    /// buffered instead of streamed for at least some requests.
    ///
    /// The gateway uses this as a config-time upper bound in `PluginCache`.
    /// Request-time body buffering can still remain disabled when
    /// `should_buffer_request_body()` returns `false` for the current request.
    fn requires_request_body_buffering(&self) -> bool {
        self.modifies_request_body()
            || self.requires_request_body_before_before_proxy()
            || self.requires_request_body_before_authenticate()
            || self.requires_request_body_before_authorize()
    }

    /// Called just before the request is proxied to the backend.
    async fn before_proxy(
        &self,
        _ctx: &mut RequestContext,
        _headers: &mut HashMap<String, String>,
    ) -> PluginResult {
        PluginResult::Continue
    }

    /// Remove client-supplied copies of the request headers this instance owns
    /// as gateway assertions, without installing anything.
    ///
    /// The per-instance execution-trigger wrapper calls this in place of
    /// [`Plugin::before_proxy`] when the instance's trigger skips the request.
    /// It is deliberately outside the trigger boundary, like credential-redaction
    /// discovery: a skipped instance installs no assertion, but a header it
    /// documents as always sanitized must still never reach the backend carrying
    /// a client-chosen value. Implementations must strip exactly what
    /// `before_proxy` strips unconditionally, must not undo a value a sibling
    /// instance already installed, must be synchronous and allocation-light, and
    /// must never log header values. The default owns nothing.
    fn sanitize_owned_request_headers(
        &self,
        _ctx: &mut RequestContext,
        _headers: &mut HashMap<String, String>,
    ) {
    }

    /// Request header names this instance owns as gateway assertions on every
    /// request, whatever its trigger decides (`claim_headers` and
    /// `output_claim_headers` destinations). Collected once when the plugin
    /// cache is built and folded into the route's request-trailer strip list,
    /// so a client can never restate one of them in request trailers, which
    /// are read after the initial header block was sanitized. The default owns
    /// nothing.
    ///
    /// Built-in only for now: the final gateway-assertion pass keeps an owned
    /// header only as a value recorded through the crate-private
    /// `RequestContext::record_installed_request_assertion`, which an
    /// out-of-tree plugin cannot call. A custom plugin that declares names here
    /// therefore has its own installs of them removed before dispatch; leave
    /// this at the default.
    fn owned_request_assertion_header_names(&self) -> Vec<String> {
        Vec::new()
    }

    /// Request headers this instance's static configuration writes, as
    /// `(lowercase destination name, literal value)` pairs. The value is
    /// `None` when it is request-derived at runtime (a `$(...)` template, or a
    /// rename that moves a client value). Removals are not writes. Collected
    /// only at plugin-cache publication, to refuse a write that would
    /// re-author a header another plugin on the route owns as a gateway
    /// assertion. The default writes nothing.
    fn configured_request_header_writes(&self) -> Vec<(String, Option<String>)> {
        Vec::new()
    }

    /// Returns `true` when `before_proxy` can dispatch external work or
    /// synthesize a terminal response and therefore must wait until an active
    /// backend-path policy has authorized the resolved route and target path.
    ///
    /// The ordinary plugin pipeline is unchanged when no backend-path plugin
    /// is active. Opt-in hooks retain their relative order in a deferred pass.
    fn defer_before_proxy_until_backend_path_resolved(&self) -> bool {
        false
    }

    /// Returns `true` when a deferred `before_proxy` hook can mutate headers
    /// that normally participate in upstream target selection. The gateway
    /// runs these hooks in a separate deferred subphase after backend-path
    /// enforcement and pins the authorized target across the external call;
    /// the returned headers cannot steer this request onto a different path.
    fn deferred_before_proxy_may_change_routing_headers(&self) -> bool {
        false
    }

    /// Returns `true` when this plugin must inspect the backend-effective path
    /// after route overrides and load balancing have selected the first target.
    ///
    /// The plugin cache precomputes this opt-in list, so requests without a
    /// participating plugin do not scan the full chain at this boundary.
    fn requires_backend_path_resolution(&self) -> bool {
        false
    }

    /// Called after the backend-effective path has been assembled from the
    /// route override, listen-path stripping, proxy/backend path, and selected
    /// upstream target path. The selected target is pinned and this hook runs
    /// exactly once before deferred external/synthetic hooks or backend dial,
    /// so implementations may safely commit stateful policy such as rate-limit
    /// charges here.
    async fn on_backend_path_resolved(
        &self,
        _ctx: &mut RequestContext,
        _backend_path: &str,
    ) -> PluginResult {
        PluginResult::Continue
    }

    /// Enables cache-managed aggregation of a plugin's unmatched decision.
    /// The default is a no-op; `mesh_route_dispatch` uses this to preserve
    /// standalone behavior while coordinating multiple cached instances.
    fn enable_deferred_unmatched_rejection(&self) {}

    /// The weighted-split leg tables this instance resolves
    /// (`mesh_route_dispatch` `weighted_splits`, issue #7387). The plugin
    /// cache hands them to the dispatch finalizer it installs after the last
    /// `mesh_route_dispatch` instance, which picks a leg once the group's
    /// destination is final. `None` (the default) for every other plugin.
    #[doc(hidden)]
    fn mesh_route_weighted_splits(
        &self,
    ) -> Option<Arc<mesh_route_dispatch::MeshRouteWeightedSplits>> {
        None
    }

    /// The weighted-split tables this instance resolves for THIS request:
    /// `None` when the instance did not run for it (its execution trigger
    /// skipped it), so a skipped instance never selects a leg. Read by the
    /// dispatch finalizer only; allocation-free.
    #[doc(hidden)]
    fn mesh_route_weighted_splits_for_request(
        &self,
        _ctx: &RequestContext,
    ) -> Option<&mesh_route_dispatch::MeshRouteWeightedSplits> {
        None
    }

    /// Pure preview of the route total deadline this instance would publish
    /// in `before_proxy`, for the body collectors that run before it (issue
    /// #6008). Never runs a hook or mutates the request. `None` (the default)
    /// means the instance cannot be previewed; a `mesh_route_dispatch` step
    /// that answers `None` disables the early route bound for the request.
    #[doc(hidden)]
    fn early_route_total<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        _host: Option<&'a str>,
        _query: Option<&utils::query::CanonicalQuery>,
        _facts: early_route_total::EarlyRouteTotalFacts<'_>,
    ) -> Option<early_route_total::EarlyRouteTotalStep<'a>> {
        None
    }

    /// Whether a matched rule of this instance may inject a fault, which marks
    /// the request `fault_injected` so a later instance's rule fault stands
    /// down. Consulted only by the early route-total preview (issue #6008).
    #[doc(hidden)]
    fn may_inject_route_fault(&self) -> bool {
        false
    }

    /// Whether this instance's execution trigger reads a `query` field.
    /// Only the plugin cache's trigger wrapper (and wrappers around it)
    /// return `true`; plugins never override it. The dispatchers refuse a
    /// query with an unencoded `;` before any phase runs on a chain that
    /// carries such a trigger (issue #6655).
    #[doc(hidden)]
    fn execution_trigger_reads_query(&self) -> bool {
        false
    }

    /// Returns `true` if this plugin participates in target-aware backend
    /// admission after load balancing and before backend dispatch.
    fn is_backend_admission_plugin(&self) -> bool {
        false
    }

    /// Called after the gateway has selected the backend target but before it
    /// dials or sends the request. Returning a permit keeps backend admission
    /// state alive for the response or upgraded-session lifetime.
    fn try_backend_admission(
        &self,
        _ctx: &RequestContext,
        _admission: &BackendAdmissionContext<'_>,
    ) -> BackendAdmissionDecision {
        BackendAdmissionDecision::Continue
    }

    /// Returns `true` when the current request should buffer the request body
    /// for this plugin.
    ///
    /// Override this for config-sensitive or header-sensitive plugins so the
    /// gateway can keep streaming requests that clearly do not need body access
    /// (for example, non-JSON requests on an AI policy plugin).
    fn should_buffer_request_body(&self, _ctx: &RequestContext) -> bool {
        self.requires_request_body_buffering()
    }

    /// Config-time declaration: whether this plugin inspects a bounded prefix
    /// of native non-`+json` gRPC `POST` requests to separate genuine gRPC
    /// streams from non-gRPC payloads without eagerly buffering valid streams.
    fn supports_native_grpc_prefix_sniff(&self) -> bool {
        false
    }

    /// Request-time decision: whether this plugin wants bounded native-gRPC
    /// prefix inspection (and incremental framing validation for streaming
    /// uploads) for `ctx`.
    fn sniffs_native_grpc_request_prefix(&self, _ctx: &RequestContext) -> bool {
        false
    }

    /// Called after the response is received from the backend.
    async fn after_proxy(
        &self,
        _ctx: &mut RequestContext,
        _response_status: u16,
        _response_headers: &mut HashMap<String, String>,
    ) -> PluginResult {
        PluginResult::Continue
    }

    /// Return whether this hook authoritatively owns a response field even
    /// when it writes the same bytes the backend supplied. Most plugins rely
    /// on mutation tracking; request-aware decorators with configurable names
    /// should opt in so an exact backend spoof cannot hide their write.
    fn owns_deadline_response_header(&self, _ctx: &RequestContext, _name: &str) -> bool {
        false
    }

    /// Decorate the successful WebSocket handshake response before the
    /// frontend commits it.
    ///
    /// H1 Upgrade and H2/H3 Extended CONNECT bypass the ordinary
    /// `after_proxy` response lifecycle. This deliberately non-rejecting,
    /// synchronous hook gives request-local header decorators an equivalent
    /// boundary without introducing backend-handshake rollback or I/O after
    /// the upstream has already accepted the session. Protocol-managed fields
    /// are removed after the ordered hook chain, then the frontend restores
    /// its authoritative Upgrade/subprotocol fields.
    fn apply_websocket_handshake_response_headers(
        &self,
        _ctx: &RequestContext,
        _response_status: u16,
        _response_headers: &mut HashMap<String, String>,
    ) {
    }

    /// How completely this plugin's response-side *presentation* policy — the
    /// client-facing body rewrites that a finalized replay
    /// (`RequestContext::finalized_response_replay`) deliberately skips so
    /// non-idempotent rules cannot run twice over an already-transformed
    /// representation — can be described to a representation retained for
    /// replay.
    ///
    /// Returning `Some` enrolls the instance in replay provenance. The plugin
    /// cache folds every `Static` contribution, in configured execution order,
    /// into one per-proxy digest
    /// (`PluginCacheRequestView::response_presentation_policy_digest`) that
    /// `request_deduplication` binds into every representation it retains; a
    /// stored representation replays only while that digest still matches, so
    /// newly configured redaction can never be skipped by a retained replay. A
    /// single [`ResponsePresentationPolicy::Dynamic`] contribution collapses the
    /// whole per-proxy fold to `None`, because a fold that silently omitted an
    /// undescribable member would assert a completeness it does not have.
    ///
    /// `Static` implementations must derive the digest **only** from static
    /// configuration — never from per-request data, live discovery state,
    /// pointers, timestamps, or process-random state — so two processes loading
    /// equivalent configuration derive the same value, and it must change
    /// whenever any rule that shapes the client-visible representation changes.
    /// Use `utils::policy_digest::static_config_digest` with a plugin-specific
    /// domain separator. Return only the digest: the value is persisted outside
    /// this process, so raw configuration must never be exposed here.
    ///
    /// Only response *body* transforms need enrollment. `after_proxy` header
    /// hooks — including the rejection-path hooks a synthetic replay runs
    /// through — still execute on a finalized replay, so header policy is
    /// enforced live and is never skipped. (Proxy core consuming
    /// `ctx.route_override_response_transform` without applying it on a
    /// finalized replay is the deliberate counterpart: those route rules are
    /// header-only and are already baked into the stored header map.)
    ///
    /// Every current implementor of `transform_response_body` /
    /// `transform_response_body_with_context` has been audited against that
    /// rule. Enrolled `Static`: `response_transformer`, `sse` — both rewrite
    /// bodies purely from accepted configuration and hold no interior mutable
    /// presentation state. Enrolled `Dynamic`: `mcp_gateway`.
    ///
    /// `a2a_gateway` is enrolled in **both** arms, chosen per instance from its
    /// accepted configuration. Its Agent Card rewrite is `Static` — a digest of
    /// the whole accepted config, covering `discovery.public_base_url`,
    /// `endpoint.path`, `endpoint.agent_card_path`,
    /// `endpoint.protocol_versions`, and `discovery.rewrite_agent_card_urls` —
    /// whenever a public base is configured, which is also the only arm that can
    /// be composed with `request_deduplication`. With no configured base and
    /// `discovery.trust_forwarded_headers` enabled it reports `Dynamic`: the
    /// rewritten origin is then shaped by `X-Forwarded-*` / `Host` *and* by
    /// whether the connection carried a TLS SNI hostname
    /// (`RequestContext::frontend_sni_hostname`), and the deduplication
    /// fingerprint binds neither, so no construction-time digest describes what
    /// a replayed card would have advertised. Admission refuses that pairing
    /// per instance
    /// (`request_deduplication::CONDITIONALLY_DYNAMIC_RESPONSE_PRESENTATION_PLUGINS`),
    /// leaving configured-public-base deployments replaying normally.
    ///
    /// Deliberately not enrolled, and why the skip drops no live decision:
    ///
    /// - `compression` — content coding, not presentation. A replay is
    ///   delivered through the rejection path, where `after_proxy` declines to
    ///   commit a `Content-Encoding` at all, so the skipped transform cannot
    ///   leave a mislabeled body. The retained bytes are self-describing (the
    ///   stored `Content-Encoding` travels with them) and `request_deduplication`
    ///   binds `Accept-Encoding` into the request fingerprint, so a replay only
    ///   ever reaches a client that advertised the stored coding.
    /// - `grpc_web` — protocol framing with no static presentation
    ///   configuration. The translation mode comes entirely from the request
    ///   `Content-Type` (fingerprint-bound) and the response's own trailers,
    ///   which are part of the retained bytes. Its one static knob,
    ///   `expose_headers`, is CORS *header* policy applied in `after_proxy`.
    /// - `ai_response_guard`, `ai_tool_governor` — their current-policy
    ///   inspection re-runs over the replayed bytes and opts a mandatory
    ///   transform back in through `requires_replay_response_body_transform`,
    ///   failing closed when it cannot rewrite. Newly configured redaction is
    ///   therefore applied to a replay under the *live* policy, which is
    ///   strictly stronger than proving a stored digest still matches.
    ///
    /// The `Dynamic` case is `compression`/`grpc_web`'s opposite: neither of
    /// those has any interior mutable state that shapes a body (their atomics
    /// are instance counters and metrics), so exclusion stays sound.
    fn response_presentation_policy(&self) -> Option<ResponsePresentationPolicy> {
        None
    }

    /// Returns `true` when this plugin defines deterministic response-header
    /// policy that must be enforced on protocol-specific initial response
    /// boundaries as well as the ordinary `after_proxy` path.
    ///
    /// The plugin cache uses this marker to pre-filter a priority-ordered list;
    /// request paths must not rediscover these plugins with name checks or scans.
    fn is_initial_response_header_policy(&self) -> bool {
        false
    }

    /// Apply this plugin's deterministic policy to an initial response header
    /// map. Called only for plugins that opt in through
    /// [`Self::is_initial_response_header_policy`]. Implementations must not
    /// consume request-local state or perform I/O.
    fn apply_initial_response_header_policy(
        &self,
        _response_headers: &mut HashMap<String, String>,
    ) {
    }

    /// Canonical field names this initial-response policy may set or remove.
    /// The plugin cache unions these at reload time so buffered protocol paths
    /// track only relevant fields and never scan the plugin chain per request.
    fn initial_response_header_policy_names(&self) -> &[String] {
        &[]
    }

    /// Declare how far this plugin's response-header policy binds the response
    /// TRAILER section.
    ///
    /// Protocol paths that forward backend trailers after the response-header
    /// phases (buffered and streaming native HTTP/3) reconcile the trailer
    /// section against the union of these declarations.
    ///
    /// Override this whenever the plugin OWNS a response field — that is,
    /// whenever a backend trailer carrying the same name would contradict or
    /// undo the decision — AND the per-request mutation witness could fail to
    /// see it. The witness only proves "this field changed on the initial header
    /// map", so it misses exactly two shapes, and both are common:
    ///
    /// * A **no-op removal**: the policy removes a field the backend sent only
    ///   as a trailer, so nothing changes on the initial map (`sse` with
    ///   `strip_content_length`, `security_headers` with a configured `remove`,
    ///   `grpc_web` stripping its internal bridge headers).
    /// * An **idempotent write**: the gateway writes a value the backend already
    ///   sent verbatim, so the diff is empty (`response_caching`'s guessable
    ///   `x-cache-status: MISS`, an echoed `traceparent`, a `vary` token merge
    ///   that was already nominated).
    ///
    /// Mutations that do land visibly on the initial headers are reconciled per
    /// request without any declaration, so plugins that only observe, log,
    /// authenticate, or authorize correctly keep the
    /// [`ResponseTrailerPolicy::None`] default and preserve backend trailers
    /// (issue #2941). Declare the enumerable name set wherever it is
    /// enumerable; use [`ResponseTrailerPolicy::NamesAndPrefixes`] when an
    /// open-ended prefix family is owned together with discrete names outside
    /// it (CORS `access-control-*` plus `vary`); reserve
    /// [`ResponseTrailerPolicy::Unbounded`] when the governed set cannot be
    /// listed even that way — currently request-time route overrides from
    /// `response_transformer`. When that non-enumerable policy is also applied to
    /// only some requests, declare
    /// [`ResponseTrailerPolicy::RequestConditionalUnbounded`] and implement
    /// [`Self::request_applies_unbounded_response_trailer_policy`] instead of
    /// dropping trailers for requests the plugin never inspects (`waf` with
    /// `global_exemptions`).
    fn response_trailer_policy(&self) -> ResponseTrailerPolicy<'_> {
        ResponseTrailerPolicy::None
    }

    /// Whether this instance's
    /// [`ResponseTrailerPolicy::RequestConditionalUnbounded`] declaration
    /// applies to THIS request.
    ///
    /// Only consulted for instances that declared that variant; every other
    /// declaration is resolved at config time. Returning `true` keeps the
    /// fail-closed arm active for the request (the safe default); returning
    /// `false` means this instance governs nothing here, so the backend trailer
    /// section is preserved exactly as an unconfigured chain would preserve it —
    /// subject to the other plugins' own declarations and the ordinary
    /// gateway/hop-by-hop trailer governance.
    ///
    /// Called at most once per response, after the request-side phases have run,
    /// because request-level exemptions can key on identity that only
    /// authentication establishes. It must not suppress any OTHER plugin's
    /// declaration: the resolver ORs contributors together.
    fn request_applies_unbounded_response_trailer_policy(&self, _ctx: &RequestContext) -> bool {
        true
    }

    /// Returns `true` when this plugin may change the response `Content-Type`
    /// in `after_proxy` for the current request.
    ///
    /// `response_content_type` is the backend's `Content-Type` — the value the
    /// downgrade would otherwise key off. Plugins that relabel only *some*
    /// backend types should consult it so the gate matches their `after_proxy`
    /// exactly: a plugin that rewrites a non-SSE type to `text/event-stream`
    /// must return `false` when the backend already sent `text/event-stream`,
    /// otherwise an unbounded stream is pinned to the buffered path and
    /// collected until the max-response-body limit 502s it.
    ///
    /// The proxy uses this as a safety gate before content-type-aware
    /// buffer-to-stream downgrades. If a later `after_proxy` hook can relabel a
    /// response from a non-inspectable type to an inspectable one, body
    /// inspection plugins must keep the buffered path selected by the
    /// pre-flight decision.
    fn may_modify_response_content_type(
        &self,
        _ctx: &RequestContext,
        _response_content_type: Option<&str>,
    ) -> bool {
        false
    }

    /// Returns `true` when this plugin may add a `Cache-Control:
    /// no-transform` response directive in a later `after_proxy` hook.
    ///
    /// Compression uses this to avoid committing `Content-Encoding` before a
    /// later response-header plugin marks the final representation as
    /// no-transform.
    fn may_add_response_cache_control_no_transform(
        &self,
        _ctx: &RequestContext,
        _response_headers: &HashMap<String, String>,
    ) -> bool {
        false
    }

    /// Returns `true` when this plugin may add a strong `ETag` response
    /// validator in a later `after_proxy` hook.
    ///
    /// Compression uses this to avoid transforming a representation before a
    /// later response-header plugin attaches a strong validator for the
    /// untransformed bytes.
    fn may_add_response_strong_etag(
        &self,
        _ctx: &RequestContext,
        _response_headers: &HashMap<String, String>,
    ) -> bool {
        false
    }

    /// Returns `true` when this enabled instance participates in the
    /// request-side route-header finalization chain.
    ///
    /// Eligible `request_transformer` instances apply only their static
    /// header/query rules in `before_proxy`. Proxy core then applies
    /// [`RequestContext::route_override_request_transform`] exactly once after
    /// the last eligible instance so route-level policy cannot be undone by a
    /// later static rule. Disabled RTDS instances must return `false` so they
    /// neither consume nor suppress the shared route list.
    fn participates_in_route_request_header_finalization(&self) -> bool {
        false
    }

    /// Returns `true` when this enabled instance participates in the
    /// response-side route-header finalization chain.
    ///
    /// Counterpart to [`Self::participates_in_route_request_header_finalization`]
    /// for `response_transformer` and
    /// [`RequestContext::route_override_response_transform`].
    fn participates_in_route_response_header_finalization(&self) -> bool {
        false
    }

    /// Returns `true` when this instance may publish
    /// [`RequestContext::route_override_request_transform`] from
    /// `before_proxy` (a `mesh_route_dispatch` instance whose rules carry
    /// `request_transform`).
    ///
    /// Plugin cache composition refuses such a producer with no configured
    /// `request_transformer` on the same effective chain. Where the list is
    /// applied is decided by [`Self::replaces_route_request_header_transforms`].
    fn publishes_route_request_header_transforms(&self) -> bool {
        false
    }

    /// Returns `true` when this instance's `before_proxy` may replace (publish
    /// OR clear) [`RequestContext::route_override_request_transform`] — every
    /// `mesh_route_dispatch` instance, because a matching rule replaces the
    /// whole route decision, including the staged request header list, even
    /// when its own rules carry no `request_transform`.
    ///
    /// Proxy core applies the staged list after the LATER of the last
    /// eligible consumer and the last such instance. A consumer that a
    /// priority override placed before the dispatch block therefore neither
    /// finalizes an empty slot (dropping a list published afterwards) nor
    /// applies a list a later dispatch instance would have superseded — and
    /// no later dispatch predicate observes route headers early.
    fn replaces_route_request_header_transforms(&self) -> bool {
        false
    }

    /// Response-side counterpart to
    /// [`Self::publishes_route_request_header_transforms`] for
    /// [`RequestContext::route_override_response_transform`]. Plugin cache
    /// composition refuses a producer with no configured
    /// `response_transformer` on the same effective chain.
    fn publishes_route_response_header_transforms(&self) -> bool {
        false
    }

    /// Applies this plugin's deterministic `after_proxy` response-header
    /// mutations to a simulated header map.
    ///
    /// The proxy uses this for preflight decisions that need to reason about
    /// later header hooks without actually running plugin side effects early.
    /// Implementations MUST keep this pure with respect to the real request:
    /// the caller passes a cloned context when mutation is needed to mirror
    /// runtime consumption of route overrides. Route-level response transforms
    /// are **not** applied here — proxy core applies them once after the last
    /// eligible simulated transformer via
    /// [`utils::route_header_transform::finalize_route_override_response_headers`].
    fn simulate_after_proxy_response_headers(
        &self,
        _ctx: &mut RequestContext,
        _response_headers: &mut HashMap<String, String>,
    ) {
    }

    /// Returns `true` when this plugin reads
    /// `ferrum:later_no_transform_response` from request metadata before
    /// committing response headers.
    ///
    /// The proxy uses this to avoid simulating later response-header hooks for
    /// plugins that cannot act on the result. Compression is the built-in
    /// consumer because it must not commit `Content-Encoding` before a later
    /// hook marks the final representation `Cache-Control: no-transform`.
    fn needs_later_response_cache_control_no_transform(&self) -> bool {
        false
    }

    /// Returns `true` when this plugin reads `ferrum:later_strong_etag_response`
    /// from request metadata before committing response headers.
    ///
    /// Compression is the built-in consumer because it must not commit
    /// `Content-Encoding` before a later hook attaches a strong `ETag`.
    fn needs_later_response_strong_etag(&self) -> bool {
        false
    }

    /// Returns `true` when this plugin can release response body buffering if a
    /// later hook will add a strong `ETag`.
    fn should_release_response_body_for_later_strong_etag(
        &self,
        _ctx: &RequestContext,
        _response_status: u16,
        _response_headers: &HashMap<String, String>,
    ) -> bool {
        false
    }

    /// Returns `true` if this plugin should also run its `after_proxy`
    /// header decoration logic for gateway-generated rejection responses.
    ///
    /// Intended for response-header plugins like CORS, tracing propagation,
    /// and correlation IDs. Plugins that rely on a real backend response
    /// should leave the default `false`.
    fn applies_after_proxy_on_reject(&self) -> bool {
        false
    }

    /// Observe the genuine origin/backend HTTP status exactly once, before any
    /// `after_proxy` hook can reject and replace the downstream response.
    ///
    /// Proxy core records the status on [`RequestContext`] as private typed
    /// provenance and then invokes this hook for every plugin in configured
    /// order during the `after_proxy` phase (plugins overriding this must
    /// declare [`PluginHooks::AFTER_PROXY`] in [`Self::lifecycle_hooks`]).
    /// Default is a no-op. Plugins whose success-boundary side effects
    /// must not depend on later hooks presenting the origin status to the
    /// client (for example cache invalidation) override this.
    fn observe_origin_http_response_status(&self, _ctx: &mut RequestContext, _status: u16) {}

    /// Returns `true` when this plugin bounds what the ORIGIN contributed to the
    /// response header map for this request.
    ///
    /// Checked once per response before the first `after_proxy` hook runs
    /// (plugins overriding this must declare [`PluginHooks::AFTER_PROXY`] in
    /// [`Self::lifecycle_hooks`]), so a
    /// plugin that repointed the request at a third-party destination can reduce
    /// that destination's metadata without also discarding gateway decorations
    /// (CORS, tracing, correlation, rate-limit headers) that later hooks add.
    /// Keep this narrow: it must be `false` for every request the plugin did not
    /// itself route to a foreign origin.
    fn enforces_origin_response_header_policy(&self, _ctx: &RequestContext) -> bool {
        false
    }

    /// Reduce the pristine ORIGIN response header map at the backend → gateway
    /// boundary, before any `after_proxy` hook has decorated it.
    ///
    /// This is the response-side counterpart to
    /// [`Self::enforce_final_backend_header_policy`]. It is synchronous,
    /// non-rejecting, and must be idempotent; it must never log a header value.
    /// Only invoked for plugins whose
    /// [`Self::enforces_origin_response_header_policy`] returned `true` for this
    /// request.
    fn enforce_origin_response_header_policy(
        &self,
        _ctx: &RequestContext,
        _response_status: u16,
        _response_headers: &mut HashMap<String, String>,
    ) {
    }

    /// Returns `true` when a [`PluginResult::Reject`] from this plugin's
    /// reject-path [`Self::after_proxy`] hook must replace the still-uncommitted
    /// response.
    ///
    /// Most reject-path hooks only decorate headers and retain the historical
    /// ignore-on-reject behavior. Fail-closed enforcement plugins may opt in at
    /// the shared finalizer, before any response bytes are sent.
    fn may_replace_rejection_response(&self) -> bool {
        false
    }

    /// Returns `true` only when this plugin's successful reject-path
    /// replacement is a complete, fixed/sanitized gateway or protocol terminal
    /// that must be published without re-applying application-response body
    /// policies to the terminal payload.
    ///
    /// This is narrower than [`Self::may_replace_rejection_response`]. Ordinary
    /// fail-closed replacements retain the default `false`, so a status or
    /// representation-scope change still activates the authoritative final body
    /// policy. Built-in protocol normalizers that return `true` must author the
    /// entire terminal representation and must not carry backend-controlled
    /// bytes into it.
    fn rejection_replacement_is_final_body_policy_terminal(&self) -> bool {
        false
    }

    /// Returns `true` when a successful reject-path response replacement
    /// should emit a warning.
    ///
    /// Fail-closed enforcement plugins should retain the default. A plugin
    /// performing an expected protocol normalization (for example suppressing
    /// a `HEAD` response body without changing its representation) may return
    /// `false`; the replacement is then logged at debug level instead.
    fn warn_on_rejection_response_replacement(&self) -> bool {
        true
    }

    /// Returns `true` when a translated gRPC-Web response must retain the
    /// buffered compatibility view so this plugin can enforce policy against
    /// terminal backend metadata.
    ///
    /// Native gRPC trailers arrive after `after_proxy`. The gRPC-Web buffered
    /// path merges those trailers into the hook-visible response map and then
    /// reconciles policy changes back into the body-framed terminal block.
    /// Plugins that enforce header policy over that compatibility view should
    /// opt in here. The shared response decision consults this only for a
    /// request already claimed by `grpc_web`, so ordinary HTTP and native gRPC
    /// streaming are unaffected.
    fn requires_buffered_grpc_web_trailer_policy(&self, _ctx: &RequestContext) -> bool {
        false
    }

    /// Returns `true` if this plugin needs the entire response body buffered
    /// in memory before forwarding to the client. When any active plugin
    /// returns `true`, the gateway forces buffered mode for that proxy
    /// regardless of the `response_body_mode` configuration.
    ///
    /// Default is `false` (compatible with streaming). Override this in
    /// plugins that inspect or transform the response body.
    fn requires_response_body_buffering(&self) -> bool {
        false
    }

    /// Returns `true` when the current request's response should be buffered
    /// for this plugin.
    ///
    /// This is the response-side equivalent of `should_buffer_request_body()`:
    /// a per-request refinement that lets plugins skip buffering when the
    /// response is clearly irrelevant (e.g., `compression` skipping when
    /// `Accept-Encoding` is absent, `ai_token_metrics` skipping for non-AI
    /// content-types).
    ///
    /// Only called when `requires_response_body_buffering()` returns `true`
    /// (the config-time upper bound). Override this for content-type-sensitive
    /// or header-sensitive response plugins.
    fn should_buffer_response_body(&self, _ctx: &RequestContext) -> bool {
        self.requires_response_body_buffering()
    }

    /// Returns `true` when this plugin must run the buffered response-body
    /// pipeline for a zero-byte synthetic response.
    ///
    /// Gateway-generated short-circuits normally skip body hooks when their
    /// body is empty. Validators whose contract distinguishes an absent/empty
    /// representation from a valid one can opt in here so the same final-body
    /// policy runs as on an empty buffered backend response. The synthetic
    /// gate calls this only after the plugin's config-time and per-request
    /// buffering predicates both return `true`.
    fn should_process_empty_synthetic_response_body(
        &self,
        _ctx: &RequestContext,
        _response_status: u16,
    ) -> bool {
        false
    }

    /// Returns `true` when this active buffering plugin may release an
    /// inherently streaming response after headers arrive even though retries
    /// are configured.
    ///
    /// The proxy uses this pre-header signal to select a header-first streaming
    /// transport for a retry attempt. After headers arrive, this plugin must
    /// confirm the concrete response and every other active buffering plugin
    /// must report that it does not need that content type. Keep the default
    /// conservative: most response transforms and inspectors require a
    /// replayable body while retries are in flight.
    fn may_release_response_body_under_retries(&self, _ctx: &RequestContext) -> bool {
        false
    }

    /// Header-aware confirmation for
    /// [`may_release_response_body_under_retries`].
    ///
    /// Called only after backend response headers arrive. Returning `true`
    /// allows this response to stream and makes mid-body retry impossible; use
    /// it only for inherently streaming representations whose retry decision is
    /// complete from status and headers.
    fn should_release_response_body_under_retries(
        &self,
        _ctx: &RequestContext,
        _response_status: u16,
        _response_headers: &HashMap<String, String>,
    ) -> bool {
        false
    }

    /// Returns `true` when a plugin that otherwise buffers this response can
    /// release it before the proxy applies the conservative content-type relabel
    /// guard.
    ///
    /// Only use this for response-header invariants that make buffering
    /// unnecessary independent of the final `Content-Type` (for example range
    /// or `Cache-Control: no-transform` responses for compression). Returning
    /// `false` keeps the existing content-type guard behavior.
    fn should_release_response_body_before_content_type_rewrite(
        &self,
        _ctx: &RequestContext,
        _response_status: u16,
        _response_headers: &HashMap<String, String>,
    ) -> bool {
        false
    }

    /// Returns `true` when this plugin can release a buffered response because
    /// a later `after_proxy` hook will add `Cache-Control: no-transform`.
    ///
    /// This is narrower than
    /// [`should_release_response_body_before_content_type_rewrite`]: the proxy
    /// has already established that a later hook can mark the final
    /// representation as no-transform, and asks only whether that invariant
    /// makes this plugin's buffered transform unnecessary.
    fn should_release_response_body_for_later_no_transform(
        &self,
        _ctx: &RequestContext,
        _response_status: u16,
        _response_headers: &HashMap<String, String>,
    ) -> bool {
        false
    }

    /// Returns `true` when this plugin can release its buffered response given
    /// the SIMULATED final response headers — every later `after_proxy` header
    /// hook in the configured chain applied cumulatively, in plugin order.
    ///
    /// Deliberately narrower than every other release hook. The simulation is
    /// only as complete as the later plugins'
    /// [`Self::simulate_after_proxy_response_headers`] implementations, so it is
    /// a well-founded projection of the final header set, never a proof of it.
    /// Implement this ONLY when an over-optimistic answer can cost nothing but a
    /// missed optimization — never when the released body would otherwise have
    /// been inspected, validated, or transformed by a policy this plugin
    /// enforces.
    ///
    /// `response_caching` is the built-in implementer: every effect its release
    /// skips is owned by [`Self::on_final_response_headers`], which runs over the
    /// TRUE final headers on both the streaming and buffered paths, so a
    /// mis-simulation can only cost a cache entry — never an eviction, a
    /// predictor mark, or a stored representation (GHSA-pwcm-6rh8-f2gh).
    ///
    /// The proxy consults this only for the retry-time refinement, only once
    /// every remaining plugin in the chain proved to be a built-in, and only in
    /// addition to the other release hooks — it can never pin a response onto
    /// the buffered path that would otherwise have been released.
    fn should_release_response_body_for_simulated_final_headers(
        &self,
        _ctx: &RequestContext,
        _response_status: u16,
        _final_response_headers: &HashMap<String, String>,
    ) -> bool {
        false
    }

    /// Content-type-aware refinement of [`should_buffer_response_body`].
    ///
    /// Evaluated once per response *after* the backend response headers arrive,
    /// so plugins that only need the body for certain content-types (e.g. `waf`
    /// skipping non-allowlisted/binary bodies) can release a response the proxy
    /// would otherwise buffer and then immediately discard. The response
    /// `Content-Type` is unknown at the pre-flight `should_buffer_response_body`
    /// decision, which is why this is a separate hook.
    ///
    /// The full `response_headers` map (and `response_status`) are also passed so
    /// the refinement can account for representation metadata beyond
    /// `Content-Type`. A plugin can release a response it will decline to
    /// transform once headers are known — e.g. `compression` skips `206 Partial
    /// Content` / `Content-Range` responses, so it must not pin them onto the
    /// buffered path either. Conversely, a buffered final hook that must decode
    /// or reject a non-identity `Content-Encoding` must keep that representation
    /// buffered; releasing opaque wire bytes would bypass the final hook.
    ///
    /// Contract: this MUST only narrow `should_buffer_response_body` — it may
    /// return `false` where the unconditional check returned `true`, but never
    /// the reverse. The proxy uses it solely to downgrade buffer -> stream and
    /// never to force buffering. The default returns the content-type-agnostic
    /// decision, so plugins that do not override it are unchanged.
    ///
    /// [`should_buffer_response_body`]: Plugin::should_buffer_response_body
    fn should_buffer_response_body_for_content_type(
        &self,
        ctx: &RequestContext,
        _content_type: Option<&str>,
        _response_status: u16,
        _response_headers: &HashMap<String, String>,
    ) -> bool {
        self.should_buffer_response_body(ctx)
    }

    /// Normalize a buffered provider/protocol-native response into the
    /// client-visible representation before response guardrails inspect it.
    ///
    /// This is a distinct lifecycle phase from `transform_response_body`: use it
    /// only for representation adapters whose output is the contract consumed by
    /// downstream policy plugins (for example Anthropic SSE to OpenAI SSE).
    /// Ordinary presentation transforms remain in `transform_response_body`,
    /// after `on_response_body`. Return `Some(new_body)` to replace the body.
    async fn normalize_response_body_with_context(
        &self,
        _ctx: &mut RequestContext,
        _response_status: u16,
        _body: &[u8],
        _content_type: Option<&str>,
        _response_headers: &HashMap<String, String>,
    ) -> Option<Vec<u8>> {
        None
    }

    /// Called after the full response body has been received from the backend.
    ///
    /// Only invoked when `requires_response_body_buffering()` returns `true` for
    /// at least one active plugin on the proxy. Plugins that need to inspect,
    /// validate, or cache the response body should override this method.
    ///
    /// The body bytes are the normalized backend response body (after
    /// `normalize_response_body_with_context`, before ordinary response
    /// transformation). The response_status and response_headers are the values
    /// after the `after_proxy` phase. `response_headers` is mutable so a plugin
    /// may refresh client-visible headers after body inspection (for example
    /// `ai_rate_limiter` rewriting `x-ai-ratelimit-usage` / `remaining` after
    /// usage reconciliation). The proxy records deadline provenance for each
    /// completed Continue so those mutations survive a later deadline rebuild.
    ///
    /// Returning `PluginResult::Reject` replaces the buffered response with the
    /// rejection body/status before it reaches the client (useful for enforcing
    /// API response contracts).
    async fn on_response_body(
        &self,
        _ctx: &mut RequestContext,
        _response_status: u16,
        _response_headers: &mut HashMap<String, String>,
        _body: &[u8],
    ) -> PluginResult {
        PluginResult::Continue
    }

    /// Complete this plugin's header-only response work over the response the
    /// proxy actually selected.
    ///
    /// Called once per request, at the end of the `after_proxy` chain, only when
    /// every hook there accepted the response. Three properties make this the
    /// exact boundary for a decision that must not depend on the body:
    ///
    ///   * **Final.** Retry selection is complete, so a discarded attempt never
    ///     reaches it and the headers are the ones the client will see, after
    ///     every `after_proxy` header rule (route overrides, `response_transformer`
    ///     rules, security headers) has been applied.
    ///   * **Protocol-uniform.** It runs from `run_after_proxy_hooks`, which every
    ///     H1/H2, buffered and streaming H3, native gRPC, and gRPC-Web path funnels
    ///     through, so no frontend protocol can skip it.
    ///   * **Body-independent.** It runs identically whether the body will be
    ///     streamed or buffered, which is what lets a plugin release a response to
    ///     the streaming path *without* silently dropping a header-only side
    ///     effect that used to ride `on_final_response_body`
    ///     (GHSA-pwcm-6rh8-f2gh).
    ///
    /// Non-rejecting by contract: the response has already been shaped and
    /// committed to by the `after_proxy` chain. A plugin that needs to reject
    /// must do so in `after_proxy` or a body hook.
    ///
    /// A plugin that also runs `on_final_response_body` must make the pair
    /// idempotent — typically by staging this phase's outcome in its own
    /// instance-namespaced metadata and consuming it there, so one semantic
    /// effect never happens twice on the buffered path.
    fn on_final_response_headers(
        &self,
        _ctx: &mut RequestContext,
        _response_status: u16,
        _response_headers: &HashMap<String, String>,
    ) {
    }

    /// Transform the request body before it is sent to the backend.
    ///
    /// Called after `before_proxy` hooks, only when `modifies_request_body()`
    /// returns `true` for at least one active plugin. The body bytes are the
    /// raw request body collected from the client.
    ///
    /// Return `Some(new_body)` to replace the body, or `None` to leave it
    /// unchanged. The `content_type` parameter is extracted from the request
    /// headers so plugins can decide whether to parse the body. The full
    /// `request_headers` map is also available for plugins that need other
    /// headers (e.g., `content-encoding` for decompression).
    async fn transform_request_body(
        &self,
        _body: &[u8],
        _content_type: Option<&str>,
        _request_headers: &HashMap<String, String>,
    ) -> Option<Vec<u8>> {
        None
    }

    /// Context-aware variant of `transform_request_body`.
    ///
    /// Existing plugins can keep overriding `transform_request_body`. Plugins
    /// that need to use decisions or metadata from earlier hooks can override
    /// this method and the proxy will call it when a mutable request context is
    /// available.
    async fn transform_request_body_with_context(
        &self,
        _ctx: &mut RequestContext,
        body: &[u8],
        content_type: Option<&str>,
        request_headers: &HashMap<String, String>,
    ) -> Option<Vec<u8>> {
        self.transform_request_body(body, content_type, request_headers)
            .await
    }

    /// Called after all `transform_request_body` hooks on buffered requests.
    ///
    /// Use this hook when the plugin must inspect or validate the final
    /// backend-visible request body after all request transformations have run.
    async fn on_final_request_body(
        &self,
        _headers: &HashMap<String, String>,
        _body: &[u8],
    ) -> PluginResult {
        PluginResult::Continue
    }

    /// Context-aware variant of `on_final_request_body`.
    ///
    /// Existing plugins can keep overriding `on_final_request_body`. Plugins
    /// that need to annotate request metadata after request body transforms
    /// can override this hook and the proxy will call it instead.
    ///
    /// **Contract on the H1/H2 path**: `ctx` is a lightweight clone built by
    /// [`RequestContext::clone_for_final_request_body_hooks`]. `ctx.metadata`
    /// and the typed state explicitly carried by
    /// [`RequestContext::adopt_final_request_body_hook_terminals`] and
    /// [`RequestContext::adopt_final_request_body_hook_plugin_state`] are
    /// written back after the hook returns. Mutations to other fields
    /// (`ctx.headers`, `ctx.query_params`, `ctx.route_override_*`, …) on H1/H2
    /// are dropped.
    /// On the H3 path the hook receives the real `&mut RequestContext`, so
    /// implementations MUST limit observable side effects to this handback
    /// contract for consistent behavior across protocols.
    async fn on_final_request_body_with_context(
        &self,
        _ctx: &mut RequestContext,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> PluginResult {
        self.on_final_request_body(headers, body).await
    }

    /// Returns true when `on_final_request_body_with_context` needs the real
    /// mutable request context rather than the compatibility wrapper.
    fn needs_final_request_body_context(&self) -> bool {
        false
    }

    /// Whether this plugin has a configured final request-body policy that
    /// claims authority over this request's backend-visible bytes.
    ///
    /// Returning `true` is a security claim, not a capability advertisement: it
    /// asserts that the operator configured this plugin to scan or validate a
    /// request body like this one, so the gateway must not forward the request
    /// unless the policy genuinely saw the PLAINTEXT. The shared request
    /// representation gate ([`crate::plugins::request_representation`]) uses it
    /// to decide whether a non-identity `Content-Encoding` on the finalized body
    /// is an ordinary pass-through or a fail-closed rejection
    /// (`GHSA-3973-47g5-4mcx`).
    ///
    /// Return `false` whenever the configured policy would decline this request
    /// anyway (nothing configured, an exemption matched, a method or media type
    /// outside the policy's scope). Claiming a request the policy would not have
    /// inspected converts benign compressed uploads into `400`s; failing to claim
    /// one it would have inspected reopens the bypass.
    ///
    /// "Would inspect" is not enough on its own: the claim must also be able to
    /// REFUSE. A non-blocking disposition — a `monitor`-mode WAF, a rule set that
    /// only logs — loses an observation when a body is unscannable, which is not
    /// a protection-mechanism failure and must not become a `400`. Decide the
    /// claim from configuration and request state, never by decoding `body`.
    ///
    /// `headers` is the finalized backend-visible header map and `body` the
    /// finalized backend-visible bytes — exactly what
    /// [`Plugin::on_final_request_body_with_context`] is about to receive. The
    /// bytes are supplied for structural predicates only; a claim must never be
    /// decided by decoding them here.
    ///
    /// A plugin that can return `true` MUST read its inspection bytes through
    /// [`RequestContext::inspectable_final_request_body`] rather than using the
    /// `body` slice directly, or the claim buys nothing.
    fn enforces_final_request_body_policy(
        &self,
        _ctx: &RequestContext,
        _headers: &HashMap<String, String>,
        _body: &[u8],
    ) -> bool {
        false
    }

    /// Returns true when the final request-body hook is a terminal dispatch
    /// boundary and must run before backend-only circuit-breaker, egress,
    /// admission, pool, or TLS work. When backend-path policy is active, the
    /// selected path is authorized and deferred `before_proxy` hooks finish
    /// before this terminal hook may perform external dispatch.
    ///
    /// This is narrower than [`Plugin::needs_final_request_body_context`]. It
    /// is intended for plugins such as provider federators that consume the
    /// finalized HTTP request body, perform their own external dispatch, and
    /// return the complete client response from the hook. Ordinary validators
    /// should keep the default so fail-fast backend gates can reject without
    /// first draining a client upload.
    fn requires_final_request_body_before_backend_dispatch(&self) -> bool {
        false
    }

    /// Transform the response body before it is sent to the client.
    ///
    /// Called after `on_response_body` hooks, only for buffered responses
    /// when `requires_response_body_buffering()` returns `true`. The body
    /// bytes are the raw backend response body.
    ///
    /// Return `Some(new_body)` to replace the body, or `None` to leave it
    /// unchanged. The `content_type` parameter is extracted from the response
    /// headers so plugins can decide whether to parse the body. The full
    /// `response_headers` map is also available for plugins that need other
    /// headers (e.g., `content-encoding` for compression).
    async fn transform_response_body(
        &self,
        _body: &[u8],
        _content_type: Option<&str>,
        _response_headers: &HashMap<String, String>,
    ) -> Option<Vec<u8>> {
        None
    }

    /// Context-aware variant of `transform_response_body`.
    ///
    /// Existing plugins can keep overriding `transform_response_body`. Plugins
    /// that need to use decisions or metadata from earlier response hooks can
    /// override this method and the proxy will call it when a mutable request
    /// context is available.
    async fn transform_response_body_with_context(
        &self,
        _ctx: &mut RequestContext,
        body: &[u8],
        content_type: Option<&str>,
        response_headers: &HashMap<String, String>,
    ) -> Option<Vec<u8>> {
        self.transform_response_body(body, content_type, response_headers)
            .await
    }

    /// What this plugin may allocate when it replaces a buffered response body.
    ///
    /// The buffered normalize/transform phases reserve a full retained-response
    /// window before a producer runs, because a replacement body is an
    /// allocation the gateway does not size (GHSA-pwcm-6rh8-f2gh). Two things
    /// follow from that, and this declaration is what decides both:
    ///
    /// * a chain in which nothing can produce should not reserve a window at
    ///   all — a header-only or validating plugin would otherwise pin a whole
    ///   per-response ceiling and halve the buffered-response concurrency the
    ///   aggregate budget can support;
    /// * a producer must construct its output through
    ///   [`crate::proxy::response_buffer_budget::BoundedResponseBodySink`] (or
    ///   an equally ceiling-bounded materialisation), so an over-ceiling output
    ///   is refused DURING construction instead of being allocated in full and
    ///   rejected afterwards.
    ///
    /// The default is [`ResponseBodyProduction::Undeclared`] for anything the
    /// built-in inventory does not name, which is the fail-closed direction: an
    /// out-of-tree plugin that quietly overrides a producer hook is treated as
    /// potentially unbounded and is refused rather than invoked. Built-in
    /// declarations live in one table
    /// ([`builtin_parity::declared_response_body_production`]) so the set cannot
    /// drift per plugin file, and are covered by a parity test. The table is
    /// consulted only for a built-in type, so a custom plugin reporting a
    /// built-in name stays `Undeclared` (issue #6022).
    fn response_body_production(&self) -> ResponseBodyProduction {
        if !is_builtin_plugin_type(Any::type_id(self)) {
            return ResponseBodyProduction::Undeclared;
        }
        builtin_parity::declared_response_body_production(self.name())
    }

    /// Whether this plugin has a configured body policy that claims authority
    /// over this response's bytes.
    ///
    /// Returning `true` is a security claim, not a capability advertisement: it
    /// asserts that the operator configured this plugin to rewrite or redact
    /// bodies like this one, so the gateway must not serve the response unless
    /// the policy was genuinely applied. The shared representation gate
    /// (`response_representation`) uses this to decide whether an encoded,
    /// partial, or non-parseable representation is an ordinary pass-through or a
    /// fail-closed rejection.
    ///
    /// Return `false` whenever the configured policy would decline this response
    /// anyway (no rules configured, a runtime kill-switch disabled the scope, or
    /// the media type is outside the policy's document model). Claiming a
    /// response the policy would not have touched converts benign traffic into
    /// errors; failing to claim one it would have touched reopens the bypass.
    ///
    /// As on the request side, the disposition is part of the question: a
    /// policy whose configured outcome is observe-only (`monitor` mode, an
    /// `ai_response_guard` in `warn`) cannot fail anything closed, so an origin
    /// coding the gateway cannot decode must stay an ordinary pass-through for
    /// it rather than becoming a `502`.
    ///
    /// `response_content_type` is the live `Content-Type`, matching what
    /// [`Plugin::transform_response_body_with_context`] will receive.
    ///
    /// `response_body` is the byte string the enforcer will actually be handed —
    /// the decoded identity representation once the gate has decoded one, the
    /// wire bytes otherwise. It is supplied because media type and request
    /// flavor are not always sufficient evidence: a gRPC/gRPC-Web request whose
    /// response carries NO `Content-Type` at all is either framed gRPC (which no
    /// JSON field rule can act on) or a bare JSON error/envelope document (which
    /// a configured redaction must still cover), and only the bytes distinguish
    /// them. Implementations must decide structurally — a total parse such as
    /// [`crate::plugins::grpc_web::bytes_are_complete_grpc_frames`], run against
    /// the grammar that
    /// [`crate::plugins::grpc_web::client_grpc_framing_representation`] selects
    /// for this request rather than the union of every gRPC representation —
    /// never by sniffing a prefix.
    fn enforces_response_body_policy(
        &self,
        _ctx: &RequestContext,
        _response_content_type: Option<&str>,
        _response_body: &[u8],
    ) -> bool {
        false
    }

    /// Whether this plugin may make [`Plugin::enforces_response_body_policy`]
    /// return `true` for the current request.
    ///
    /// The response lifecycle consults this before `after_proxy`, when neither
    /// the final live `Content-Type` nor the response body is known, to decide
    /// whether it must retain gateway-header provenance for a possible
    /// representation rejection. It is therefore a CAPABILITY question and must
    /// OVER-approximate: answering `false` for a request whose claim later turns
    /// out to be `true` means the rejection sheds gateway decorators (CORS,
    /// security, correlation headers) that had already been applied.
    ///
    /// The default probes the untyped, empty-bodied response shape, which is an
    /// under-approximation for any plugin whose claim depends on the media type
    /// or the bytes. Such plugins MUST override this predicate with one that
    /// depends only on configuration and request state.
    fn may_enforce_response_body_policy(&self, ctx: &RequestContext) -> bool {
        self.enforces_response_body_policy(ctx, None, &[])
    }

    /// Whether this plugin's response inspection just determined that its
    /// transform is required to make an already-finalized response replay
    /// (`response_caching` HIT/REVALIDATED or `request_deduplication` replay)
    /// safe under current policy.
    ///
    /// Ordinary presentation transforms do not run twice over replayed bytes.
    /// A plugin returning true here is therefore making a fail-closed security
    /// claim: its transform must return replacement bytes before delivery. As
    /// with every response-body hook, the plugin must also advertise response
    /// buffering through `requires_response_body_buffering()`.
    fn requires_replay_response_body_transform(&self, _ctx: &RequestContext) -> bool {
        false
    }

    /// Called immediately after this plugin returns a transformed response
    /// body, after the core removes stale representation metadata and before
    /// the next body transform runs.
    ///
    /// Use this to attach validators, integrity digests, or other headers the
    /// plugin recomputed for its replacement bytes. The hook is not called when
    /// the transform returns `None`, so unchanged responses retain their
    /// original headers.
    fn on_response_body_transformed(
        &self,
        _ctx: &mut RequestContext,
        _response_headers: &mut HashMap<String, String>,
    ) {
    }

    /// Returns `true` when this plugin's `transform_response_body*` hook applies
    /// TRANSPORT encoding (a `Content-Encoding` the gateway itself generates)
    /// rather than a semantic rewrite of the representation.
    ///
    /// The buffered transform phase runs in two stages because of it: every
    /// semantic transform first, then the authoritative final client-visible
    /// body policy phase ([`Plugin::finalize_client_visible_response_body`]), and
    /// only then the transport-encoding stage. Without that split, `compression`
    /// (priority 4050) encodes the body before `waf`, `body_validator`,
    /// `ai_response_guard`, and `ai_semantic_firewall` can see it — so the WAF
    /// scans gzip bytes, the validator treats them as non-UTF-8 and skips, and a
    /// promised redaction cannot parse them (`GHSA-4vqr-427g-5cg7`).
    ///
    /// A plugin declaring this must confine its transform to producing the wire
    /// representation of bytes another phase already decided about: it runs after
    /// every security decision and rewrite, so nothing downstream re-reads its
    /// output.
    fn applies_response_transport_encoding(&self) -> bool {
        false
    }

    /// Returns `true` when this plugin participates in the authoritative final
    /// client-visible response body phase for this request.
    ///
    /// The proxy consults this before invoking
    /// [`Plugin::finalize_client_visible_response_body`], so a chain with no
    /// participant pays only a bit test.
    fn enforces_final_client_visible_response_body(&self, _ctx: &RequestContext) -> bool {
        false
    }

    /// Returns `true` when THIS plugin's own `transform_response_body*` staged
    /// a refusal for the current response that only its
    /// [`Plugin::finalize_client_visible_response_body`] can discharge.
    ///
    /// The ordinary final client-visible phase is skipped once a
    /// gateway-authored terminal owns the response (an inspection-hook
    /// rejection, for example), so that no policy re-decides the gateway's own
    /// error payload. Transforms still run over such a terminal, though, and a
    /// transform that declined to rewrite bytes it could not evaluate must not
    /// have them published merely because the sweep was skipped. On those paths
    /// the lifecycle invokes `finalize_client_visible_response_body` for exactly
    /// the plugins answering `true` here — no other policy is reopened.
    /// `response_transformer` uses it for its ambiguous-JSON refusal
    /// (GHSA-pq95-952r-2x32). The default is `false`.
    fn has_staged_response_body_transform_refusal(&self, _ctx: &RequestContext) -> bool {
        false
    }

    /// Decide semantic response policy over the EXACT representation the client
    /// will receive.
    ///
    /// Runs after every semantic body transform (`response_transformer` at 4000,
    /// `ai_response_guard`'s redaction at 4075) and BEFORE the transport-encoding
    /// stage, on both the backend buffered lifecycle and the synthetic /
    /// short-circuit lifecycle. It is the phase that makes output policy
    /// authoritative rather than advisory:
    ///
    /// * a later `response_transformer` `add`/`update`/`remove`/`rename` rule can
    ///   no longer create or erase a protected header or body field after the
    ///   only enforcing pass ran (`GHSA-62jg-v563-4q23`);
    /// * the bytes are plaintext, because gateway compression has not run yet and
    ///   an origin content coding was already decoded (or the response rejected)
    ///   by the shared representation gate (`GHSA-4vqr-427g-5cg7`).
    ///
    /// The phase is REJECTING but NON-REWRITING. Returning a rejection replaces
    /// the response; returning `Continue` publishes the bytes as they are. A
    /// plugin that needs to rewrite must do so in its `transform_response_body`
    /// hook and verify the result here — which is exactly how
    /// `ai_response_guard` binds its redaction metadata to a rewrite that
    /// actually happened.
    ///
    /// `response_headers` is the client-visible header map as it stands at this
    /// point. It is NOT the final one on every lifecycle — the synthetic /
    /// short-circuit lifecycle deliberately runs its `after_proxy` chain
    /// afterwards — so header policy belongs in
    /// [`Plugin::finalize_client_visible_response_headers`], which is the phase
    /// that genuinely closes the header map.
    ///
    /// Implementations must be idempotent with respect to charged work: the
    /// phase runs once per published response, but a plugin that also decided in
    /// an earlier phase should skip duplicate provider calls and duplicate
    /// accounting for an unchanged representation (see
    /// `ai_semantic_firewall`'s instance-scoped body hashes).
    async fn finalize_client_visible_response_body(
        &self,
        _ctx: &mut RequestContext,
        _response_status: u16,
        _response_headers: &HashMap<String, String>,
        _body: &[u8],
    ) -> PluginResult {
        PluginResult::Continue
    }

    /// Returns `true` when this plugin enforces policy over the FINAL
    /// client-visible response header map for this request.
    ///
    /// The proxy consults this before invoking
    /// [`Plugin::finalize_client_visible_response_headers`], so a chain with no
    /// participant pays only a bit test and never allocates a digest.
    fn enforces_final_client_visible_response_headers(&self, _ctx: &RequestContext) -> bool {
        false
    }

    /// Decide header policy over the EXACT header map the client will receive.
    ///
    /// This is the last rejecting phase in the response lifecycle and it exists
    /// because no earlier one is genuinely final on every path
    /// (`GHSA-62jg-v563-4q23`):
    ///
    /// * on an ordinary backend response, `waf`'s `after_proxy` header scan runs
    ///   at priority 2930, while `response_transformer` (4000) and the
    ///   chain-level route response-header finalizer mutate the same map
    ///   afterwards. This phase closes the `after_proxy` chain, so a later
    ///   `add`/`update`/`remove`/`rename` rule can no longer create a prohibited
    ///   header — or erase a required one — behind the enforcing pass;
    /// * on a synthetic / short-circuit response the reject-path `after_proxy`
    ///   chain is deliberately run LAST, after the synthetic body hooks, so that
    ///   one-shot state (the `oidc_relying_party` rotated session cookie, the
    ///   `response_transformer` route override) lands exactly once on the real
    ///   final response. That ordering used to put `response_transformer`'s
    ///   header rules after every enforcing pass. This phase runs after that
    ///   chain instead, without re-running it;
    /// * on buffered responses the outer transform funnel invokes this phase
    ///   once more after semantic and transport stages, so a late
    ///   `Content-Encoding`, recomputed `Content-Length`, or transform-owned
    ///   field cannot appear behind the decision made at the end of
    ///   `after_proxy`. An instance-scoped digest lets an implementation skip
    ///   unchanged maps without rescoring them.
    ///
    /// The phase is REJECTING and NON-REWRITING: return `Continue` to publish the
    /// map as it stands, or a rejection to replace the response. A rejection is
    /// rebuilt by the proxy so gateway-owned decorators and one-shot session
    /// state survive while the stale representation headers of the discarded
    /// body do not; the proxy then re-runs this phase once over the rebuild, so
    /// the rejected header can never be resurrected by it.
    ///
    /// Implementations must be idempotent and must never log header values.
    async fn finalize_client_visible_response_headers(
        &self,
        _ctx: &mut RequestContext,
        _response_status: u16,
        _response_headers: &HashMap<String, String>,
    ) -> PluginResult {
        PluginResult::Continue
    }

    /// Called after all `transform_response_body` hooks on buffered responses.
    ///
    /// Use this hook when the plugin must inspect or act on the final
    /// client-visible response body, such as for outbound validation,
    /// post-transform size checks, or caching the transformed payload.
    async fn on_final_response_body(
        &self,
        _ctx: &mut RequestContext,
        _response_status: u16,
        _response_headers: &HashMap<String, String>,
        _body: &[u8],
    ) -> PluginResult {
        PluginResult::Continue
    }

    /// Returns `true` when this plugin needs the observe-only committed response
    /// hook for buffered responses.
    ///
    /// The plugin cache precomputes this capability so requests pay only a bit
    /// test when no exporter needs the hook.
    fn requires_response_committed_hook(&self) -> bool {
        false
    }

    /// Observes the final client-visible buffered response after every
    /// `on_final_response_body` hook and any resulting rejection replacement.
    ///
    /// This hook cannot mutate or reject the response. Exporters should keep
    /// fail-closed admission checks in an earlier rejecting hook, then construct
    /// and enqueue records here so status and body describe what the client will
    /// receive.
    async fn on_response_committed(
        &self,
        _ctx: &mut RequestContext,
        _response_status: u16,
        _response_headers: &HashMap<String, String>,
        _body: &[u8],
    ) {
    }

    /// Called exactly once when a streamed, non-buffered response body reaches a
    /// terminal state.
    ///
    /// Unlike `on_response_body` / `on_final_response_body`, this hook does not
    /// receive body bytes and cannot replace the response. It exists for plugins
    /// that hold per-request state across streaming responses and need the same
    /// terminal signal the proxy uses for deferred logging/accounting. The
    /// mutable context is the write-back point for aggregate results captured by
    /// an inspector: metadata written here is copied into the final
    /// [`TransactionSummary`] before `log` runs. This is distinct from
    /// [`ResponseStreamInspector`] chunk inspection: it cannot inspect, forward,
    /// or truncate body bytes.
    async fn on_response_stream_terminated(
        &self,
        _ctx: &mut RequestContext,
        _response_status: u16,
        _outcome: &crate::proxy::deferred_log::BodyOutcome,
    ) {
    }

    /// Called for transaction logging.
    ///
    /// Buffered HTTP-family handlers normally await each plugin's hook
    /// sequentially before returning the response. Buffered H1/H2 handlers
    /// instead move logging to a bounded detached cleanup task when an absolute
    /// gRPC deadline is active, so a blocked sink cannot suppress the terminal
    /// RPC response, and when the request carries an authorization plan, so a
    /// blocked sink cannot hold the request task past the credential's expiry
    /// after the authoritative authorization gate has already chosen the
    /// client-visible response (issue #3815). Either way the hooks still run
    /// sequentially, in configured order, over exactly one summary — the one
    /// that describes the response the client receives. Native H3 awaits the
    /// hooks after it has
    /// synchronously driven the response body to completion. Hyper-owned
    /// streamed H1/H2/gRPC bodies spawn terminal hooks and logging when the body
    /// completes; spawned work can be lost if no runtime remains during
    /// shutdown. Plugins should hand slow I/O to a bounded, lifecycle-owned
    /// worker rather than awaiting it inline or spawning one unbounded task per
    /// transaction.
    async fn log(&self, _summary: &TransactionSummary) {}

    /// Called for transaction logging with a precomputed mesh RED key when
    /// multiple built-in mesh observability sinks need the same labels.
    async fn log_with_mesh_key(
        &self,
        summary: &TransactionSummary,
        _mesh_key: Option<&crate::plugins::mesh::prometheus_helpers::MeshRequestKey>,
    ) {
        self.log(summary).await;
    }

    /// Returns `true` if this plugin participates in the authentication phase.
    ///
    /// The gateway uses this to filter plugins for the authentication lifecycle
    /// phase, where auth mode (Single vs Multi) determines how failures are
    /// handled. Custom auth plugins should override this to return `true`.
    ///
    /// Default is `false`. Built-in auth plugins (mtls_auth, jwks_auth,
    /// oauth2_introspection, oidc_relying_party, jwt_auth, key_auth, ldap_auth,
    /// basic_auth, hmac_auth) override this to return `true`.
    fn is_auth_plugin(&self) -> bool {
        false
    }

    /// Returns `true` if this instance is request-admission policy a route
    /// relies on: authentication, or a control that refuses requests the route
    /// must not serve (schema validation, abuse and quota limits, AI request
    /// guardrails).
    ///
    /// The client chooses the request flavor (native gRPC by `Content-Type`,
    /// gRPC-Web by its `Content-Type`, WebSocket by upgrade headers, plain HTTP
    /// by sending none of those), and each flavor runs only the plugins whose
    /// [`Self::supported_protocols`] include it. The plugin cache marks a view
    /// that drops an instance like this, and the proxy refuses the request
    /// rather than dispatching it without the policy. Three directions apply:
    ///
    /// - The native-gRPC and WebSocket views are marked when they omit an
    ///   instance the route's HTTP view runs. Route-scoped and global
    ///   instances both count.
    /// - The plain HTTP and WebSocket views of a gRPC-intended route are
    ///   marked when they omit an instance that runs on native gRPC (issue
    ///   #6110). Only an instance the route itself is configured with (proxy
    ///   or proxy-group scope) counts: a global gRPC-only instance says nothing
    ///   about one route's intent. A CORS preflight is exempt from this one
    ///   refusal, because it invokes no gRPC method.
    /// - The composed gRPC-Web view, which keeps every HTTP plugin plus
    ///   `grpc_method_router` and `grpc_deadline`, is marked when it omits any
    ///   other instance that runs on native gRPC but not on HTTP. Global
    ///   instances count, because a gRPC-Web request declares gRPC intent.
    ///
    /// Defaults to [`Self::is_auth_plugin`], so every authentication plugin —
    /// including a custom one that keeps the HTTP-only protocol default —
    /// participates without opting in.
    fn gates_request_admission(&self) -> bool {
        self.is_auth_plugin()
    }

    /// Cache-build diagnostic: whether this instance has an execution trigger.
    fn has_execution_trigger(&self) -> bool {
        false
    }

    /// Cache-build diagnostic: whether this authentication instance already
    /// lets a request without any credential through (for example the mesh
    /// RequestAuthentication `jwks_auth`, which is permissive by design). A
    /// trigger that skips such an instance cannot leave a request less
    /// authenticated than the instance itself would.
    fn admits_missing_credential(&self) -> bool {
        false
    }

    /// Whether this authentication instance applies to the current request.
    ///
    /// Ordinary authentication plugins are always applicable. Instance
    /// wrappers use this request-time predicate to remove a trigger-skipped
    /// mechanism from the effective authentication chain, so an intentionally
    /// public path is not rejected merely because the configured chain contains
    /// an auth instance that does not govern that path.
    fn authentication_applies(&self, _ctx: &RequestContext) -> bool {
        self.is_auth_plugin()
    }

    /// Returns the `WWW-Authenticate` challenge (RFC 9110 §11.6.1) this
    /// authentication mechanism advertises.
    ///
    /// Every gateway-generated `401` carries at least one applicable challenge
    /// (RFC 9110 §15.5.2, issue #6774). When the authentication phase ends in a
    /// `401` — whether no credential was presented or a mechanism rejected one
    /// — the response lists the rejecting mechanisms' own challenges first and
    /// then the challenge of every other applicable auth plugin in configured
    /// priority order, one per auth-scheme. Every built-in authentication
    /// plugin returns `Some`; `None` (the default, and what non-auth plugins
    /// keep) contributes nothing, and a `401` that would otherwise carry no
    /// challenge gets the generic `ferrum-edge` challenge. Must be a fixed,
    /// header-valid value.
    fn authentication_challenge(&self) -> Option<&'static str> {
        None
    }

    /// Stages runtime-owned background work after the complete plugin-cache
    /// generation has validated and before it is published. Constructors must
    /// remain pure because offline validation invokes them without a runtime.
    ///
    /// Fallible producer/client construction, secret resolution, and channel
    /// construction belong here. Workers capable of externally visible writes,
    /// exports, replay, or live-state mutation must stay dormant — gated on
    /// [`Self::commit_background_tasks`] — so a generation that later fails
    /// registry/cache commit has no such side effects. Read-only discovery or
    /// refresh workers may stage earlier when their implementation documents
    /// that lifecycle. Implementations must be idempotent; dropping an
    /// uncommitted instance must cancel every staged worker it owns.
    fn start_background_tasks(&self) -> Result<(), String> {
        Ok(())
    }

    /// Releases staged workers and publishes process-global runtime state after
    /// the complete plugin-cache generation has been atomically installed.
    /// Implementations must be infallible and idempotent: all fallible setup
    /// belongs in [`Self::start_background_tasks`].
    fn commit_background_tasks(&self) {}

    /// Returns `true` if this plugin participates in the authorization phase.
    ///
    /// The gateway uses this to pre-filter authorize callbacks at config
    /// reload time when a plugin can safely declare it has no authorization
    /// work. The default stays `true` so existing custom plugins that already
    /// override `authorize()` keep running after upgrade.
    fn is_authorize_plugin(&self) -> bool {
        true
    }

    /// Returns `true` if [`Self::authorize`] may be re-run against an ALREADY
    /// ADMITTED, still-live session to decide whether it may keep running.
    ///
    /// The HBONE admission fence
    /// ([`crate::proxy::hbone_admission_fence`], issue #5042) re-applies the
    /// authorize chain to every live tunnel on each policy publication. Only
    /// plugins that opt in here are re-run, because a re-evaluation is NOT a
    /// new request: it must not consume a budget, acquire a permit, mutate
    /// admission state, dispatch a mirror, accumulate a score, or make an
    /// external call. A plugin that does any of those would, on a routine
    /// config apply, spend a real client's quota and then revoke healthy,
    /// policy-compliant sessions.
    ///
    /// The default is `false`: a plugin nobody has declared re-evaluation-safe
    /// is simply not consulted by a sweep, which fails toward "did not
    /// re-check" rather than toward a spurious revocation. Override to `true`
    /// only when `authorize` is a pure function of the request context and the
    /// plugin's own immutable configuration.
    ///
    /// Recording the verdict is not a side effect in that sense — the ban is on
    /// anything that CONSUMES or MUTATES state a future request depends on. An
    /// opting-in plugin that writes an observability surface must still keep a
    /// swept verdict distinguishable from a request-time one, because those
    /// surfaces describe requests and a sweep is not one: `mesh_authz` tags its
    /// policy-deny record `reevaluation: true` and withholds the request-shaped
    /// NodeWaypoint and ext_authz counters
    /// ([`crate::plugins::mesh::authz::MESH_AUTHZ_REEVALUATION_METADATA_KEY`]).
    fn reevaluates_live_admission(&self) -> bool {
        false
    }

    /// Returns `true` when one admitted HBONE CONNECT may carry LATER
    /// application operations without this plugin running again (issue #5583).
    ///
    /// The destination stamps
    /// [`crate::modes::mesh::hbone::TUNNEL_REUSE_HEADER`] on a CONNECT `200`
    /// only when every plugin in the ADMITTING request view returns `true`
    /// from [`Self::allows_hbone_inner_reuse_for`], which defaults to this
    /// method. One `false` anywhere in the chain forces one CONNECT — and one
    /// full destination admission decision — per application operation, exactly
    /// as before reuse existed.
    ///
    /// The question this answers is narrow, because the relay is a transparent
    /// byte tunnel: the destination never parses the inner application
    /// requests, reused or not. What reuse changes is only how MANY times this
    /// chain runs, and it runs with IDENTICAL request attributes each time (the
    /// same peer, the same CONNECT authority, the same `CONNECT` method). So
    /// the only thing that can differ between the CONNECT the source made and
    /// the CONNECTs reuse elided is TIME. A plugin may therefore return `true`
    /// only when one of these holds:
    ///
    /// 1. it takes no per-operation decision and has no per-operation side
    ///    effect — pure request rewriting, or observability that holds no
    ///    per-request quota; or
    /// 2. every decision it takes for this tunnel is RE-ISSUED for the tunnel's
    ///    whole life by the admission fence
    ///    ([`crate::proxy::hbone_admission_fence`]) on every generation change
    ///    that could flip it.
    ///
    /// Anything that consumes a budget, takes a permit, dispatches a mirror, or
    /// asks an external service must return `false`: reuse would spend one
    /// token, permit, or external verdict for an unbounded number of
    /// operations. So must anything that authenticates the CONNECT with a
    /// BEARER credential (`jwt_auth`, `oidc`, `oauth2_introspection`,
    /// `key_auth`, `basic_auth`, `hmac_auth`, `ldap_auth`, `opa`, ...): the
    /// fence bounds the mTLS leaf and nothing else, so a bearer token's own
    /// expiry would never reach a reused tunnel. The default already refuses
    /// every one of them; do not opt any of them in.
    ///
    /// The default is a literal `false`. A plugin nobody has classified —
    /// including every custom plugin — refuses reuse, and nothing else about it
    /// can change that answer.
    ///
    /// It is deliberately NOT derived from [`Self::is_authorize_plugin`].
    /// That marker describes participation in the AUTHORIZE PHASE, which is a
    /// narrower question than "takes no per-operation decision anywhere": a
    /// plugin that charges a quota, takes a permit, or consults an external
    /// service from `on_request_received` and reports `is_authorize_plugin() ==
    /// false` takes exactly the per-operation decision reuse would strand, so a
    /// default of `!is_authorize_plugin()` opted that supported custom-plugin
    /// shape in without anyone looking at it. A literal `false` also means the
    /// two markers are independent: changing a plugin's authorize marker can
    /// never, on its own, make it reusable.
    ///
    /// Every reusable built-in therefore overrides this method or the
    /// context-aware classification explicitly, as must any new opt-in.
    fn allows_hbone_inner_reuse(&self) -> bool {
        false
    }

    /// Classify reuse for the listener facts of the admitting CONNECT.
    /// The default preserves the context-free classification, including its
    /// literal-false default for unclassified plugins. A context-aware override
    /// has the same safety contract as [`Self::allows_hbone_inner_reuse`].
    /// Both admission and every sweep use this method with the SAME recorded
    /// facts; only the plugin generation may change.
    fn allows_hbone_inner_reuse_for(&self, _admission: &HboneReuseContext) -> bool {
        self.allows_hbone_inner_reuse()
    }

    /// Whether this plugin can observe the `mesh.source.*` /
    /// `mesh.destination.*` workload labels that `workload_metrics` projects
    /// into `RequestContext::metadata` and `TransactionSummary::metadata`
    /// (issue #6793).
    ///
    /// When every plugin in a request's view answers `false`, nothing can read
    /// those keys, so `workload_metrics` keeps them only in typed request state
    /// and the built-in metric and service-graph emitters build their keys
    /// from it. One `true` anywhere in the view keeps the string projection
    /// exactly as it has always been, for every plugin in that view.
    ///
    /// The default is `true`, so every custom plugin — and every built-in not
    /// explicitly audited — sees the labels. Answer `false` only for a plugin
    /// that never reads those keys from either map, never iterates, clones,
    /// serializes or forwards either whole map, and never writes them.
    fn observes_mesh_label_metadata(&self) -> bool {
        true
    }

    /// Returns hostnames that this plugin will send traffic to.
    ///
    /// Used during DNS warmup to pre-resolve plugin endpoint hostnames
    /// alongside proxy backend hostnames, avoiding cold-cache DNS lookups
    /// on the first request through the plugin.
    ///
    /// Default implementation returns an empty list (most plugins make no
    /// outbound network calls). Override this if your plugin has a configured
    /// endpoint URL (e.g., http_logging, jwks_auth JWKS endpoints).
    fn warmup_hostnames(&self) -> Vec<String> {
        Vec::new()
    }

    /// Returns the set of proxy protocols this plugin supports.
    ///
    /// The gateway uses this to filter plugins per proxy based on its protocol.
    /// For example, CORS only applies to HTTP, while ip_restriction works on all
    /// protocols. Plugins are skipped for protocols they don't support.
    ///
    /// Default is HTTP-only.
    /// Use the protocol constants (`ALL_PROTOCOLS`, `HTTP_FAMILY_PROTOCOLS`, etc.)
    /// for common patterns.
    fn supported_protocols(&self) -> &'static [ProxyProtocol] {
        HTTP_ONLY_PROTOCOLS
    }

    /// Returns the number of keys this plugin tracks, if applicable.
    ///
    /// Only meaningful for stateful plugins that hold per-key state (e.g.,
    /// rate_limiting or request_deduplication). Returns `None` by default.
    fn tracked_keys_count(&self) -> Option<usize> {
        None
    }

    /// Called when a new stream connection (TCP/UDP session) is established.
    ///
    /// Returning `PluginResult::Reject` closes the connection immediately.
    /// Plugins can insert metadata (e.g., correlation ID) into `ctx.metadata`
    /// which is carried through to `on_stream_disconnect`.
    async fn on_stream_connect(&self, _ctx: &mut StreamConnectionContext) -> PluginResult {
        PluginResult::Continue
    }

    /// Whether this plugin's [`Plugin::on_stream_connect`] hook can admit an
    /// authenticated principal — a mapped consumer, a permitted external
    /// identity, or an authorization deadline contributed through
    /// [`StreamConnectionContext::observe_credential_deadline`] (issue #3816).
    ///
    /// Read BEFORE the frontend TLS handshake starts, to decide whether a
    /// TLS-terminating TCP listener may hand its socket to kernel TLS. A kTLS
    /// leg is relayed by `splice(2)`: the kernel owns both sockets and the relay
    /// cannot be wrapped by the authorization-deadline stream that bounds an
    /// admitted session. A listener that can admit such a principal therefore
    /// has to stay on the buffered userspace rustls path, and that decision must
    /// be taken while the socket is still pristine — after
    /// `dangerous_into_kernel_connection` there is no safe reverse conversion.
    ///
    /// Defaults to `false`. A plugin that populates
    /// `StreamConnectionContext::identified_consumer`,
    /// `StreamConnectionContext::authenticated_identity`, or
    /// `StreamConnectionContext::observe_credential_deadline` MUST override it
    /// to `true`; `tests/unit/plugins/mtls_auth_certificate_lifetime_tests.rs`
    /// pins the built-in inventory of such plugins so the two cannot drift.
    fn admits_authenticated_stream_principal(&self) -> bool {
        false
    }

    /// Called when a stream connection (TCP/UDP session) is completed.
    async fn on_stream_disconnect(&self, _summary: &StreamTransactionSummary) {}

    /// Returns `true` if this plugin needs per-frame WebSocket inspection.
    /// Zero overhead when `false` (default) — the frame forwarding loop skips plugins entirely.
    fn requires_ws_frame_hooks(&self) -> bool {
        false
    }

    /// Returns `true` when this plugin only observes WebSocket frame decisions
    /// and never mutates or rejects them.
    ///
    /// Observational plugins still receive [`Plugin::on_ws_frame`] for each
    /// message at their configured priority position, but the relay ignores
    /// their return value (enforcing the observe-only contract even if an
    /// implementation accidentally returns a replacement) and skips them in
    /// [`Plugin::on_ws_reassembly_frames`]. Once any admission/mutating hook
    /// returns a terminal `Message::Close`, the rest of the chain — observers
    /// included — is skipped for that message, so later mutating plugins
    /// neither charge budget nor replace the Close code/reason.
    ///
    /// The final decision is instead delivered exactly once, independent of
    /// priority order, through [`Plugin::on_ws_policy_close`].
    fn observes_ws_frame_decisions(&self) -> bool {
        false
    }

    /// Observe one gateway-published WebSocket policy Close.
    ///
    /// Called only on plugins whose [`Plugin::observes_ws_frame_decisions`]
    /// returns `true`, exactly once per relay-half policy decision and AFTER
    /// the full decision is known, so the record does not depend on where the
    /// observer sits in priority order. Sources: a terminal Close returned by
    /// the `on_ws_frame` chain (after the control-frame guard), a fragment
    /// budget Close from [`Plugin::on_ws_reassembly_frames`], and the relay's
    /// parser rejections of an inbound message (plugin or global
    /// frame/message size ceilings, incomplete-message bounds, and terminated
    /// `permessage-deflate` faults). `direction` is the direction of the
    /// rejected input. Session-level stops (idle timeout, drain, maximum
    /// lifetime, credential expiry, trust withdrawal) and relay transport
    /// faults are not policy Closes; they surface on `on_ws_disconnect` through
    /// the bounded `websocket.termination_reason` metadata and the failure
    /// attribution fields.
    ///
    /// This is a decision record, not a delivery record: it fires before the
    /// bounded Close write and regardless of whether that write succeeds.
    /// Must not block or mutate protocol state.
    fn on_ws_policy_close(
        &self,
        _proxy_id: &str,
        _connection_id: u64,
        _direction: WebSocketFrameDirection,
        _close: Option<&tokio_tungstenite::tungstenite::protocol::CloseFrame>,
    ) {
    }

    /// Optional parser-level WebSocket size policy.
    ///
    /// Implementations must return immutable construction-time values. The
    /// shared H1/H2/H3 relay evaluates this once per upgraded connection and
    /// applies the strictest values before reading frames from either peer.
    fn websocket_size_limits(&self) -> Option<WebSocketSizeLimits> {
        None
    }

    /// Returns `true` when this plugin requires the parsed WebSocket relay.
    ///
    /// Parser-policy plugins automatically opt out of raw tunnel mode even if
    /// they do not need the post-reassembly [`Plugin::on_ws_frame`] hook.
    fn requires_websocket_framing(&self) -> bool {
        self.requires_ws_frame_hooks() || self.websocket_size_limits().is_some()
    }

    /// Decide, at WebSocket upgrade admission, whether this instance
    /// participates in the accepted session at all.
    ///
    /// Called exactly once per upgraded connection, from the shared H1/H2/H3
    /// relay plugin-collection step, while the upgrade still holds its
    /// authoritative, mutable [`RequestContext`] — the last point at which a
    /// declarative per-instance execution trigger can be evaluated with real
    /// request facts. The decision is memoized on that context and is immutable
    /// for the session.
    ///
    /// Returning `false` removes the instance from the session's parser-policy,
    /// frame-hook, reassembly, delivery, size-limit, and disconnect sets BEFORE
    /// the request-specific capability set is computed, so a skipped instance
    /// performs no per-frame work and cannot force a session out of raw tunnel
    /// mode. Returning `true` preserves current behavior and priority order.
    ///
    /// The default is `true`: a plugin carrying no execution trigger behaves
    /// exactly as before. Only the plugin-cache instance wrapper overrides it.
    fn admits_ws_session(&self, _ctx: &mut RequestContext) -> bool {
        true
    }

    /// Decide whether this instance participates in the datagram hooks of one
    /// admitted UDP/DTLS flow.
    ///
    /// Consumed exactly once per session, right after the `on_stream_connect`
    /// admission chain has memoized the decision on the generation-owned
    /// session, so every subsequent datagram hook is a plain traversal of an
    /// already-filtered list with no predicate re-evaluation, allocation,
    /// hashing, or locking on the per-packet path.
    ///
    /// The default is `true`; only the plugin-cache instance wrapper overrides
    /// it. A missing decision runs the hooks (historical behavior) and records a
    /// bounded invariant signal.
    fn admits_stream_session_hooks(&self, _decisions: &StreamTriggerDecisions) -> bool {
        true
    }

    /// Bind this plugin to one accepted WebSocket session.
    ///
    /// Called exactly once per upgraded connection, from the shared H1/H2/H3
    /// relay plugin-collection step, with the finalized upgrade
    /// [`RequestContext`]. The relay substitutes the returned plugin for this
    /// one, positionally, in both the parser-policy and frame-hook lists, so
    /// configured priority order and per-frame dispatch are unchanged and each
    /// message is still processed exactly once per configured instance.
    ///
    /// This exists because [`Plugin::on_ws_frame`] deliberately carries no
    /// request context: a WebSocket session is one upgraded request, and a
    /// policy plugin whose per-message decision depends on request-scoped state
    /// (rule conditions, exemptions, whether the direction can actually block)
    /// must resolve that state **once, at admission**, not re-derive it per
    /// frame. Implementations must return an immutable, self-contained snapshot
    /// and must not retain request headers, bodies, or credentials.
    ///
    /// Returning `None` (the default) keeps the shared instance in place.
    fn bind_ws_session(self: Arc<Self>, _ctx: &RequestContext) -> Option<Arc<dyn Plugin>> {
        None
    }

    /// Called for each complete WebSocket message when a plugin opts in.
    ///
    /// Tungstenite reassembles Text/Binary continuation frames before this
    /// hook. Plugins that require actual wire-frame enforcement must contribute
    /// parser policy through [`Plugin::websocket_size_limits`] instead.
    ///
    /// Payloads reaching this hook are complete, uncompressed application
    /// messages: under the default `websocket_permessage_deflate: strip` no
    /// extension is negotiated end to end, `terminate` inflates every message
    /// before the relay parses it, and `passthrough` is refused at config
    /// validation on any proxy with a plugin that requires the parsed relay.
    ///
    /// `connection_id` is a unique per-connection identifier (monotonic counter) that
    /// stateful plugins (e.g., ws_rate_limiting) can use to track per-connection state.
    ///
    /// Return `Some(message)` to replace the frame, `None` to pass through unchanged.
    /// Returning `Some(Message::Close(...))` will close the WebSocket in both directions.
    ///
    /// The first terminal Close from a priority-ordered admission/mutating hook
    /// is preserved for the rest of the chain: no later plugin is invoked for
    /// that frame, and observational hooks
    /// ([`Plugin::observes_ws_frame_decisions`]) receive the final Close once
    /// through [`Plugin::on_ws_policy_close`] instead.
    ///
    /// Delivery-accurate frame logging must use
    /// [`Plugin::prepare_ws_frame_delivery`] /
    /// [`Plugin::emit_ws_frame_delivery`] instead of emitting from this hook:
    /// this chain runs before the control-frame guard and before the destination
    /// sink accepts the write.
    async fn on_ws_frame(
        &self,
        _proxy_id: &str,
        _connection_id: u64,
        _direction: WebSocketFrameDirection,
        _message: &tokio_tungstenite::tungstenite::Message,
    ) -> Option<tokio_tungstenite::tungstenite::Message> {
        None
    }

    /// Called for the physical WebSocket frames a peer spent on message
    /// reassembly that [`Plugin::on_ws_frame`] can never see.
    ///
    /// Tungstenite yields only reassembled messages, so the initial non-final
    /// Text/Binary frame and every intermediate Continuation frame — including
    /// zero-length ones — are invisible to `on_ws_frame`. Without this hook a
    /// peer could drive unbounded framing work while paying for a single
    /// logical message (GHSA-qq94-2gv2-phh6).
    ///
    /// `fragment_frames` is always `>= 1` and counts only frames that produced
    /// no message. The completing frame is charged exactly once through the
    /// ordinary [`Plugin::on_ws_frame`] call for the reassembled message, so a
    /// plugin implementing both hooks charges each wire frame exactly once.
    ///
    /// The relay invokes this before the message chain for the read that
    /// surfaced them, and also for an interleaved Ping/Pong that arrives
    /// mid-reassembly. A peer `Close` is the exception: it bypasses mutating
    /// admission entirely so no plugin can replace the peer's code/reason, and
    /// the session is ending anyway. There is no message to mutate: only
    /// `Some(Message::Close(..))` is honored, which closes the connection in
    /// both directions; every other return value is ignored. Observational
    /// plugins ([`Plugin::observes_ws_frame_decisions`]) are skipped entirely.
    ///
    /// The count/duration ceilings that stop a message which never completes
    /// live in the parser (see `FERRUM_WEBSOCKET_MAX_INCOMPLETE_MESSAGE_FRAMES`
    /// / `FERRUM_WEBSOCKET_MAX_INCOMPLETE_MESSAGE_SECONDS`), not here.
    async fn on_ws_reassembly_frames(
        &self,
        _proxy_id: &str,
        _connection_id: u64,
        _direction: WebSocketFrameDirection,
        _fragment_frames: u64,
    ) -> Option<tokio_tungstenite::tungstenite::Message> {
        None
    }

    /// Prepare a deferred delivery observation from the final post-plugin,
    /// post-control-guard message **before** the destination `send()` moves it.
    ///
    /// Return `Some` only when this plugin will emit after a successful sink
    /// accept. The relay discards prepared observations on cancel/write failure
    /// so frame logs share the success-only boundary with `frames_*` /
    /// `bytes_*` counters. `connection_id` and `direction` are the same values
    /// the matching [`Plugin::emit_ws_frame_delivery`] call receives, so a
    /// plugin can apply per-session or per-direction selection before doing
    /// any per-message work. Default: no observation.
    fn prepare_ws_frame_delivery(
        &self,
        _connection_id: u64,
        _direction: WebSocketFrameDirection,
        _message: &tokio_tungstenite::tungstenite::Message,
    ) -> Option<WsFrameDeliveryObservation> {
        None
    }

    /// Emit a previously prepared delivery observation after the destination
    /// sink accepted the frame. Must not mutate protocol state.
    fn emit_ws_frame_delivery(
        &self,
        _proxy_id: &str,
        _connection_id: u64,
        _direction: WebSocketFrameDirection,
        _observation: WsFrameDeliveryObservation,
    ) {
    }

    /// Returns `true` if this plugin needs per-chunk inspection of *streaming*
    /// (non-buffered) HTTP response bodies — e.g. windowed inspection of an SSE
    /// LLM completion. Zero overhead when `false` (default): the proxy's
    /// streaming pipeline skips the hook path entirely, and `PluginCache`
    /// precomputes an O(1) per-proxy flag from this so unrelated proxies never
    /// pay. Distinct from response-body buffering — a plugin that inspects a
    /// stream window-by-window does **not** buffer the whole body.
    fn requires_response_stream_hooks(&self) -> bool {
        false
    }

    /// Run this plugin's stream-termination hook after ordinary termination
    /// hooks, while preserving relative priority order within each group.
    ///
    /// Terminal observers that aggregate metadata from peer plugins use this
    /// to see the final request context before the transaction summary is
    /// cloned. This affects only the post-body terminal path, never request,
    /// response, or inspector ordering.
    fn defers_response_stream_termination_until_after_peers(&self) -> bool {
        false
    }

    /// Called once after the final response headers select a streaming body,
    /// before those headers are committed. Unlike
    /// [`Self::response_stream_inspector`], this notification also runs for
    /// direct H2/H3 transports that cannot attach a chunk inspector.
    fn on_response_stream_selected(
        &self,
        _ctx: &RequestContext,
        _response_status: u16,
        _content_type: Option<&str>,
    ) {
    }

    /// Create a stateful [`ResponseStreamInspector`] for a streaming (non-buffered)
    /// response body, or `None` to stream it through unchanged. Called once per
    /// eligible response for **every** plugin that opts in via
    /// [`Self::requires_response_stream_hooks`] (the proxy chains the returned
    /// inspectors, so multiple stream-inspecting plugins compose); the plugin
    /// decides applicability from `ctx`, the response `response_status`, and the
    /// `content_type` (e.g. only inspect a 2xx `text/event-stream`, matching how
    /// [`Self::on_response_body`] only inspects success responses).
    ///
    /// Returning an inspector is how a plugin generalizes the [`Self::on_ws_frame`]
    /// model to HTTP response streams: the proxy then drives the inspector
    /// chunk-by-chunk. The inspector **owns** its window/accumulator state, so it
    /// works both inside the async H3 loop and inside the detached task that
    /// drives the poll-based H1/H2 channel body (which cannot borrow `ctx`).
    fn response_stream_inspector(
        &self,
        _ctx: &RequestContext,
        _response_status: u16,
        _content_type: Option<&str>,
    ) -> Option<Box<dyn ResponseStreamInspector>> {
        None
    }

    /// Returns `true` if THIS request should prefer the reqwest streaming path
    /// over a native backend transport. Every streaming dispatch arm drives
    /// response inspectors, so this is an optimization (for example to avoid a
    /// transport-specific bridge), not the inspection correctness boundary.
    /// Evaluated from the finalized request context immediately before backend
    /// dispatch, so body-transform markers are visible. Zero overhead when no
    /// response-stream plugin is configured or this returns `false` (default).
    fn forces_reqwest_dispatch(&self, _ctx: &RequestContext) -> bool {
        false
    }

    /// Returns `true` if this plugin needs per-datagram UDP inspection.
    /// Zero overhead when `false` (default) — the datagram forwarding path skips plugins entirely.
    fn requires_udp_datagram_hooks(&self) -> bool {
        false
    }

    /// Returns `true` if this plugin needs the opening client bytes of a
    /// plain/passthrough TCP stream captured into
    /// `StreamConnectionContext.first_bytes` before `on_stream_connect` runs.
    /// These are obtained with a non-destructive peek, so the splice fast path
    /// is preserved. Zero overhead when `false` (default) for every plugin on the
    /// chain — the proxy skips the capture entirely. A mesh inbound route
    /// captures only for TLS ports, because a peek could stall a server-first
    /// protocol.
    fn requires_stream_first_bytes(&self) -> bool {
        false
    }

    /// Returns `true` if this plugin needs the opening *decrypted* application
    /// bytes of a TLS-terminating TCP frontend captured into
    /// `StreamConnectionContext.first_bytes` before `on_stream_connect` runs.
    ///
    /// Separate from [`Self::requires_stream_first_bytes`] because recovering
    /// decrypted bytes requires a *consuming* read that blocks until the client
    /// sends data and disables the kTLS-splice fast path. That cost is only
    /// worth paying when the bytes will actually be inspected (e.g. signature
    /// matching) — not for transport-shape guards (`tcp_require_tls`) that the
    /// completed TLS handshake already satisfies. Returning `true` here for a
    /// guard-only config would needlessly stall server-first protocols.
    fn requires_stream_first_bytes_decrypted(&self) -> bool {
        false
    }

    /// The smallest number of opening client bytes this plugin needs captured
    /// into [`StreamConnectionContext::first_bytes`] before it can classify a
    /// plain/passthrough TCP stream. A transport-shape guard that inspects the
    /// leading TLS record header, for example, needs the whole header present —
    /// not just the first byte the socket happens to deliver.
    ///
    /// The TCP proxy keeps peeking (non-destructively, so the splice fast path
    /// stays intact) until at least this many bytes are buffered or the
    /// handshake deadline expires, so a ClientHello split across TCP segments is
    /// not misread as a short non-TLS chunk and falsely rejected. `0` (default)
    /// means "the first readable chunk is enough" and preserves the single-peek
    /// behavior. When any plugin on the chain returns `true` from
    /// [`Self::requires_stream_first_bytes`], the proxy uses the largest value
    /// across all of them. That value is capped at 4096, and without a handshake
    /// timeout the proxy peeks only once, so `first_bytes` can be shorter.
    fn stream_first_bytes_min_len(&self) -> usize {
        0
    }

    /// Returns `true` if this plugin needs notification when a WebSocket
    /// session ends. Zero overhead when `false` (default) — the relay teardown
    /// path skips constructing the context and iterating plugins.
    ///
    /// Mirrors the opt-in pattern used by `requires_ws_frame_hooks()` and
    /// `requires_udp_datagram_hooks()` so most deployments pay no cost.
    fn requires_ws_disconnect_hooks(&self) -> bool {
        false
    }

    /// Called when a WebSocket session (H1 upgrade or H2 Extended CONNECT)
    /// terminates. Receives a summary of the session including directional
    /// failure classification and per-direction frame counts.
    ///
    /// Default no-op. Plugins wanting end-of-session observability should
    /// override this and set `requires_ws_disconnect_hooks()` to `true`.
    async fn on_ws_disconnect(&self, _ctx: &WsDisconnectContext) {}

    /// Returns `true` when this plugin decides on query parameters.
    ///
    /// Every frontend (HTTP/1.1, HTTP/2, and HTTP/3) materializes the same
    /// percent-decoded `ctx.query_params`, so a plugin does not need this to
    /// see decoded values (#6580). It is a planning hint: early route-total
    /// selection builds the canonical query view only when a step declares it.
    /// Security decisions on the query must still use
    /// `utils::query::canonical_query_for_policy`, not the lossy shared map.
    fn requires_decoded_query_params(&self) -> bool {
        false
    }

    /// Called for each UDP datagram in both directions (client→backend and backend→client).
    ///
    /// Only invoked when at least one plugin on the proxy opts in via
    /// `requires_udp_datagram_hooks()`. Return `UdpDatagramVerdict::Drop` to
    /// silently discard the datagram (standard UDP flood mitigation).
    /// Use `ctx.direction` to distinguish client→backend from backend→client.
    async fn on_udp_datagram(&self, _ctx: &UdpDatagramContext<'_>) -> UdpDatagramVerdict {
        UdpDatagramVerdict::Forward
    }

    /// Returns the JWKS URIs this plugin is actively using.
    ///
    /// Implemented by plugins such as `jwks_auth` and `oidc_relying_party` that
    /// retain shared JWKS stores. Used by the plugin cache to clean up stale
    /// entries (and their background refresh tasks) when plugins are removed.
    fn active_jwks_uris(&self) -> Vec<String> {
        Vec::new()
    }

    /// Returns refresh and bounded-staleness requirements for each actively
    /// referenced shared JWKS URI. The plugin cache reconciles duplicate
    /// consumers to the strictest pair of minima after every publication.
    fn active_jwks_refresh_requirements(
        &self,
    ) -> Vec<(String, utils::jwks_cache::JwksRefreshRequirement)> {
        Vec::new()
    }
}

/// Create a plugin instance from its name and configuration.
///
/// Uses a default `PluginHttpClient` for plugins that make outbound HTTP calls.
/// Prefer [`create_plugin_with_http_client`] in production to share the gateway's
/// pooled client across all plugins for connection reuse and keepalive.
///
/// Plugins that partition or attribute work by configured identity (notably
/// `request_deduplication`, `waf` anomaly scoring, and `request_mirror`
/// transaction records) should be constructed through
/// [`create_plugin_with_http_client_and_config_id`] with the stable plugin-config
/// resource id. Direct construction here uses a validation-only default
/// identity.
pub fn create_plugin(name: &str, config: &Value) -> Result<Option<Arc<dyn Plugin>>, String> {
    let compression_policy = crate::config::CompressionAdmissionPolicy::from_process_env()?;
    create_plugin_with_http_client(
        name,
        config,
        PluginHttpClient::default_with_backend_allow_ips(
            crate::config::BackendEgressPolicy::unrestricted(),
        )
        .with_compression_admission_policy(compression_policy),
    )
}

/// Create a plugin instance with a shared HTTP client for outbound calls.
///
/// Plugins that make network calls (http_logging, future OTel exporters, webhooks,
/// etc.) will use this shared client, which is configured with the gateway's
/// connection pool settings (keepalive, idle timeout, HTTP/2 multiplexing).
///
/// This ensures all plugin outbound traffic gets proper connection reuse instead
/// of opening a new TCP+TLS connection per call.
///
/// Returns:
/// - `Ok(Some(plugin))` — plugin created successfully
/// - `Ok(None)` — unknown plugin name
/// - `Err(msg)` — plugin config validation failed
///
/// For runtime construction of identity-partitioned plugins, prefer
/// [`create_plugin_with_http_client_and_config_id`].
pub fn create_plugin_with_http_client(
    name: &str,
    config: &Value,
    http_client: PluginHttpClient,
) -> Result<Option<Arc<dyn Plugin>>, String> {
    create_plugin_with_http_client_and_config_id(name, config, http_client, None)
}

/// Create a plugin instance with a shared HTTP client and optional stable
/// plugin-config resource id.
///
/// `plugin_config_id` is the configured plugin-config resource id (global /
/// proxy / proxy_group). Production `PluginCache` passes `Some(&pc.id)` so
/// Redis-backed `request_deduplication` instances partition logical keys by that
/// identity, `soap_ws_security` scopes its PasswordDigest nonce replay state to
/// it so reload generations inherit prior claims, `waf` instances isolate
/// anomaly-score accumulators / ownership metadata, and `api_chargeback_sink`
/// instances publish accepted-generation
/// status/metrics under that stable identity, `proxy_alerts` scopes its
/// `${incident_key}` receiver correlation key to it, while `request_mirror`
/// records attribute each shadow destination, and `request_size_limiting` names
/// the rejecting instance in its rejection metadata (a blank id is refused). Pass `None` for config-validation and
/// direct/test construction that does not need sibling isolation or attribution
/// (uses the plugin's standalone default id). Blank ids fail closed when
/// supplied.
pub fn create_plugin_with_http_client_and_config_id(
    name: &str,
    config: &Value,
    http_client: PluginHttpClient,
    plugin_config_id: Option<&str>,
) -> Result<Option<Arc<dyn Plugin>>, String> {
    crate::config::config_pattern::with_plugin_budget(name, || {
        construct_plugin(name, config, http_client, plugin_config_id)
    })
}

/// The constructor table behind [`create_plugin_with_http_client_and_config_id`],
/// which opens the budget for the patterns a constructor compiles.
fn construct_plugin(
    name: &str,
    config: &Value,
    http_client: PluginHttpClient,
    plugin_config_id: Option<&str>,
) -> Result<Option<Arc<dyn Plugin>>, String> {
    // Fail CLOSED before constructing plugins with literal endpoints. LDAP uses
    // a dedicated fresh, policy-screened dial resolver; kafka_logging and
    // ws_logging dial through their own clients. JWKS uses the shared client but
    // must still reject denied literals at config admission rather than
    // installing a permanently keyless provider.
    // The production `PluginCache` is built with the real-policy client
    // (`proxy/mod.rs` → `PluginHttpClient::new` → `with_http_client`), this also
    // makes a database-mode legacy row pointing at e.g. `169.254.169.254` exclude
    // the plugin instead of letting its background loop reach the metadata service.
    // LDAP repeats this screen at every dial; config admission remains useful for
    // rejecting an invalid literal before the plugin can enter the runtime cache.
    screen_direct_client_endpoint_egress(name, config, http_client.backend_allow_ips())?;
    // Rate limiters partition their default Redis key space by this id so two
    // independent policies of one plugin type in a namespace never share
    // counters (GHSA-gr3x-g777-hm78). Validation/direct construction has no
    // resource id and uses the standalone placeholder.
    let rate_limit_config_id =
        plugin_config_id.unwrap_or(utils::rate_limit::STANDALONE_RATE_LIMIT_CONFIG_ID);
    match name {
        "stdout_logging" => Ok(Some(Arc::new(stdout_logging::StdoutLogging::new(config)?))),
        "transaction_log_schema" => Ok(Some(Arc::new(
            transaction_log_schema::TransactionLogSchema::new(config)?,
        ))),
        "statsd_logging" => Ok(Some(Arc::new(statsd_logging::StatsdLogging::new(
            config,
            http_client.clone(),
        )?))),
        "http_logging" => Ok(Some(Arc::new(http_logging::HttpLogging::new(
            config,
            http_client.clone(),
        )?))),
        "tcp_logging" => Ok(Some(Arc::new(tcp_logging::TcpLogging::new(
            config,
            http_client,
        )?))),
        "ws_logging" => Ok(Some(Arc::new(ws_logging::WsLogging::new(
            config,
            http_client,
        )?))),
        "loki_logging" => Ok(Some(Arc::new(loki_logging::LokiLogging::new(
            config,
            http_client,
        )?))),
        "udp_logging" => Ok(Some(Arc::new(udp_logging::UdpLogging::new(
            config,
            http_client,
        )?))),
        "kafka_logging" => Ok(Some(Arc::new(kafka_logging::KafkaLogging::new(
            config,
            &http_client,
        )?))),
        "transaction_debugger" => Ok(Some(Arc::new(
            transaction_debugger::TransactionDebugger::new(config)?,
        ))),
        // The stable plugin-config id is the DPoP replay protection domain: it
        // is what lets a reload generation inherit the previous generation's
        // proof markers instead of starting from an empty store, and what keys
        // a shared (Redis) replay keyspace to one policy.
        "jwks_auth" => Ok(Some(Arc::new(jwks_auth::JwksAuth::new_with_config_id(
            config,
            http_client.clone(),
            plugin_config_id,
        )?))),
        "oauth2_introspection" => Ok(Some(Arc::new(
            oauth2_introspection::Oauth2Introspection::new(config, http_client.clone())?,
        ))),
        "oidc_relying_party" => Ok(Some(Arc::new(oidc_relying_party::OidcRelyingParty::new(
            config,
            http_client.clone(),
        )?))),
        "jwt_auth" => Ok(Some(Arc::new(jwt_auth::JwtAuth::new(config)?))),
        "key_auth" => Ok(Some(Arc::new(key_auth::KeyAuth::new(config)?))),
        "basic_auth" => Ok(Some(Arc::new(basic_auth::BasicAuth::new(config)?))),
        // The stable plugin-config id owns the rejected-credential cache and the
        // per-username failure backoff, so a compatible reload inherits them.
        "ldap_auth" => Ok(Some(Arc::new(ldap_auth::LdapAuth::new_with_config_id(
            config,
            http_client,
            plugin_config_id,
        )?))),
        // Same reasoning as `jwks_auth`: the stable plugin-config id is the
        // `ferrum-hmac-v2` nonce protection domain.
        "hmac_auth" => Ok(Some(Arc::new(
            hmac_auth::HmacAuth::new_with_http_client_and_config_id(
                config,
                http_client.clone(),
                plugin_config_id,
            )?,
        ))),
        "mtls_auth" => Ok(Some(Arc::new(mtls_auth::MtlsAuth::new(config)?))),
        "spiffe_identity" => Ok(Some(Arc::new(mesh::spiffe_identity::SpiffeIdentity::new(
            config,
        )?))),
        "compression" => {
            let gzip_enabled = http_client.compression_gzip_enabled();
            let brotli_enabled = http_client.compression_brotli_enabled();
            let max_request_body_size_bytes = http_client.max_request_body_size_bytes();
            let plugin = compression::CompressionPlugin::new_with_algorithm_support_and_body_limit(
                config,
                gzip_enabled,
                brotli_enabled,
                max_request_body_size_bytes,
            )?;
            // Serving clients carry the process response limit; validation-only
            // clients do not, and stay silent rather than warning about a
            // limit they never resolved.
            if let Some(max_response_body_size_bytes) = http_client.max_response_body_size_bytes() {
                compression::warn_if_response_limit_gates_compression(max_response_body_size_bytes);
            }
            Ok(Some(Arc::new(plugin)))
        }
        "cors" => Ok(Some(Arc::new(cors::CorsPlugin::new(config)?))),
        "security_headers" => Ok(Some(Arc::new(security_headers::SecurityHeaders::new(
            config,
        )?))),
        "access_control" => Ok(Some(Arc::new(access_control::AccessControl::new(config)?))),
        "tcp_connection_throttle" => Ok(Some(Arc::new(
            tcp_connection_throttle::TcpConnectionThrottle::new_with_pool_shard_amount(
                config,
                http_client.pool_shard_amount(),
            )?,
        ))),
        "adaptive_concurrency" => Ok(Some(Arc::new(
            adaptive_concurrency::AdaptiveConcurrency::new(config, http_client.clone())?,
        ))),
        "mesh_authz" => Ok(Some(Arc::new(
            mesh::authz::MeshAuthz::new_with_http_client(config, Some(http_client.clone()))?,
        ))),
        "opa" => Ok(Some(Arc::new(opa::Opa::new(config, http_client.clone())?))),
        "mesh_outbound_registry" => Ok(Some(Arc::new(
            mesh::outbound_registry::OutboundRegistry::new(config)?,
        ))),
        "ip_restriction" => Ok(Some(Arc::new(ip_restriction::IpRestriction::new(config)?))),
        "geo_restriction" => Ok(Some(Arc::new(geo_restriction::GeoRestriction::new(
            config,
        )?))),
        "bot_detection" => Ok(Some(Arc::new(bot_detection::BotDetection::new(config)?))),
        "correlation_id" => {
            let plugin = match http_client.real_ip_header() {
                Some(real_ip_header) => correlation_id::CorrelationId::new_with_real_ip_header(
                    config,
                    Some(real_ip_header),
                )?,
                None => correlation_id::CorrelationId::new(config)?,
            };
            Ok(Some(Arc::new(plugin)))
        }
        "request_transformer" => Ok(Some(Arc::new(
            request_transformer::RequestTransformer::new(config)?,
        ))),
        "mesh_route_dispatch" => Ok(Some(Arc::new(mesh_route_dispatch::MeshRouteDispatch::new(
            config,
        )?))),
        "response_transformer" => Ok(Some(Arc::new(
            response_transformer::ResponseTransformer::new(config)?,
        ))),
        "sse" => Ok(Some(Arc::new(sse::SsePlugin::new(config)?))),
        "graphql" => {
            let plugin = graphql::GraphqlPlugin::new_with_config_id(
                config,
                http_client.clone(),
                rate_limit_config_id,
            )?;
            Ok(Some(Arc::new(plugin)))
        }
        "grpc_method_router" => {
            let plugin = grpc_method_router::GrpcMethodRouter::new_with_config_id(
                config,
                http_client.clone(),
                rate_limit_config_id,
            )?;
            Ok(Some(Arc::new(plugin)))
        }
        "grpc_deadline" => Ok(Some(Arc::new(grpc_deadline::GrpcDeadline::new(config)?))),
        "grpc_web" => Ok(Some(Arc::new(grpc_web::GrpcWebPlugin::new(config)?))),
        "rate_limiting" => {
            let plugin = rate_limiting::RateLimiting::new_with_config_id(
                config,
                http_client.clone(),
                rate_limit_config_id,
            )?;
            Ok(Some(Arc::new(plugin)))
        }
        "request_mirror" => Ok(Some(Arc::new(
            request_mirror::RequestMirror::new_with_config_id(
                config,
                http_client.clone(),
                plugin_config_id,
            )?,
        ))),
        "load_testing" => Ok(Some(Arc::new(load_testing::LoadTesting::new(
            config,
            http_client.clone(),
        )?))),
        "request_deduplication" => {
            let plugin = match plugin_config_id {
                Some(config_id) => {
                    request_deduplication::RequestDeduplication::new_with_instance_id(
                        config,
                        http_client.clone(),
                        config_id,
                    )?
                }
                None => {
                    request_deduplication::RequestDeduplication::new(config, http_client.clone())?
                }
            };
            Ok(Some(Arc::new(plugin)))
        }
        "request_size_limiting" => Ok(Some(Arc::new(
            request_size_limiting::RequestSizeLimiting::new_with_config_id(
                config,
                plugin_config_id,
            )?,
        ))),
        "waf" => Ok(Some(Arc::new(waf::Waf::new_with_config_id(
            config,
            plugin_config_id,
        )?))),
        "response_size_limiting" => Ok(Some(Arc::new(
            response_size_limiting::ResponseSizeLimiting::new(config)?,
        ))),
        "body_validator" => Ok(Some(Arc::new(body_validator::BodyValidator::new(config)?))),
        "openapi_validator" => Ok(Some(Arc::new(openapi_validator::OpenapiValidator::new(
            config,
        )?))),
        // The stable plugin-config id is the PasswordDigest replay scope: it is
        // what lets a reload generation inherit the previous generation's nonce
        // claims instead of starting from an empty cache, and what keys a
        // shared (Redis) replay keyspace to one policy.
        "soap_ws_security" => Ok(Some(Arc::new(
            soap_ws_security::SoapWsSecurity::new_with_http_client_and_config_id(
                config,
                http_client.clone(),
                plugin_config_id,
            )?,
        ))),
        "request_termination" => Ok(Some(Arc::new(
            request_termination::RequestTermination::new(config)?,
        ))),
        "response_caching" => Ok(Some(Arc::new(
            response_caching::ResponseCaching::new_with_pool_shard_amount(
                config,
                http_client.pool_shard_amount(),
            )?,
        ))),
        "fault_injection" => Ok(Some(Arc::new(fault_injection::FaultInjectionPlugin::new(
            config,
        )?))),
        "response_mock" => Ok(Some(Arc::new(response_mock::ResponseMock::new(config)?))),
        "serverless_function" => Ok(Some(Arc::new(
            serverless_function::ServerlessFunction::new(config, http_client)?,
        ))),
        "prometheus_metrics" => Ok(Some(Arc::new(prometheus_metrics::PrometheusMetrics::new(
            config,
            http_client.namespace(),
        )?))),
        // The stable plugin-config id scopes `${incident_key}`, so two
        // instances that reuse a rule name on one proxy never share a
        // receiver incident.
        "proxy_alerts" => Ok(Some(Arc::new(
            proxy_alerts::ProxyAlerts::new_with_config_id(
                config,
                http_client.clone(),
                plugin_config_id,
            )?,
        ))),
        "api_chargeback" => Ok(Some(Arc::new(
            api_chargeback::ApiChargeback::new_with_shard_amount(
                config,
                http_client.namespace(),
                http_client.pool_shard_amount(),
            )?,
        ))),
        "api_chargeback_sink" => Ok(Some(Arc::new(
            api_chargeback_sink::ApiChargebackSink::new_with_config_id(
                config,
                http_client.clone(),
                http_client.namespace(),
                plugin_config_id,
            )?,
        ))),
        "otel_tracing" => Ok(Some(Arc::new(
            otel_tracing::OtelTracing::new_with_http_client(config, http_client)?,
        ))),
        "ai_token_metrics" => Ok(Some(Arc::new(ai_token_metrics::AiTokenMetrics::new(
            config,
        )?))),
        "ai_request_guard" => Ok(Some(Arc::new(ai_request_guard::AiRequestGuard::new(
            config,
        )?))),
        "ai_rate_limiter" => {
            let plugin = ai_rate_limiter::AiRateLimiter::new_with_config_id(
                config,
                http_client.clone(),
                rate_limit_config_id,
            )?;
            Ok(Some(Arc::new(plugin)))
        }
        "ai_prompt_shield" => Ok(Some(Arc::new(ai_prompt_shield::AiPromptShield::new(
            config,
        )?))),
        "ai_prompt_compressor" => Ok(Some(Arc::new(
            ai_prompt_compressor::AiPromptCompressor::new(config)?,
        ))),
        "ai_semantic_firewall" => Ok(Some(Arc::new(
            ai_semantic_firewall::AiSemanticFirewall::new(config, http_client.clone())?,
        ))),
        "ai_semantic_cache" => Ok(Some(Arc::new(ai_semantic_cache::AiSemanticCache::new(
            config,
            http_client.clone(),
        )?))),
        "ai_response_guard" => Ok(Some(Arc::new(ai_response_guard::AiResponseGuard::new(
            config,
        )?))),
        "ai_stream_router" => Ok(Some(Arc::new(ai_stream_router::AiStreamRouter::new(
            config,
            http_client.clone(),
        )?))),
        "ai_federation" => Ok(Some(Arc::new(ai_federation::AiFederation::new(
            config,
            http_client.clone(),
        )?))),
        "ai_tool_governor" => Ok(Some(Arc::new(ai_tool_governor::AiToolGovernor::new(
            config,
            http_client.clone(),
        )?))),
        "ai_transcript_audit" => Ok(Some(Arc::new(ai_transcript_audit::AiTranscriptAudit::new(
            config,
            http_client.clone(),
        )?))),
        "mcp_gateway" => Ok(Some(Arc::new(mcp_gateway::McpGateway::new(
            config,
            http_client.clone(),
        )?))),
        "a2a_gateway" => Ok(Some(Arc::new(a2a_gateway::A2aGateway::new(config)?))),
        "ws_message_size_limiting" => Ok(Some(Arc::new(
            ws_message_size_limiting::WsMessageSizeLimiting::new(config)?,
        ))),
        // The stable plugin-config id is stamped on every record as
        // `plugin_id`, so two effective instances on one proxy stay
        // distinguishable in `ws_frame_log` output.
        "ws_frame_logging" => Ok(Some(Arc::new(
            ws_frame_logging::WsFrameLogging::new_with_config_id(config, plugin_config_id)?,
        ))),
        "ws_rate_limiting" => {
            let plugin = ws_rate_limiting::WsRateLimiting::new_with_config_id(
                config,
                http_client.clone(),
                rate_limit_config_id,
            )?;
            Ok(Some(Arc::new(plugin)))
        }
        "udp_rate_limiting" => {
            let plugin = udp_rate_limiting::UdpRateLimiting::new_with_config_id(
                config,
                http_client.clone(),
                rate_limit_config_id,
            )?;
            Ok(Some(Arc::new(plugin)))
        }
        "spec_expose" => Ok(Some(Arc::new(spec_expose::SpecExpose::new(
            config,
            http_client,
        )?))),
        "workload_metrics" => Ok(Some(Arc::new(
            mesh::workload_metrics::WorkloadMetrics::new_with_http_client(config, http_client)?,
        ))),
        // GAP-SC3 / GAP-3D: `__mesh_bpf_metrics` is auto-injected on
        // `NodeWaypoint` topology. When the gateway is mesh-mode +
        // node-waypoint, `ProxyState::new` attaches the shared
        // `Arc<BpfMetricsState>` to the `PluginHttpClient`, and the
        // SOCK_OPS ringbuf consumer updates the same Arc. When the slot
        // is empty (every other mode/topology, or a dev build that
        // doesn't run the kernel program), fall back to a fresh
        // unattached state — the plugin still emits a stable Prometheus
        // surface populated by zeros.
        "__mesh_bpf_metrics" => {
            let plugin = match http_client.bpf_metrics_state() {
                Some(state) => mesh::bpf_metrics::MeshBpfMetrics::with_state(config, state)?,
                None => mesh::bpf_metrics::MeshBpfMetrics::new(config)?,
            };
            Ok(Some(Arc::new(plugin)))
        }
        _ => {
            // Reserve retired security-plugin aliases before the custom plugin
            // registry: a custom plugin sharing a retired name (e.g.
            // `semantic_ai_firewall`) must not silently instantiate and bypass
            // the fail-closed handling, which only fires on `Ok(None)` in
            // `plugin_cache::try_create_plugin`. Returning `Ok(None)` here routes
            // the retired name to that fatal fail-closed path regardless of any
            // custom plugin registered under the same name.
            if removed_plugin_registration(name).is_some() {
                return Ok(None);
            }
            // Fall through to custom plugins registry
            let result = crate::custom_plugins::create_custom_plugin(name, config, http_client)?;
            if result.is_none() {
                tracing::warn!(
                    "{}",
                    crate::startup::sanitize_startup_cause(
                        format!("Unknown plugin: {name:?}"),
                        &[]
                    )
                );
            }
            Ok(result)
        }
    }
}

/// Validate a plugin configuration by attempting to instantiate the plugin,
/// with a default-open egress policy.
///
/// Most plugin instances are created and immediately dropped. Plugins with
/// persistent constructor side effects use a dedicated shape-only validation
/// path instead.
///
/// Production config-load paths (file/db/admin/spec) use
/// [`validate_plugin_config_with_policy`] so a plugin's literal-IP endpoints
/// are screened against the configured backend egress policy. This bare
/// variant remains a `pub` entrypoint for external test crates that only need
/// shape validation of endpoint-less plugins (e.g. `cors`,
/// `transaction_log_schema`).
///
/// Returns `Ok(())` if the config is valid, `Err(msg)` if validation fails.
pub fn validate_plugin_config(name: &str, config: &Value) -> Result<(), String> {
    let compression_policy = crate::config::CompressionAdmissionPolicy::from_process_env()?;
    validate_plugin_config_with_http_client(
        name,
        config,
        PluginHttpClient::default_with_backend_allow_ips(
            crate::config::BackendEgressPolicy::unrestricted(),
        )
        .with_compression_admission_policy(compression_policy),
    )
}

/// Validate a plugin configuration with a caller-supplied HTTP policy without
/// retaining runtime workers. OIDC discovery/JWKS construction is explicitly
/// shape-only here so admin validation and config admission cannot leak retry
/// tasks that outlive the temporary instance.
pub(crate) fn validate_plugin_config_with_http_client(
    name: &str,
    config: &Value,
    http_client: PluginHttpClient,
) -> Result<(), String> {
    crate::config::config_pattern::with_plugin_budget(name, || {
        validate_plugin_shape(name, config, http_client)
    })
}

/// The validator table behind [`validate_plugin_config_with_http_client`],
/// which opens the budget for the patterns a validator compiles.
fn validate_plugin_shape(
    name: &str,
    config: &Value,
    http_client: PluginHttpClient,
) -> Result<(), String> {
    if name == "geo_restriction" {
        return geo_restriction::GeoRestriction::validate_config(config);
    }
    if name == "body_validator" {
        // Shape-only: CP/admin admission must not require descriptor files
        // installed on data-plane nodes. Mode-aware dependency validation and
        // runtime construction handle the local FileDescriptorSet.
        return body_validator::BodyValidator::validate_config(config);
    }
    if name == "ai_response_guard" {
        // Shape-only: CP/admin admission must not require gRPC descriptor
        // files installed on data-plane nodes. Mode-aware dependency
        // validation and runtime construction handle the FileDescriptorSet.
        return ai_response_guard::AiResponseGuard::validate_config(config);
    }
    if name == "ai_transcript_audit" {
        // Shape-only: CP/admin admission must not require gRPC descriptor
        // files installed on data-plane nodes. Mode-aware dependency
        // validation and runtime construction handle the FileDescriptorSet.
        return ai_transcript_audit::AiTranscriptAudit::validate_config(config, http_client);
    }
    if name == "udp_logging" {
        // Shape-only: shared Admin / CP validation must not open node-local
        // DTLS paths. Mode-aware dependency validation and construction do.
        return udp_logging::UdpLogging::validate_config(config, http_client);
    }
    if name == "oidc_relying_party" {
        screen_direct_client_endpoint_egress(name, config, http_client.backend_allow_ips())?;
        return oidc_relying_party::OidcRelyingParty::validate_config(config, http_client);
    }
    if name == "transaction_log_schema" {
        // Shape-only: shared Admin / CP validation must not stage schemas in the
        // process-wide reload map. Graph validation and cache reloads construct
        // explicitly inside an open reload bracket.
        return transaction_log_schema::TransactionLogSchema::validate_config(config);
    }
    if name == "api_chargeback" {
        // Shape-only: construction resolves the process-global `/charges`
        // registry, and the validation client's auto shard count must never
        // be the one that sizes it. Every config check still runs here; an
        // accepted generation constructs with the node's configured shard
        // count (issue #7109).
        return api_chargeback::ApiChargeback::validate_config(config);
    }
    if name == "serverless_function" {
        // Shape-only: CP/admin admission must not require the AWS / Azure / GCP
        // credentials that intentionally resolve only from a data plane's
        // environment or external secret backend. Every supplied field is still
        // validated here; runtime cache construction on the serving node
        // resolves and validates the credentials fail closed (issue #5179).
        return serverless_function::ServerlessFunction::validate_config(config, http_client);
    }
    match create_plugin_with_http_client(name, config, http_client)? {
        Some(_) => Ok(()),
        None => Err(format!("Unknown plugin name {:?}", name)),
    }
}

/// Like [`validate_plugin_config`] but screens any literal-IP plugin endpoint
/// (AI provider, log sink, webhook) against the configured backend egress
/// policy, so file/db config-load validation rejects e.g.
/// `http://169.254.169.254/...` the same way runtime plugin construction does
/// — instead of accepting (and a CP distributing) a config a data plane later
/// rejects.
pub fn validate_plugin_config_with_policy(
    name: &str,
    config: &Value,
    backend_allow_ips: &crate::config::BackendEgressPolicy,
) -> Result<(), String> {
    let http_client = plugin_config_validation_http_client(backend_allow_ips)?;
    validate_plugin_config_with_policy_and_client(name, config, backend_allow_ips, http_client)
}

/// The validation client [`validate_plugin_config_with_policy`] builds: the
/// egress-screened default pool client carrying the resolved real-IP header
/// and the process compression admission policy.
///
/// Construction loads platform trust roots and wires a resolver for two
/// `reqwest` clients, so it costs milliseconds. Sweeps that screen every
/// enabled plugin config in a namespace (database full loads, file loads, CP
/// admission) must build it ONCE per sweep and pass it to
/// [`validate_plugin_config_with_policy_and_client`]: at 60k plugin configs the
/// per-config shape made a full reload cost ~20 ms per proxy — ten minutes at
/// 30k proxies — which is longer than the poll loop needs to accumulate another
/// saturated change batch, so the fallback never converged (issue #4116).
pub(crate) fn plugin_config_validation_http_client(
    backend_allow_ips: &crate::config::BackendEgressPolicy,
) -> Result<PluginHttpClient, String> {
    let compression_policy = crate::config::CompressionAdmissionPolicy::from_process_env()?;
    Ok(
        PluginHttpClient::default_with_backend_allow_ips(backend_allow_ips.clone())
            .with_real_ip_header(crate::config::env_config::resolve_real_ip_header())
            .with_compression_admission_policy(compression_policy),
    )
}

/// [`validate_plugin_config_with_policy`] over a caller-built validation
/// client (see [`plugin_config_validation_http_client`]). Shape/construction
/// validation and the policy-only egress screen are applied in the same order
/// as the single-config entry point, so the two cannot drift.
pub(crate) fn validate_plugin_config_with_policy_and_client(
    name: &str,
    config: &Value,
    backend_allow_ips: &crate::config::BackendEgressPolicy,
    http_client: PluginHttpClient,
) -> Result<(), String> {
    validate_plugin_config_with_http_client(name, config, http_client)?;
    validate_plugin_config_policy_only(name, config, backend_allow_ips)
}

/// Apply admission-policy checks that live outside plugin construction.
///
/// Prospective named-schema validation constructs `schema_ref` consumers while
/// an isolated schema registry is staged. Callers therefore skip a second full
/// construction after that bracket is aborted, but must still apply these
/// policy-only checks so an unrelated plugin cannot add an ignored
/// `schema_ref` key to bypass egress admission.
pub(crate) fn validate_plugin_config_policy_only(
    name: &str,
    config: &Value,
    backend_allow_ips: &crate::config::BackendEgressPolicy,
) -> Result<(), String> {
    // The HTTP-endpoint screen above does not cover a plugin's own
    // literal-IP backend fields that aren't dialed through the shared
    // client (mesh_route_dispatch route destinations).
    if name == "mesh_route_dispatch"
        && let Err(errs) = screen_mesh_route_dispatch_egress(config, backend_allow_ips)
    {
        return Err(errs.join("; "));
    }
    // Redis-backed plugins (rate_limit / request_deduplication /
    // ai_semantic_cache / soap_ws_security with sync_mode=redis) build their
    // client from `redis_url` WITHOUT the egress policy, and the client skips
    // literals / falls back to the hostname on a DNS denial — so a denied
    // literal endpoint must be rejected here at config-load.
    screen_redis_endpoint_egress(config, backend_allow_ips)?;
    // NOTE: ldap_auth / kafka_logging / ws_logging literal endpoints are
    // screened *inside* `create_plugin_with_http_client` above (before a dial),
    // so no explicit `screen_direct_client_endpoint_egress` call is needed
    // here. LDAP additionally repeats the policy check at dial time.
    Ok(())
}

/// Screen a Redis-backed plugin's `redis_url` literal-IP host against the egress
/// policy at config-load. Redis-backed plugins (`rate_limit`,
/// `request_deduplication`, `ai_semantic_cache`, `soap_ws_security` with
/// `sync_mode=redis`) build their client from `redis_url` WITHOUT the policy,
/// and the client skips IP literals / falls back to the hostname on a DNS
/// denial — so a denied literal endpoint (`redis://169.254.169.254:6379`)
/// would otherwise be dialed. No-op
/// when there is no `redis_url`, it's a hostname (screened at resolve), or it
/// doesn't parse (shape errors are surfaced by the constructor).
pub(crate) fn screen_redis_endpoint_egress(
    config: &Value,
    backend_allow_ips: &crate::config::BackendEgressPolicy,
) -> Result<(), String> {
    let Some(redis_url) = config.get("redis_url").and_then(|v| v.as_str()) else {
        return Ok(());
    };
    let Ok(parsed) = url::Url::parse(redis_url) else {
        return Ok(());
    };
    if let Some(host) = parsed.host_str() {
        let bare = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        if let Ok(ip) = bare.parse::<std::net::IpAddr>()
            && let Some(reason) = backend_allow_ips.deny_reason(&ip)
        {
            return Err(format!(
                "redis_url IP {ip} denied by backend egress policy: {reason}"
            ));
        }
    }
    Ok(())
}

/// Screen literal-IP endpoints that require config-admission enforcement.
/// `jwks_auth` retains the shared client's runtime DNS/IP backstop, and
/// `ldap_auth` (`ldap_url`) has a dedicated dial-time resolver/backstop.
/// `kafka_logging` (`broker_list`, via librdkafka) and `ws_logging` dial outside
/// the shared resolver. A denied literal endpoint must still be rejected at
/// config-load so file/admin/DB/CP-DP admission is consistent with runtime.
///
/// LDAP and `ws_logging` hostnames are freshly resolved and screened
/// immediately before every connection/reconnection, and only screened
/// addresses are dialed. `kafka_logging` cannot reach that bar with the pinned
/// librdkafka client and is therefore refused under any policy that can deny
/// an address unless the node operator attests every bootstrap broker in
/// `FERRUM_KAFKA_ALLOWED_BROKERS` (see
/// `kafka_logging::screen_kafka_broker_list_egress`).
/// JWKS hostname resolution keeps the shared client's runtime policy backstop.
pub(crate) fn screen_direct_client_endpoint_egress(
    name: &str,
    config: &Value,
    backend_allow_ips: &crate::config::BackendEgressPolicy,
) -> Result<(), String> {
    match name {
        // JWKS endpoints use the shared client (which keeps a runtime DNS/IP
        // backstop), but literal denials must fail config admission before a
        // provider can become permanently keyless and reject all tokens.
        "jwks_auth" => {
            if let Some(providers) = config.get("providers").and_then(Value::as_array) {
                for (provider_idx, provider) in providers.iter().enumerate() {
                    let Some(provider) = provider.as_object() else {
                        continue;
                    };
                    for field in ["jwks_uri", "discovery_url"] {
                        if let Some(url) = provider.get(field).and_then(Value::as_str)
                            && let Ok(parsed) = url::Url::parse(url.trim())
                            && let Some(host) = parsed.host_str()
                            && let Some(ip) = crate::config::types::egress_literal_ip(host)
                            && let Some(reason) = backend_allow_ips.deny_reason(&ip)
                        {
                            return Err(format!(
                                "providers[{provider_idx}].{field} IP {ip} denied by backend egress policy: {reason}"
                            ));
                        }
                    }
                }
            }
        }
        // ldap_url is a single ldap:// / ldaps:// URL; failover_ldap_urls
        // lists further endpoints dialed the same way.
        "ldap_auth" => {
            if let Some(url) = config.get("ldap_url").and_then(|v| v.as_str())
                && let Ok(parsed) = url::Url::parse(url.trim())
                && let Some(host) = parsed.host_str()
                && let Some(ip) = crate::config::types::egress_literal_ip(host)
                && let Some(reason) = backend_allow_ips.deny_reason(&ip)
            {
                return Err(format!(
                    "ldap_url IP {ip} denied by backend egress policy: {reason}"
                ));
            }
            if let Some(urls) = config.get("failover_ldap_urls").and_then(Value::as_array) {
                for (index, url) in urls.iter().enumerate() {
                    if let Some(url) = url.as_str()
                        && let Ok(parsed) = url::Url::parse(url.trim())
                        && let Some(host) = parsed.host_str()
                        && let Some(ip) = crate::config::types::egress_literal_ip(host)
                        && let Some(reason) = backend_allow_ips.deny_reason(&ip)
                    {
                        return Err(format!(
                            "failover_ldap_urls[{index}] IP {ip} denied by backend egress policy: {reason}"
                        ));
                    }
                }
            }
        }
        // broker_list is parsed with the pinned librdkafka grammar
        // (`[proto://]host[:port]`, comma separated) so protocol-prefixed
        // literals are screened too, and kafka_logging is refused when the
        // policy can deny addresses librdkafka would dial without Ferrum ever
        // seeing them (bootstrap hostname resolution, metadata-advertised
        // brokers), unless FERRUM_KAFKA_ALLOWED_BROKERS attests every bootstrap
        // broker. See `kafka_logging::screen_kafka_broker_list_egress`.
        "kafka_logging" => {
            kafka_logging::screen_kafka_broker_list_egress(config, backend_allow_ips)?;
        }
        // endpoint_url is a single ws:// / wss:// URL; ws_logging dials it via
        // tokio_tungstenite outside the shared client + DnsCache.
        "ws_logging" => {
            if let Some(url) = config.get("endpoint_url").and_then(|v| v.as_str())
                && let Ok(parsed) = url::Url::parse(url.trim())
                && let Some(host) = parsed.host_str()
                && let Some(ip) = crate::config::types::egress_literal_ip(host)
                && let Some(reason) = backend_allow_ips.deny_reason(&ip)
            {
                return Err(format!(
                    "endpoint_url IP {ip} denied by backend egress policy: {reason}"
                ));
            }
        }
        _ => {}
    }
    Ok(())
}

/// Screen a `mesh_route_dispatch` plugin's per-rule `destination.backend_host`
/// literal IPs against the backend egress policy. A route override can point a
/// matched request at an arbitrary backend, so a denied address (e.g.
/// `169.254.169.254`) must be rejected at config-admission time — not only in
/// whole-config validation but on direct/batch admin plugin writes too.
/// Returns prefix-free messages; no-op for configs that don't parse as
/// mesh_route_dispatch (shape errors are surfaced by the constructor).
pub fn screen_mesh_route_dispatch_egress(
    config: &Value,
    backend_allow_ips: &crate::config::BackendEgressPolicy,
) -> Result<(), Vec<String>> {
    let Ok(dispatch_config) =
        crate::plugins::mesh_route_dispatch::MeshRouteDispatchConfig::from_value_normalized(config)
    else {
        return Ok(());
    };
    let mut errors = Vec::new();
    for (rule_idx, rule) in dispatch_config.rules.iter().enumerate() {
        if let Some(host) = rule.destination.backend_host.as_deref()
            && let Some(ip) = crate::config::types::egress_literal_ip(host)
            && let Some(reason) = backend_allow_ips.deny_reason(&ip)
        {
            errors.push(format!(
                "mesh_route_dispatch.rules[{rule_idx}].destination.backend_host IP {ip} denied by backend egress policy: {reason}"
            ));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Removed built-in plugins that were historically security-sensitive.
///
/// These names are intentionally fail-closed during config load so upgrades
/// cannot silently drop authentication/authorization protections.
///
/// Deliberately kept (issue #7113): this is not a legacy shim. The list is a
/// published contract surface: the ferrum-contracts `plugin-catalog`
/// carries it as `removed_plugins`, promising that Edge refuses a config
/// naming one of them. It also reserves the names `oauth2_auth` and
/// `semantic_ai_firewall`, so a custom plugin cannot register under a retired
/// security plugin's name (see the reservation in
/// `create_plugin_with_http_client_and_config_id`). Removing or renaming an
/// entry needs a coordinated ferrum-contracts release.
pub const REMOVED_PLUGIN_REGISTRATIONS: &[PluginRegistration] = &[
    builtin_plugin("oauth2_auth", PluginFailurePolicy::FailClosed),
    builtin_plugin("semantic_ai_firewall", PluginFailurePolicy::FailClosed),
];

/// Built-in plugin factory registrations, excluding build-time custom plugins.
pub const BUILTIN_PLUGIN_REGISTRATIONS: &[PluginRegistration] = &[
    builtin_plugin(
        "transaction_log_schema",
        PluginFailurePolicy::KeepLastKnownGood,
    ),
    // Log sinks share one contract (issue #7144): an access log is an audit
    // trail, so a reload that cannot construct any log sink keeps the previous
    // generation instead of publishing one that silently stops logging. Every
    // log sink (`stdout`, `http`, `tcp`, `udp`, `kafka`, `loki`, `statsd`,
    // `ws`, `ws_frame`) is `KeepLastKnownGood`.
    builtin_plugin("stdout_logging", PluginFailurePolicy::KeepLastKnownGood),
    builtin_plugin("http_logging", PluginFailurePolicy::KeepLastKnownGood),
    builtin_plugin("tcp_logging", PluginFailurePolicy::KeepLastKnownGood),
    builtin_plugin("kafka_logging", PluginFailurePolicy::KeepLastKnownGood),
    builtin_plugin("ws_logging", PluginFailurePolicy::KeepLastKnownGood),
    builtin_plugin(
        "transaction_debugger",
        PluginFailurePolicy::OptionalFailOpen,
    ),
    builtin_plugin("jwks_auth", PluginFailurePolicy::FailClosed),
    builtin_plugin("oauth2_introspection", PluginFailurePolicy::FailClosed),
    builtin_plugin("oidc_relying_party", PluginFailurePolicy::FailClosed),
    builtin_plugin("jwt_auth", PluginFailurePolicy::FailClosed),
    builtin_plugin("key_auth", PluginFailurePolicy::FailClosed),
    builtin_plugin("basic_auth", PluginFailurePolicy::FailClosed),
    builtin_plugin("ldap_auth", PluginFailurePolicy::FailClosed),
    builtin_plugin("hmac_auth", PluginFailurePolicy::FailClosed),
    builtin_plugin("mtls_auth", PluginFailurePolicy::FailClosed),
    builtin_plugin("spiffe_identity", PluginFailurePolicy::FailClosed),
    builtin_plugin("mesh_authz", PluginFailurePolicy::FailClosed),
    builtin_plugin("opa", PluginFailurePolicy::FailClosed),
    builtin_plugin("mesh_outbound_registry", PluginFailurePolicy::FailClosed),
    builtin_plugin("compression", PluginFailurePolicy::KeepLastKnownGood),
    builtin_plugin("cors", PluginFailurePolicy::FailClosed),
    builtin_plugin("security_headers", PluginFailurePolicy::FailClosed),
    builtin_plugin("access_control", PluginFailurePolicy::FailClosed),
    builtin_plugin("tcp_connection_throttle", PluginFailurePolicy::FailClosed),
    builtin_plugin("adaptive_concurrency", PluginFailurePolicy::FailClosed),
    builtin_plugin("ip_restriction", PluginFailurePolicy::FailClosed),
    builtin_plugin("bot_detection", PluginFailurePolicy::FailClosed),
    builtin_plugin("correlation_id", PluginFailurePolicy::KeepLastKnownGood),
    builtin_plugin(
        "request_transformer",
        PluginFailurePolicy::KeepLastKnownGood,
    ),
    builtin_plugin(
        "response_transformer",
        PluginFailurePolicy::KeepLastKnownGood,
    ),
    builtin_plugin("mesh_route_dispatch", PluginFailurePolicy::FailClosed),
    builtin_plugin("graphql", PluginFailurePolicy::FailClosed),
    builtin_plugin("grpc_method_router", PluginFailurePolicy::FailClosed),
    builtin_plugin("grpc_deadline", PluginFailurePolicy::FailClosed),
    builtin_plugin("grpc_web", PluginFailurePolicy::KeepLastKnownGood),
    builtin_plugin("rate_limiting", PluginFailurePolicy::FailClosed),
    builtin_plugin("request_size_limiting", PluginFailurePolicy::FailClosed),
    builtin_plugin("waf", PluginFailurePolicy::FailClosed),
    builtin_plugin("response_size_limiting", PluginFailurePolicy::FailClosed),
    builtin_plugin("body_validator", PluginFailurePolicy::FailClosed),
    builtin_plugin("openapi_validator", PluginFailurePolicy::FailClosed),
    builtin_plugin("request_termination", PluginFailurePolicy::FailClosed),
    builtin_plugin("response_caching", PluginFailurePolicy::KeepLastKnownGood),
    builtin_plugin("response_mock", PluginFailurePolicy::KeepLastKnownGood),
    builtin_plugin(
        "serverless_function",
        PluginFailurePolicy::KeepLastKnownGood,
    ),
    builtin_plugin("prometheus_metrics", PluginFailurePolicy::OptionalFailOpen),
    builtin_plugin("proxy_alerts", PluginFailurePolicy::OptionalFailOpen),
    builtin_plugin("otel_tracing", PluginFailurePolicy::OptionalFailOpen),
    builtin_plugin("ai_token_metrics", PluginFailurePolicy::OptionalFailOpen),
    builtin_plugin("ai_request_guard", PluginFailurePolicy::FailClosed),
    builtin_plugin("ai_rate_limiter", PluginFailurePolicy::FailClosed),
    builtin_plugin("ai_prompt_shield", PluginFailurePolicy::FailClosed),
    builtin_plugin(
        "ai_prompt_compressor",
        PluginFailurePolicy::KeepLastKnownGood,
    ),
    builtin_plugin("ai_semantic_firewall", PluginFailurePolicy::FailClosed),
    builtin_plugin("ai_response_guard", PluginFailurePolicy::FailClosed),
    builtin_plugin("ai_tool_governor", PluginFailurePolicy::FailClosed),
    builtin_plugin("ai_semantic_cache", PluginFailurePolicy::KeepLastKnownGood),
    builtin_plugin("ai_stream_router", PluginFailurePolicy::FailClosed),
    builtin_plugin("ai_federation", PluginFailurePolicy::KeepLastKnownGood),
    // Privacy/fail-closed sink policy typos must not silently drop the audit
    // instance (OptionalFailOpen) or publish an incomplete cache. Reject the
    // candidate generation so callers keep the last-known-good plugin cache.
    // Runtime fail-closed capture remains the explicit
    // `sink.on_sink_error` / `sink.on_buffer_full` = `reject` config.
    builtin_plugin(
        "ai_transcript_audit",
        PluginFailurePolicy::KeepLastKnownGood,
    ),
    builtin_plugin("mcp_gateway", PluginFailurePolicy::FailClosed),
    builtin_plugin("a2a_gateway", PluginFailurePolicy::FailClosed),
    builtin_plugin("ws_message_size_limiting", PluginFailurePolicy::FailClosed),
    builtin_plugin("ws_frame_logging", PluginFailurePolicy::KeepLastKnownGood),
    builtin_plugin("ws_rate_limiting", PluginFailurePolicy::FailClosed),
    builtin_plugin("udp_rate_limiting", PluginFailurePolicy::FailClosed),
    builtin_plugin("udp_logging", PluginFailurePolicy::KeepLastKnownGood),
    builtin_plugin("statsd_logging", PluginFailurePolicy::KeepLastKnownGood),
    builtin_plugin("loki_logging", PluginFailurePolicy::KeepLastKnownGood),
    builtin_plugin("sse", PluginFailurePolicy::KeepLastKnownGood),
    builtin_plugin("request_mirror", PluginFailurePolicy::KeepLastKnownGood),
    builtin_plugin("load_testing", PluginFailurePolicy::KeepLastKnownGood),
    builtin_plugin("geo_restriction", PluginFailurePolicy::FailClosed),
    builtin_plugin("request_deduplication", PluginFailurePolicy::FailClosed),
    builtin_plugin("soap_ws_security", PluginFailurePolicy::FailClosed),
    builtin_plugin("spec_expose", PluginFailurePolicy::KeepLastKnownGood),
    builtin_plugin("api_chargeback", PluginFailurePolicy::KeepLastKnownGood),
    builtin_plugin(
        "api_chargeback_sink",
        PluginFailurePolicy::KeepLastKnownGood,
    ),
    builtin_plugin("workload_metrics", PluginFailurePolicy::OptionalFailOpen),
    builtin_plugin("__mesh_bpf_metrics", PluginFailurePolicy::OptionalFailOpen),
    builtin_plugin("fault_injection", PluginFailurePolicy::KeepLastKnownGood),
];

// Keep documentation/parity inventory linked in the library crate (consumed by
// integration tests). Length equality is a cheap compile-time guard; name set-equality remains in tests.
const _: () = {
    assert!(BUILTIN_PLUGIN_PARITY_META.len() == BUILTIN_PLUGIN_REGISTRATIONS.len());
    let _: fn(&str) -> Option<&'static BuiltinPluginParityMeta> = builtin_plugin_parity_meta;
    let _: BuiltinPluginClassification = BuiltinPluginClassification::Public;
};

pub fn builtin_plugin_registration(name: &str) -> Option<&'static PluginRegistration> {
    BUILTIN_PLUGIN_REGISTRATIONS
        .iter()
        .find(|registration| registration.name == name)
}

pub fn removed_plugin_registration(name: &str) -> Option<&'static PluginRegistration> {
    REMOVED_PLUGIN_REGISTRATIONS
        .iter()
        .find(|registration| registration.name == name)
}

pub fn plugin_failure_policy(name: &str) -> Option<PluginFailurePolicy> {
    builtin_plugin_registration(name)
        .map(|registration| registration.failure_policy)
        .or_else(|| {
            removed_plugin_registration(name).map(|registration| registration.failure_policy)
        })
        .or_else(|| crate::custom_plugins::custom_plugin_failure_policy(name))
}

/// Returns true when `name` is handled by the built-in plugin factory.
pub fn is_builtin_plugin_name(name: &str) -> bool {
    builtin_plugin_registration(name).is_some()
}

/// The concrete types the built-in factory constructs, one per
/// [`BUILTIN_PLUGIN_REGISTRATIONS`] entry, plus the built-in sentinels the
/// plugin cache inserts. Built once; a lookup takes no lock and allocates
/// nothing.
static BUILTIN_PLUGIN_TYPES: LazyLock<HashSet<TypeId>> = LazyLock::new(|| {
    HashSet::from([
        TypeId::of::<stdout_logging::StdoutLogging>(),
        TypeId::of::<transaction_log_schema::TransactionLogSchema>(),
        TypeId::of::<statsd_logging::StatsdLogging>(),
        TypeId::of::<http_logging::HttpLogging>(),
        TypeId::of::<tcp_logging::TcpLogging>(),
        TypeId::of::<ws_logging::WsLogging>(),
        TypeId::of::<loki_logging::LokiLogging>(),
        TypeId::of::<udp_logging::UdpLogging>(),
        TypeId::of::<kafka_logging::KafkaLogging>(),
        TypeId::of::<transaction_debugger::TransactionDebugger>(),
        TypeId::of::<jwks_auth::JwksAuth>(),
        TypeId::of::<oauth2_introspection::Oauth2Introspection>(),
        TypeId::of::<oidc_relying_party::OidcRelyingParty>(),
        TypeId::of::<jwt_auth::JwtAuth>(),
        TypeId::of::<key_auth::KeyAuth>(),
        TypeId::of::<basic_auth::BasicAuth>(),
        TypeId::of::<ldap_auth::LdapAuth>(),
        TypeId::of::<hmac_auth::HmacAuth>(),
        TypeId::of::<mtls_auth::MtlsAuth>(),
        TypeId::of::<mesh::spiffe_identity::SpiffeIdentity>(),
        TypeId::of::<compression::CompressionPlugin>(),
        TypeId::of::<cors::CorsPlugin>(),
        TypeId::of::<security_headers::SecurityHeaders>(),
        TypeId::of::<access_control::AccessControl>(),
        TypeId::of::<tcp_connection_throttle::TcpConnectionThrottle>(),
        TypeId::of::<adaptive_concurrency::AdaptiveConcurrency>(),
        TypeId::of::<mesh::authz::MeshAuthz>(),
        TypeId::of::<opa::Opa>(),
        TypeId::of::<mesh::outbound_registry::OutboundRegistry>(),
        TypeId::of::<ip_restriction::IpRestriction>(),
        TypeId::of::<geo_restriction::GeoRestriction>(),
        TypeId::of::<bot_detection::BotDetection>(),
        TypeId::of::<correlation_id::CorrelationId>(),
        TypeId::of::<request_transformer::RequestTransformer>(),
        TypeId::of::<mesh_route_dispatch::MeshRouteDispatch>(),
        TypeId::of::<response_transformer::ResponseTransformer>(),
        TypeId::of::<sse::SsePlugin>(),
        TypeId::of::<graphql::GraphqlPlugin>(),
        TypeId::of::<grpc_method_router::GrpcMethodRouter>(),
        TypeId::of::<grpc_deadline::GrpcDeadline>(),
        TypeId::of::<grpc_web::GrpcWebPlugin>(),
        TypeId::of::<rate_limiting::RateLimiting>(),
        TypeId::of::<request_mirror::RequestMirror>(),
        TypeId::of::<load_testing::LoadTesting>(),
        TypeId::of::<request_deduplication::RequestDeduplication>(),
        TypeId::of::<request_size_limiting::RequestSizeLimiting>(),
        TypeId::of::<waf::Waf>(),
        TypeId::of::<response_size_limiting::ResponseSizeLimiting>(),
        TypeId::of::<body_validator::BodyValidator>(),
        TypeId::of::<openapi_validator::OpenapiValidator>(),
        TypeId::of::<soap_ws_security::SoapWsSecurity>(),
        TypeId::of::<request_termination::RequestTermination>(),
        TypeId::of::<response_caching::ResponseCaching>(),
        TypeId::of::<fault_injection::FaultInjectionPlugin>(),
        TypeId::of::<response_mock::ResponseMock>(),
        TypeId::of::<serverless_function::ServerlessFunction>(),
        TypeId::of::<prometheus_metrics::PrometheusMetrics>(),
        TypeId::of::<proxy_alerts::ProxyAlerts>(),
        TypeId::of::<api_chargeback::ApiChargeback>(),
        TypeId::of::<api_chargeback_sink::ApiChargebackSink>(),
        TypeId::of::<otel_tracing::OtelTracing>(),
        TypeId::of::<ai_token_metrics::AiTokenMetrics>(),
        TypeId::of::<ai_request_guard::AiRequestGuard>(),
        TypeId::of::<ai_rate_limiter::AiRateLimiter>(),
        TypeId::of::<ai_prompt_shield::AiPromptShield>(),
        TypeId::of::<ai_prompt_compressor::AiPromptCompressor>(),
        TypeId::of::<ai_semantic_firewall::AiSemanticFirewall>(),
        TypeId::of::<ai_semantic_cache::AiSemanticCache>(),
        TypeId::of::<ai_response_guard::AiResponseGuard>(),
        TypeId::of::<ai_stream_router::AiStreamRouter>(),
        TypeId::of::<ai_federation::AiFederation>(),
        TypeId::of::<ai_tool_governor::AiToolGovernor>(),
        TypeId::of::<ai_transcript_audit::AiTranscriptAudit>(),
        TypeId::of::<mcp_gateway::McpGateway>(),
        TypeId::of::<a2a_gateway::A2aGateway>(),
        TypeId::of::<ws_message_size_limiting::WsMessageSizeLimiting>(),
        TypeId::of::<ws_frame_logging::WsFrameLogging>(),
        TypeId::of::<ws_rate_limiting::WsRateLimiting>(),
        TypeId::of::<udp_rate_limiting::UdpRateLimiting>(),
        TypeId::of::<spec_expose::SpecExpose>(),
        TypeId::of::<mesh::workload_metrics::WorkloadMetrics>(),
        TypeId::of::<mesh::bpf_metrics::MeshBpfMetrics>(),
        TypeId::of::<cors::CorsFinalizer>(),
    ])
});

/// Whether `type_id` is the concrete type of a built-in plugin.
fn is_builtin_plugin_type(type_id: TypeId) -> bool {
    BUILTIN_PLUGIN_TYPES.contains(&type_id)
}

/// Whether `plugin` runs audited built-in code (issue #6022).
///
/// Trust follows the concrete type the plugin was registered with, never the
/// name it reports. A custom plugin whose `name()` returns a built-in name is
/// still a custom plugin, so its request-input, response-header, and
/// response-body declarations get the custom-plugin treatment. The plugin
/// cache's own wrappers are looked through to the instance they wrap.
pub fn is_builtin_plugin(plugin: &(dyn Plugin + 'static)) -> bool {
    use crate::plugin_cache::{CacheOwnedPlugin, cache_owned_plugin};

    let plugin: &dyn Any = plugin;
    if is_builtin_plugin_type(Any::type_id(plugin)) {
        return true;
    }
    match cache_owned_plugin(plugin) {
        Some(CacheOwnedPlugin::Sentinel) => true,
        Some(CacheOwnedPlugin::Wraps(inner)) => is_builtin_plugin(inner),
        None => false,
    }
}

pub fn available_plugins() -> Vec<&'static str> {
    let mut plugins: Vec<_> = BUILTIN_PLUGIN_REGISTRATIONS
        .iter()
        .map(|registration| registration.name)
        .collect();
    plugins.extend(crate::custom_plugins::custom_plugin_names());
    plugins
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn upstream_override_reprojects_resolved_tls_from_snapshot() {
        let mut proxy: Proxy = serde_json::from_value(json!({
            "backend_host": "stable.svc",
            "backend_port": 8080,
            "upstream_id": "stable",
        }))
        .expect("minimal proxy should deserialize");
        proxy.resolved_tls = BackendTlsConfig {
            client_cert_path: Some("/certs/stable.pem".to_string()),
            client_key_path: Some("/certs/stable.key".to_string()),
            server_ca_cert_path: Some("/certs/stable-ca.pem".to_string()),
            verify_server_cert: true,
            sni: None,
            san_allow_list: Vec::new(),
            san_allow_list_key_digest: None,
            tls_refused: false,
            suppress_global_client_identity: false,
            inline_key_components: Default::default(),
        };

        let canary: Upstream = serde_json::from_value(json!({
            "id": "canary",
            "targets": [{"host": "canary.svc", "port": 9090}],
            "backend_tls_client_cert_path": "/certs/canary.pem",
            "backend_tls_client_key_path": "/certs/canary.key",
            "backend_tls_server_ca_cert_path": "/certs/canary-ca.pem",
            "backend_tls_verify_server_cert": false,
        }))
        .expect("minimal upstream should deserialize");
        let mut upstreams = HashMap::new();
        upstreams.insert(
            crate::config::db_backend::namespaced_runtime_key(&proxy.namespace, "canary"),
            Arc::new(canary),
        );

        let mut ctx =
            RequestContext::new("127.0.0.1".to_string(), "GET".to_string(), "/".to_string());
        ctx.route_override_upstream_id = Some("canary".to_string());

        let result = ctx.apply_route_overrides_with_upstreams(Arc::new(proxy), &upstreams);
        assert_eq!(result.upstream_id.as_deref(), Some("canary"));
        assert_eq!(
            result.resolved_tls.client_cert_path.as_deref(),
            Some("/certs/canary.pem")
        );
        assert_eq!(
            result.resolved_tls.client_key_path.as_deref(),
            Some("/certs/canary.key")
        );
        assert_eq!(
            result.resolved_tls.server_ca_cert_path.as_deref(),
            Some("/certs/canary-ca.pem")
        );
        assert!(!result.resolved_tls.verify_server_cert);
    }

    #[test]
    fn upstream_override_recomputes_dispatch_port_override_fallback() {
        // codex r1 #1806 finding 1: a route override that swaps the destination
        // upstream must recompute the SD top-level `connectionPool.http`
        // fallback from the NEW upstream — picking up the new destination's
        // fallback, never leaking the old one.
        use crate::config::types::UpstreamPortOverride;

        // Source proxy points at SD upstream `stable` which carries no top-level
        // overlay; assert the override TO `canary` picks up canary's overlay.
        let proxy: Proxy = serde_json::from_value(json!({
            "backend_host": "stable.svc",
            "backend_port": 8080,
            "upstream_id": "stable",
        }))
        .expect("minimal proxy should deserialize");

        let mut canary: Upstream = serde_json::from_value(json!({
            "id": "canary",
            "targets": [{"host": "canary.svc", "port": 9090}],
        }))
        .expect("minimal upstream should deserialize");
        // SD top-level overlay (serde-skipped field, set directly).
        canary.dispatch_port_override_fallback = Some(UpstreamPortOverride {
            http1_max_pending_requests: Some(16),
            h2_max_concurrent_streams: Some(64),
            ..Default::default()
        });
        let mut upstreams = HashMap::new();
        upstreams.insert(
            crate::config::db_backend::namespaced_runtime_key(&proxy.namespace, "canary"),
            Arc::new(canary),
        );

        let mut ctx =
            RequestContext::new("127.0.0.1".to_string(), "GET".to_string(), "/".to_string());
        ctx.route_override_upstream_id = Some("canary".to_string());

        let result = ctx.apply_route_overrides_with_upstreams(Arc::new(proxy), &upstreams);
        assert_eq!(result.upstream_id.as_deref(), Some("canary"));
        let fallback = result
            .dispatch_port_override_fallback
            .as_ref()
            .expect("override TO an SD upstream must pick up that upstream's fallback");
        assert_eq!(fallback.http1_max_pending_requests, Some(16));
        assert_eq!(fallback.h2_max_concurrent_streams, Some(64));
    }

    #[test]
    fn upstream_override_clears_fallback_when_new_upstream_has_none() {
        // codex r1 #1806 finding 1 (no-leak): a proxy carrying an SD fallback
        // routed TO a different upstream WITHOUT one must have it CLEARED — the
        // old upstream's overlay must not leak onto the new destination.
        let mut proxy: Proxy = serde_json::from_value(json!({
            "backend_host": "stable.svc",
            "backend_port": 8080,
            "upstream_id": "stable",
        }))
        .expect("minimal proxy should deserialize");
        // The referencing proxy already carries `stable`'s projected fallback.
        proxy.dispatch_port_override_fallback = Some(crate::config::types::ResolvedPortOverride {
            http1_max_pending_requests: Some(99),
            ..Default::default()
        });

        // `plain` has no top-level overlay.
        let plain: Upstream = serde_json::from_value(json!({
            "id": "plain",
            "targets": [{"host": "plain.svc", "port": 9090}],
        }))
        .expect("minimal upstream should deserialize");
        let mut upstreams = HashMap::new();
        upstreams.insert(
            crate::config::db_backend::namespaced_runtime_key(&proxy.namespace, "plain"),
            Arc::new(plain),
        );

        let mut ctx =
            RequestContext::new("127.0.0.1".to_string(), "GET".to_string(), "/".to_string());
        ctx.route_override_upstream_id = Some("plain".to_string());

        let result = ctx.apply_route_overrides_with_upstreams(Arc::new(proxy), &upstreams);
        assert_eq!(result.upstream_id.as_deref(), Some("plain"));
        assert!(
            result.dispatch_port_override_fallback.is_none(),
            "routing to an upstream without a fallback must CLEAR the inherited one (no leak)"
        );
    }

    #[test]
    fn direct_backend_override_clears_dispatch_port_override_fallback() {
        // codex r1 #1806 finding 1: a direct-backend override (no upstream)
        // must clear the SD fallback, mirroring how it clears
        // `dispatch_port_overrides`.
        let mut proxy: Proxy = serde_json::from_value(json!({
            "backend_host": "stable.svc",
            "backend_port": 8080,
            "upstream_id": "stable",
        }))
        .expect("minimal proxy should deserialize");
        proxy.dispatch_port_override_fallback = Some(crate::config::types::ResolvedPortOverride {
            max_retries: Some(3),
            ..Default::default()
        });

        let mut ctx =
            RequestContext::new("127.0.0.1".to_string(), "GET".to_string(), "/".to_string());
        ctx.route_override_backend_host = Some("direct.svc".to_string());

        let result = ctx.apply_route_overrides_with_upstreams(Arc::new(proxy), &HashMap::new());
        assert_eq!(result.upstream_id, None);
        assert!(
            result.dispatch_port_override_fallback.is_none(),
            "a direct-backend override must clear the SD fallback"
        );
    }

    #[test]
    fn direct_backend_override_clears_inherited_dns_override_when_host_changes() {
        let mut proxy: Proxy = serde_json::from_value(json!({
            "backend_host": "stable.svc",
            "backend_port": 8080,
        }))
        .expect("minimal proxy should deserialize");
        proxy.dns_override = Some("192.0.2.10".to_string());

        let mut ctx =
            RequestContext::new("127.0.0.1".to_string(), "GET".to_string(), "/".to_string());
        ctx.route_override_backend_host = Some("api.openai.com".to_string());
        ctx.route_override_backend_port = Some(443);

        let result = ctx.apply_route_overrides_with_upstreams(Arc::new(proxy), &HashMap::new());
        assert_eq!(result.backend_host, "api.openai.com");
        assert_eq!(result.backend_port, 443);
        assert!(
            result.dns_override.is_none(),
            "a direct-backend host override must not inherit the original proxy dns_override"
        );
    }

    #[test]
    fn absolute_route_override_path_disables_listen_path_stripping() {
        let proxy: Proxy = serde_json::from_value(json!({
            "backend_host": "stable.svc",
            "backend_port": 8080,
            "listen_path": "/mcp",
            "backend_path": "/placeholder",
            "strip_listen_path": true
        }))
        .expect("minimal proxy should deserialize");

        let mut ctx = RequestContext::new(
            "127.0.0.1".to_string(),
            "POST".to_string(),
            "/mcp".to_string(),
        );
        ctx.route_override_path = Some("/mcp".to_string());
        ctx.route_override_path_is_absolute = true;

        let result = ctx.apply_route_overrides(Arc::new(proxy));
        assert!(!result.strip_listen_path);
        assert_eq!(result.backend_path, None);
    }
}
