//! gRPC-Web protocol translation plugin.
//!
//! Translates between gRPC-Web (browser-compatible, RFC: github.com/grpc/grpc/blob/master/doc/PROTOCOL-WEB.md)
//! and native gRPC (HTTP/2) wire formats. Enables browser clients to call gRPC
//! backends through the gateway without a dedicated gRPC-Web proxy like Envoy or
//! grpc-web-proxy.
//!
//! Supports both encoding modes:
//! - **Binary** (`application/grpc-web`, `application/grpc-web+proto`): same
//!   length-prefixed framing as native gRPC, passthrough on request path.
//! - **Text** (`application/grpc-web-text`, `application/grpc-web-text+proto`):
//!   base64-encoded binary frames, decoded on request and re-encoded on response.
//!
//! Message-format suffixes (`+proto`, `+json`, `+thrift`, or another supported
//! custom `+subtype`) are preserved on the negotiated response `Content-Type`.
//!
//! ## Request path (gRPC-Web → native gRPC)
//!
//! 1. Detect `application/grpc-web*` content-type
//! 2. Negotiate the response media type from `Accept` (see below)
//! 3. Rewrite content-type to `application/grpc` for the backend
//! 4. Text mode: base64-decode the request body
//! 5. Split a terminal body trailer frame (`0x80`) off the message frames,
//!    validate it, and stage it for conversion into native HTTP/2 request
//!    trailers at the end of the backend-bound body (see
//!    [`split_request_trailer_frame`])
//!
//! ## Response path (native gRPC → gRPC-Web)
//!
//! 1. Forward backend response DATA incrementally
//! 2. Embed gRPC trailers (`grpc-status`, `grpc-message`, binary `*-bin`
//!    metadata, and valid ASCII custom trailing metadata) as exactly one final
//!    length-prefixed trailer DATA frame (flag byte 0x80). Hop-by-hop,
//!    forbidden, pseudo, connection-listed, and invalid names/values are
//!    excluded; only backend-trailer provenance (when recorded) is embedded
//! 3. Text mode: base64-encode each runtime flush independently
//! 4. Rewrite response content-type to the **negotiated** gRPC-Web variant
//!
//! ## Response media-type negotiation
//!
//! Request-body decoding follows request `Content-Type`. Response encoding and
//! the client-visible response `Content-Type` follow `Accept` negotiation
//! ([PROTOCOL-WEB.md](https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-WEB.md)):
//!
//! - Absent or empty `Accept` defaults to the request `Content-Type`'s mode and
//!   message-format suffix (binary vs text, including `+proto` / `+json` / …).
//! - Lists, parameters, quality values (`q=`), and wildcards (`*/*`,
//!   `application/*`) are honored with specificity and explicit-over-wildcard
//!   rules matching RFC 9110 content negotiation.
//! - Non-`q` media-range parameters still match when type, subtype, and suffix
//!   match, but they are ignored for precedence/quality and cannot veto an
//!   unparameterized representation. A range whose type or suffix does not
//!   match still fails closed with HTTP `406`.
//! - A present `Accept` that is structurally malformed, or that refuses every
//!   gRPC-Web representation the gateway can produce, fails closed with HTTP
//!   `406 Not Acceptable`.
//!
//! When the backend (or an intermediary) returns a response without a present,
//! numeric `grpc-status`, the trailer frame synthesizes status from the official
//! HTTP-to-gRPC client mapping
//! (<https://github.com/grpc/grpc/blob/master/doc/http-grpc-status-mapping.md>).
//! A valid supplied `grpc-status` remains authoritative. The client-visible HTTP
//! status is left unchanged — Ferrum does not rewrite it to 200 on this path —
//! so intermediaries that inspect the wire status still see the backend/HTTP
//! failure while gRPC-Web clients read the mapped code from the body trailer.
//!
//! ## Configuration
//!
//! Config must be a JSON object. Explicit `null`, arrays, scalars, and booleans
//! are rejected (`grpc_web: config must be an object`). Unknown object keys are
//! rejected with path-qualified diagnostics (and spelling suggestions when the
//! typo is close). Empty `{}` is valid and uses defaults.
//!
//! ```json
//! {
//!   "name": "grpc_web",
//!   "config": {
//!     "expose_headers": ["custom-header-bin"]
//!   }
//! }
//! ```
//!
//! - `expose_headers` (optional): Additional response headers to include in
//!   `Access-Control-Expose-Headers` for browser CORS compatibility. The plugin
//!   always exposes `grpc-status`, `grpc-message`, and
//!   `grpc-status-details-bin`.
//!
//! ## Multiple instances
//!
//! Several `grpc_web` configs may be attached to one proxy (for example two
//! proxy-scoped instances that replace a shadowed global, or distinct
//! `priority_override` values). Request/response body translation is
//! non-idempotent, so the first effective instance in configured order claims
//! ownership and performs detection, text decode, content-type rewrite, and
//! trailer-frame / base64 body translation exactly once. Sibling instances keep
//! namespaced per-instance staging and contribute only their `expose_headers`
//! union. Shared request staging is owner-scoped so instances cannot collide or
//! overwrite each other's translation state. Reload snapshots remain atomic:
//! an in-flight request sees one plugin generation end-to-end.

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::Bytes;
use http::header::HeaderName;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use tracing::debug;

use crate::proxy::headers::{
    field_names_equivalent_for_backends, is_backend_response_strip_header,
    is_forbidden_backend_request_trailer_name, parse_connection_listed_from_str_map,
    remove_backend_equivalent_request_headers,
};
use crate::proxy::response_buffer_budget::{
    self as response_budget, BudgetRef, DecodeChargeHold, ResponseBufferReservation,
    hand_off_replacement_decode_charge,
};
use crate::util::unknown_keys::reject_unknown_keys;

use super::{
    BufferedInitialResponseHeaderPolicyState, HTTP_GRPC_PROTOCOLS, Plugin, PluginResult,
    ProxyProtocol, RequestContext,
};

/// Authoritative top-level keys accepted by [`GrpcWebPlugin::new`].
pub const GRPC_WEB_CONFIG_KEYS: &[&str] = &["expose_headers"];

/// Process-wide counter so each constructed `grpc_web` instance gets a unique
/// id for namespaced request staging and translation ownership.
static INSTANCE_ID_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Metadata key storing the original gRPC-Web mode ("text" or "binary").
/// Written once by the translation owner; read by proxy/H3 dispatch helpers.
const META_GRPC_WEB_MODE: &str = "grpc_web_mode";
/// Metadata key storing the negotiated gRPC-Web response content-type.
pub(crate) const META_GRPC_WEB_ORIGINAL_CT: &str = "grpc_web_original_ct";
/// Metadata key storing the backend HTTP status observed in `after_proxy`.
///
/// `transform_response_body` cannot see response status directly, so the
/// status is stashed here for HTTP→gRPC trailer synthesis when `grpc-status`
/// is absent. Written only by the translation owner.
pub(crate) const META_GRPC_WEB_HTTP_STATUS: &str = "grpc_web_http_status";
/// Metadata marker for this plugin's own failed Accept negotiation. Frontend
/// classification may already have retained the request representation for
/// unrelated early errors; this marker prevents later response hooks from
/// turning the intentional HTTP 406 into a gRPC-Web response.
const META_GRPC_WEB_ACCEPT_REJECTED: &str = "grpc_web_accept_rejected";
/// Gateway-internal response marker carried only on the plugin's own Accept
/// negotiation rejection. The shared rejection normalizer consumes it to keep
/// this protocol-level failure as HTTP 406 instead of translating it into an
/// HTTP-200 gRPC status response.
pub(crate) const HEADER_GRPC_WEB_ACCEPT_REJECTED: &str = "x-ferrum-grpc-web-accept-rejected";
/// Metadata key listing backend trailer names (newline-separated, sorted) that
/// may be embedded in the gRPC-Web body trailer frame.
///
/// Present (including empty) only when proxy core recorded trailer provenance
/// for a translated request. Absent in unit-level helpers and gateway-authored
/// error builders that construct the trailer map explicitly. When present, the
/// frame encoder embeds only those names plus reserved gRPC terminal metadata
/// — never indiscriminately copying initial response headers from the merged
/// plugin view.
const META_GRPC_WEB_TRAILER_NAMES: &str = "grpc_web_trailer_names";
/// Base64-encoded JSON map of trailer names that were also present in the
/// backend's initial headers. Each entry stores `[initial_value, trailer_value]`
/// so the body-frame encoder can retain the true trailer value without
/// bypassing a response hook that rewrote or removed the merged view.
const META_GRPC_WEB_SHADOWED_TRAILERS: &str = "grpc_web_shadowed_trailers";
/// Internal response-header bridge for trailer-name provenance on dispatch
/// paths that only hold `&RequestContext` (sidecar mesh-mTLS). `after_proxy`
/// promotes this into [`META_GRPC_WEB_TRAILER_NAMES`] and strips it before the
/// client-visible header map is finalized.
pub(crate) const HEADER_GRPC_WEB_TRAILER_NAMES: &str = "x-ferrum-grpc-web-trailer-names";
/// Internal response-header bridge for [`META_GRPC_WEB_SHADOWED_TRAILERS`].
/// The payload is base64 so arbitrary printable trailer metadata never becomes
/// header syntax while it crosses the sidecar mesh-mTLS dispatch boundary.
pub(crate) const HEADER_GRPC_WEB_SHADOWED_TRAILERS: &str = "x-ferrum-grpc-web-shadowed-trailers";

/// Response fields `after_proxy` owns, in the bounded form
/// `Plugin::response_trailer_policy` hands to the plugin cache. Built once per
/// process; never allocated per request.
///
/// The two internal bridge names lead: `after_proxy` REMOVES them from the
/// initial map precisely so gateway trailer provenance never reaches a client,
/// and that removal is a no-op — invisible to observed-mutation reconciliation —
/// when a backend supplies the same name as a TRAILER instead.
static GRPC_WEB_RESPONSE_POLICY_NAMES: std::sync::LazyLock<Vec<String>> =
    std::sync::LazyLock::new(|| {
        vec![
            HEADER_GRPC_WEB_TRAILER_NAMES.to_string(),
            HEADER_GRPC_WEB_SHADOWED_TRAILERS.to_string(),
            "content-type".to_string(),
            "x-grpc-web".to_string(),
            "vary".to_string(),
            "access-control-expose-headers".to_string(),
        ]
    });

/// Ferrum-owned gRPC-Web bridge headers that must never reach a client.
#[inline]
pub(crate) fn is_internal_grpc_web_bridge_header(name: &str) -> bool {
    name.eq_ignore_ascii_case(HEADER_GRPC_WEB_TRAILER_NAMES)
        || name.eq_ignore_ascii_case(HEADER_GRPC_WEB_SHADOWED_TRAILERS)
        || name.eq_ignore_ascii_case(HEADER_GRPC_WEB_ACCEPT_REJECTED)
}

/// True when reject headers carry the Accept-negotiation failure marker.
///
/// Callers on H1/H2/H3 must keep that rejection as HTTP `406` JSON rather than
/// rewriting it into an HTTP-200 gRPC / gRPC-Web status response.
#[inline]
pub(crate) fn reject_headers_mark_accept_not_acceptable(
    headers: &std::collections::HashMap<String, String>,
) -> bool {
    headers
        .keys()
        .any(|name| name.eq_ignore_ascii_case(HEADER_GRPC_WEB_ACCEPT_REJECTED))
}

/// Instance id (decimal) of the `grpc_web` instance that claimed translation
/// for this request. Present only after a successful `on_request_received`
/// claim — never inferred from plugin-writable client input.
const META_GRPC_WEB_OWNER: &str = "grpc_web.owner";
/// Set after the owner performed request-body translation once: text-mode
/// base64 decode, terminal trailer-frame split, or both. Also set when the
/// trailer frame was rejected, so a second pass cannot re-run the parse and
/// overwrite the staged diagnostic.
const META_GRPC_WEB_REQUEST_DECODED: &str = "grpc_web.request_decoded";
/// Reserved, log-omitted metadata name for gRPC-Web request trailers.
///
/// Nothing in the gateway writes or reads trailers through this key: the
/// owner-validated block lives in request-private typed state
/// ([`StagedRequestTrailers`]) so plugin-writable metadata can neither delete
/// nor forge it. The name stays reserved so a value planted under it is still
/// omitted from transaction logs.
const META_GRPC_WEB_REQUEST_TRAILERS: &str = "grpc_web.request_trailers";
/// Diagnostic recorded when the owner's request-body translation failed: the
/// request trailer frame failed validation, the text-mode body was not valid
/// base64, or the owner's mode staging was missing or malformed.
/// `transform_request_body_with_context` cannot reject, so the owner's
/// `on_final_request_body_with_context` reads this and fails the request
/// closed with the field-specific message before backend dispatch.
const META_GRPC_WEB_REQUEST_TRAILER_ERROR: &str = "grpc_web.request_trailer_error";
/// Set after the owner appends the trailer frame (and base64-encodes in text
/// mode) once. Prevents sibling instances from re-framing the body.
const META_GRPC_WEB_RESPONSE_TRANSLATED: &str = "grpc_web.response_translated";
/// Set by the translation owner in `after_proxy` when the backend (or an
/// intermediary) answered with an HTTP error whose entity is not a gRPC message
/// stream. See [`unframed_backend_error_entity`].
const META_GRPC_WEB_UNFRAMED_ERROR_ENTITY: &str = "grpc_web.unframed_error_entity";
/// Prefix for per-instance namespaced staging keys:
/// `grpc_web.instance.{id}.mode`.
const INSTANCE_META_PREFIX: &str = "grpc_web.instance.";

/// Reserved internal header name. The plugin never emits it: translation mode
/// lives in owner-scoped metadata. The name stays reserved (stripped on ingress
/// here and in the proxy's reserved-header set, refused as a request trailer) so
/// a client-supplied copy can never reach a backend or look like gateway state.
const HEADER_GRPC_WEB_MODE: &str = "x-grpc-web-mode";
const APPLICATION_GRPC_WEB: &str = "application/grpc-web";
const APPLICATION_GRPC_WEB_TEXT: &str = "application/grpc-web-text";
const BASE_EXPOSE_HEADERS: [&str; 3] = ["grpc-status", "grpc-message", "grpc-status-details-bin"];
/// The gRPC-Web expose list every generated error representation must carry, so
/// a browser can read the terminal metadata out of the body trailer frame.
/// Authoritative in `finalize_grpc_web_error_response_headers`, which seeds the
/// merge from this constant rather than from whatever ended up in the header map.
pub(crate) const BASE_EXPOSE_HEADERS_VALUE: &str =
    "grpc-status, grpc-message, grpc-status-details-bin";

/// gRPC frame flag: data frame.
pub(crate) const GRPC_FRAME_DATA: u8 = 0x00;
/// gRPC frame flag: trailer frame (used in gRPC-Web to embed trailers in body).
pub(crate) const GRPC_FRAME_TRAILER: u8 = 0x80;
/// gRPC frame flag: data frame whose payload carries a per-message content
/// coding (the wire spec's `Compressed-Flag` set to 1).
pub(crate) const GRPC_FRAME_DATA_COMPRESSED: u8 = 0x01;
/// gRPC frame flag: gRPC-Web trailer frame with `Compressed-Flag` set.
pub(crate) const GRPC_FRAME_TRAILER_COMPRESSED: u8 = 0x81;

/// Which framing grammar a buffered response body is allowed to use.
///
/// The three gRPC representations are NOT interchangeable on the wire, and the
/// buffered representation gate has to judge a body against the one the client
/// is actually being served rather than against their union:
///
/// * **Native gRPC** (`application/grpc`) carries only DATA frames in the body.
///   Terminal metadata rides in HTTP trailers, so a `0x80`/`0x81` trailer frame
///   in the body is not native gRPC — accepting one lets a non-RPC byte string
///   masquerade as framing and skip the fail-closed rejection.
/// * **gRPC-Web binary** may embed exactly one terminal trailer frame, and the
///   protocol places it LAST. A trailer followed by more data is malformed.
/// * **gRPC-Web text** is the base64 encoding of the binary grammar above. Only
///   a text-mode client receives base64, so base64 is a legal body ONLY there;
///   treating it as framing on a native or binary request is what let a
///   base64-of-frames payload bypass the `unparseable_document` rejection.
///
/// The gating is one-directional by design. Text mode accepts base64 framing OR
/// the binary framing it encodes, because the retained text marker records the
/// CLIENT's representation and does not by itself prove the backend answered in
/// it — an H3 pass-through deployment retains the marker for error shaping while
/// dispatching natively, so its buffered body can legitimately still be raw
/// frames at gate time. Accepting the encoded form there costs nothing (framing
/// is not a document any field rule could redact) while refusing it would turn
/// valid RPC replies into `502`s. Native and binary mode, by contrast, have no
/// path on which base64 is a body they could ever serve, so base64 there stays
/// an unprovable representation and fails closed.
///
/// Chosen from immutable request state by
/// [`client_grpc_framing_representation`], never from a rewritable header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GrpcFramingRepresentation {
    /// `application/grpc`: DATA frames only, trailers on the wire.
    Native,
    /// `application/grpc-web*`: DATA frames plus an optional final trailer frame.
    WebBinary,
    /// `application/grpc-web-text*`: base64 of the [`Self::WebBinary`] grammar.
    WebText,
}

/// Whether `data` is EXACTLY a non-empty sequence of complete gRPC
/// length-prefixed frames under `representation`'s grammar, with nothing left
/// over.
///
/// This is a total structural parse, not a sniff: every frame must carry a flag
/// byte the representation admits, declare a length that fits inside the
/// remaining bytes, and the last frame must end precisely at the end of the
/// buffer. Truncated, padded, misordered, or mode-illegal framing answers
/// `false`, which keeps those bodies CLAIMED so the gate fails closed on them.
///
/// It exists so the buffered representation gate can tell framed gRPC apart from
/// a bare document when NO `Content-Type` was ever stamped or left on the
/// response, without falling back to the request flavor alone. The two answers
/// cannot collide: a valid binary frame begins with `0x00`, `0x01`, `0x80`, or
/// `0x81`, and base64 excludes `{`, `[`, and `"`, so classifying a frame
/// sequence as framed never costs a redaction a field rule could have applied.
pub(crate) fn bytes_are_complete_grpc_frames(
    data: &[u8],
    representation: GrpcFramingRepresentation,
) -> bool {
    match representation {
        GrpcFramingRepresentation::Native => binary_frames_are_complete(data, false),
        GrpcFramingRepresentation::WebBinary => binary_frames_are_complete(data, true),
        // Text mode is the ONLY representation where base64 is a legal body, and
        // it also still admits the binary framing that base64 encodes — see the
        // one-directional gating note on [`GrpcFramingRepresentation`].
        GrpcFramingRepresentation::WebText => {
            bytes_are_grpc_web_text_frames(data) || binary_frames_are_complete(data, true)
        }
    }
}

/// The binary frame-sequence grammar, parameterized by whether a terminal
/// trailer frame is legal.
///
/// `trailer_frame_allowed` is the whole difference between the native and
/// gRPC-Web binary representations. When it is set, a trailer frame is accepted
/// at most once and only as the FINAL frame: `pos` must land exactly on
/// `data.len()` after it, so `DATA TRAILER DATA` and `TRAILER TRAILER` stay
/// unframed and therefore claimed.
fn binary_frames_are_complete(data: &[u8], trailer_frame_allowed: bool) -> bool {
    let mut pos = 0usize;
    let mut frames = 0usize;
    while pos < data.len() {
        if data.len() - pos < 5 {
            return false;
        }
        // One place classifies the flag octet: a byte outside the four the wire
        // spec defines is not a frame header at all.
        let is_trailer = match data[pos] {
            GRPC_FRAME_DATA | GRPC_FRAME_DATA_COMPRESSED => false,
            GRPC_FRAME_TRAILER | GRPC_FRAME_TRAILER_COMPRESSED => true,
            _ => return false,
        };
        if is_trailer && !trailer_frame_allowed {
            return false;
        }
        let length =
            u32::from_be_bytes([data[pos + 1], data[pos + 2], data[pos + 3], data[pos + 4]]);
        let header_end = pos + 5;
        // Compare against the REMAINING bytes rather than adding to `pos`, so a
        // 4 GiB declared length cannot wrap on a 32-bit target.
        let Ok(length) = usize::try_from(length) else {
            return false;
        };
        if length > data.len() - header_end {
            return false;
        }
        pos = header_end + length;
        frames += 1;
        // A trailer frame terminates the message. Anything after it — another
        // trailer, more data, or trailing padding — is not a body this gateway
        // can prove is a complete RPC reply.
        if is_trailer {
            return pos == data.len();
        }
    }
    frames > 0
}

/// [`binary_frames_are_complete`] with a trailer frame allowed, for the
/// text-mode parity test in `_test_support`.
#[doc(hidden)]
pub(crate) fn grpc_web_binary_frames_are_complete_for_test(data: &[u8]) -> bool {
    binary_frames_are_complete(data, true)
}

/// The incremental text-mode frame check, for the same parity test.
#[doc(hidden)]
pub(crate) fn grpc_web_text_frames_are_complete_for_test(data: &[u8]) -> bool {
    bytes_are_grpc_web_text_frames(data)
}

/// Validate the complete backend-bound gRPC-Web request envelope.
///
/// Request bodies may contain one or more native gRPC DATA frames. By the time
/// this runs on the owner path, any terminal gRPC-Web trailer frame has already
/// been split off by [`split_request_trailer_frame`] and staged as native
/// HTTP/2 request trailers, so a `0x80`/`0x81` byte still present here is a
/// duplicate, misordered, or unclaimable trailer frame and is rejected rather
/// than forwarded as message bytes.
/// A compressed DATA frame is valid only when the request declares one
/// non-identity `grpc-encoding`; uncompressed frames remain legal when an
/// encoding is declared because compression is selected per message.
fn validate_grpc_web_request_frames(
    data: &[u8],
    headers: &HashMap<String, String>,
) -> Result<(), &'static str> {
    if data.is_empty() {
        return Err("body does not contain a gRPC message frame");
    }

    let compressed_encoding_declared = grpc_encoding_allows_compressed_frames(headers);
    let mut pos = 0usize;
    while pos < data.len() {
        let remaining = data.len() - pos;
        if remaining < 5 {
            return Err("truncated gRPC frame header or trailing bytes");
        }

        match data[pos] {
            GRPC_FRAME_DATA => {}
            GRPC_FRAME_DATA_COMPRESSED if compressed_encoding_declared => {}
            GRPC_FRAME_DATA_COMPRESSED => {
                return Err("compressed gRPC frame requires a non-identity grpc-encoding");
            }
            GRPC_FRAME_TRAILER | GRPC_FRAME_TRAILER_COMPRESSED => {
                return Err("unexpected gRPC-Web trailer frame in the message stream");
            }
            _ => return Err("unsupported gRPC frame flag"),
        }

        let declared =
            u32::from_be_bytes([data[pos + 1], data[pos + 2], data[pos + 3], data[pos + 4]]);
        let header_end = pos
            .checked_add(5)
            .ok_or("gRPC frame header offset overflow")?;
        let payload_len =
            usize::try_from(declared).map_err(|_| "gRPC frame length exceeds this platform")?;
        if payload_len > data.len() - header_end {
            return Err("truncated gRPC frame payload");
        }
        pos = header_end
            .checked_add(payload_len)
            .ok_or("gRPC frame payload offset overflow")?;
    }

    Ok(())
}

fn grpc_encoding_allows_compressed_frames(headers: &HashMap<String, String>) -> bool {
    let mut values = headers.iter().filter_map(|(name, value)| {
        name.eq_ignore_ascii_case("grpc-encoding")
            .then_some(value.trim())
    });
    let Some(value) = values.next() else {
        return false;
    };
    values.next().is_none()
        && !value.is_empty()
        && !value.eq_ignore_ascii_case("identity")
        && !value.contains(',')
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// The gateway-local request-inspection capacity terminal for a text body whose
/// decode the aggregate request-decode budget could not admit: `503` /
/// `RESOURCE_EXHAUSTED`, the same answer `compression` and `body_validator`
/// give. Nothing is wrong with the client's bytes, so it is never a `400`.
fn request_decode_capacity_refusal(ctx: &mut RequestContext) -> PluginResult {
    // Typed provenance so the response finalizer publishes this fixed gateway
    // terminal as written instead of re-deciding it.
    ctx.mark_gateway_capacity_response_selected();
    let mut headers = grpc_content_type_header();
    headers.insert(
        "grpc-status".to_string(),
        response_budget::REQUEST_DECODE_OVERLOAD_GRPC_STATUS.to_string(),
    );
    headers.insert(
        "grpc-message".to_string(),
        response_budget::REQUEST_DECODE_OVERLOAD_GRPC_MESSAGE.to_string(),
    );
    PluginResult::Reject {
        status_code: response_budget::REQUEST_DECODE_OVERLOAD_STATUS,
        body: response_budget::REQUEST_DECODE_OVERLOAD_BODY.to_string(),
        headers,
    }
}

fn invalid_grpc_web_request(error: &str) -> PluginResult {
    // The diagnostics are gateway-authored constants, but the trailer-frame
    // failure travels through plugin-writable `ctx.metadata` before it lands
    // here — escape unconditionally so no reachable path can inject JSON.
    let error = crate::plugins::utils::json_escape::escape_json_string(error);
    PluginResult::Reject {
        status_code: 400,
        body: format!("{{\"error\":\"Invalid gRPC-Web request: {error}\"}}"),
        headers: grpc_content_type_header(),
    }
}

// ── Request-side trailer frames ─────────────────────────────────────────────
//
// gRPC-Web clients encode end-of-stream metadata as a final `0x80` frame in the
// request body, because a browser transport cannot emit HTTP/2 trailers. Ferrum
// splits that frame off the message frames, validates it, and re-emits it as a
// real HTTP/2 TRAILERS block at the end of the backend-bound request body, so
// the backend sees the native gRPC representation. Nothing is folded into the
// initial HEADERS block: request metadata that arrives at end-of-stream is not
// interchangeable with metadata the gateway already authenticated, authorized,
// and forwarded, and quietly promoting it would let a trailer contradict a
// decision that has already been made.

/// Maximum accepted payload length of a request-side gRPC-Web trailer frame.
///
/// The frame rides inside the request body, so it is already bounded by the
/// gRPC receive ceiling (`FERRUM_MAX_GRPC_RECV_SIZE_BYTES`) and by request-body
/// buffering. This second, much smaller bound exists because the block does not
/// stay body bytes: it becomes an HTTP/2 header block the backend must hold
/// decoded, so a client must not be able to spend the whole body budget there.
pub(crate) const MAX_REQUEST_TRAILER_BLOCK_BYTES: usize = 8 * 1024;
/// Maximum number of trailer entries accepted from one request trailer frame.
pub(crate) const MAX_REQUEST_TRAILER_ENTRIES: usize = 64;
/// Maximum length of a single request trailer name.
const MAX_REQUEST_TRAILER_NAME_BYTES: usize = 128;
/// Maximum length of a single request trailer value.
const MAX_REQUEST_TRAILER_VALUE_BYTES: usize = 4096;
/// Bytes a request trailer line spends beyond its name and value in the
/// minimal wire form `name:value\r\n` — the colon plus CRLF. Optional
/// whitespace around the value is not counted, because the parser trims it.
const CANONICAL_TRAILER_LINE_OVERHEAD_BYTES: usize = 3;

const ERR_TRAILER_COMPRESSED: &str =
    "compressed gRPC-Web request trailer frames are not defined by the protocol";
const ERR_TRAILER_WITHOUT_MESSAGE: &str =
    "gRPC-Web request trailer frame without a preceding message frame";
const ERR_TRAILER_NOT_FINAL: &str =
    "gRPC-Web request trailer frame must be the last frame in the body";
const ERR_TRAILER_BLOCK_TOO_LARGE: &str = "gRPC-Web request trailer block is too large";
const ERR_TRAILER_BLOCK_EMPTY: &str = "gRPC-Web request trailer frame carries no trailer metadata";
const ERR_TRAILER_LINE_UNTERMINATED: &str = "gRPC-Web request trailer line is not CRLF-terminated";
const ERR_TRAILER_LINE_MALFORMED: &str = "malformed gRPC-Web request trailer line";
const ERR_TRAILER_PSEUDO_HEADER: &str =
    "gRPC-Web request trailer frame must not carry a pseudo-header";
const ERR_TRAILER_NAME_INVALID: &str = "invalid gRPC-Web request trailer name";
const ERR_TRAILER_NAME_FORBIDDEN: &str =
    "gRPC-Web request trailer name is not allowed at end of stream";
const ERR_TRAILER_NAME_TOO_LONG: &str = "gRPC-Web request trailer name is too long";
const ERR_TRAILER_VALUE_INVALID: &str = "invalid gRPC-Web request trailer value";
const ERR_TRAILER_VALUE_TOO_LONG: &str = "gRPC-Web request trailer value is too long";
const ERR_TRAILER_BIN_VALUE_INVALID: &str = "gRPC-Web request binary trailer value is not base64";
const ERR_TRAILER_TOO_MANY_ENTRIES: &str = "too many gRPC-Web request trailer entries";
const ERR_TRAILER_STAGING_FAILED: &str = "failed to stage validated gRPC-Web request trailers";
const ERR_TEXT_BODY_NOT_BASE64: &str = "gRPC-Web text request body is not valid base64";
const ERR_TRANSLATION_STATE_INVALID: &str = "gRPC-Web translation state is missing or malformed";
/// Latched (never sent to the client) when the request-decode budget cannot
/// admit a text body's decoded size; the final hook answers it with the
/// gateway's request-inspection capacity terminal, not a client `400`.
const ERR_TEXT_DECODE_CAPACITY: &str = "gRPC-Web text request decode refused by the decode budget";

/// A validated terminal trailer frame split off a gRPC-Web request body.
pub(crate) struct RequestTrailerFrame {
    /// Offset where the trailer frame starts — i.e. the exclusive end of the
    /// backend-bound message-frame bytes.
    pub(crate) data_end: usize,
    /// Validated `(lowercase name, value)` pairs in wire order. Duplicate names
    /// are preserved as separate entries (gRPC multi-value metadata).
    pub(crate) trailers: Vec<(String, String)>,
}

/// Split and validate a terminal gRPC-Web trailer frame from a decoded request
/// body.
///
/// Returns `Ok(None)` when the body carries no trailer frame, including when it
/// is structurally malformed in a way that is not trailer-specific (short
/// header, truncated payload, unknown flag). Those defects stay the property of
/// [`validate_grpc_web_request_frames`], which owns their diagnostics and runs
/// on the same bytes immediately afterwards — reporting them twice, in two
/// wordings, is how the two validators would drift.
///
/// Everything trailer-specific fails closed here with a field-specific message:
///
/// * `0x81` (`Compressed-Flag` set on a trailer frame) has no meaning in the
///   gRPC-Web wire format — the trailer block is never message-encoded — so it
///   is refused rather than guessed at.
/// * A trailer frame that is not the FINAL frame is refused. This is the single
///   check that covers DATA-after-trailers and a second trailer frame: after a
///   valid trailer frame the parse must land exactly on the end of the buffer.
/// * A trailer frame with no preceding message frame is refused, keeping the
///   pre-existing "a request body is at least one message" contract intact
///   rather than dispatching a trailers-only upload the envelope validator
///   would then reject as an empty body.
pub(crate) fn split_request_trailer_frame(
    data: &[u8],
) -> Result<Option<RequestTrailerFrame>, &'static str> {
    let mut pos = 0usize;
    let mut data_frames = 0usize;
    while pos < data.len() {
        if data.len() - pos < 5 {
            return Ok(None);
        }
        let flag = data[pos];
        let declared =
            u32::from_be_bytes([data[pos + 1], data[pos + 2], data[pos + 3], data[pos + 4]]);
        let Ok(payload_len) = usize::try_from(declared) else {
            return Ok(None);
        };
        let header_end = pos + 5;
        // Compare against the REMAINING bytes so a 4 GiB declared length cannot
        // wrap on a 32-bit target.
        if payload_len > data.len() - header_end {
            return Ok(None);
        }
        match flag {
            GRPC_FRAME_DATA | GRPC_FRAME_DATA_COMPRESSED => {
                data_frames += 1;
                pos = header_end + payload_len;
                continue;
            }
            GRPC_FRAME_TRAILER_COMPRESSED => return Err(ERR_TRAILER_COMPRESSED),
            GRPC_FRAME_TRAILER => {}
            _ => return Ok(None),
        }
        if data_frames == 0 {
            return Err(ERR_TRAILER_WITHOUT_MESSAGE);
        }
        if payload_len > MAX_REQUEST_TRAILER_BLOCK_BYTES {
            return Err(ERR_TRAILER_BLOCK_TOO_LARGE);
        }
        if header_end + payload_len != data.len() {
            return Err(ERR_TRAILER_NOT_FINAL);
        }
        let trailers = parse_request_trailer_block(&data[header_end..])?;
        return Ok(Some(RequestTrailerFrame {
            data_end: pos,
            trailers,
        }));
    }
    Ok(None)
}

/// Parse the `name: value\r\n` block carried by a request trailer frame.
///
/// The grammar is total and strict: every line must be CRLF-terminated, must
/// contain a colon, and must survive the gRPC Custom-Metadata name charset and
/// ASCII-Value checks the response direction already applies. A bare CR or LF,
/// a leading `:`, whitespace around the name, an over-long name/value, or more
/// than [`MAX_REQUEST_TRAILER_ENTRIES`] entries fails the whole frame — a
/// partially accepted trailer block is exactly the shape a smuggling attempt
/// wants.
fn parse_request_trailer_block(payload: &[u8]) -> Result<Vec<(String, String)>, &'static str> {
    if payload.is_empty() {
        return Err(ERR_TRAILER_BLOCK_EMPTY);
    }
    let mut trailers: Vec<(String, String)> = Vec::new();
    let mut rest = payload;
    while !rest.is_empty() {
        let Some(eol) = rest.windows(2).position(|window| window == b"\r\n") else {
            return Err(ERR_TRAILER_LINE_UNTERMINATED);
        };
        let (line, tail) = rest.split_at(eol);
        rest = &tail[2..];
        if line.is_empty() {
            return Err(ERR_TRAILER_LINE_MALFORMED);
        }
        // A bare CR or LF inside a line would let one wire line present itself
        // as two field lines to a lenient downstream parser.
        if line.iter().any(|byte| *byte == b'\r' || *byte == b'\n') {
            return Err(ERR_TRAILER_LINE_MALFORMED);
        }
        if line[0] == b':' {
            return Err(ERR_TRAILER_PSEUDO_HEADER);
        }
        let Some(colon) = line.iter().position(|byte| *byte == b':') else {
            return Err(ERR_TRAILER_LINE_MALFORMED);
        };
        let (raw_name, raw_value) = line.split_at(colon);
        let raw_value = &raw_value[1..];
        if raw_name.len() > MAX_REQUEST_TRAILER_NAME_BYTES {
            return Err(ERR_TRAILER_NAME_TOO_LONG);
        }
        if raw_value.len() > MAX_REQUEST_TRAILER_VALUE_BYTES {
            return Err(ERR_TRAILER_VALUE_TOO_LONG);
        }
        let Ok(name) = std::str::from_utf8(raw_name) else {
            return Err(ERR_TRAILER_NAME_INVALID);
        };
        // `name : value` is a smuggling shape, not a field line (RFC 9110 §5.1).
        if name.bytes().any(|byte| byte == b' ' || byte == b'\t') {
            return Err(ERR_TRAILER_NAME_INVALID);
        }
        let name = name.to_ascii_lowercase();
        if !is_grpc_metadata_name(&name) {
            return Err(ERR_TRAILER_NAME_INVALID);
        }
        if is_forbidden_grpc_web_request_trailer_name(&name) {
            return Err(ERR_TRAILER_NAME_FORBIDDEN);
        }
        let Ok(value) = std::str::from_utf8(raw_value) else {
            return Err(ERR_TRAILER_VALUE_INVALID);
        };
        let value = value.trim_matches(|ch| ch == ' ' || ch == '\t');
        if !is_valid_trailer_value(value) {
            return Err(ERR_TRAILER_VALUE_INVALID);
        }
        if name.ends_with("-bin") && !is_base64_metadata_value(value) {
            return Err(ERR_TRAILER_BIN_VALUE_INVALID);
        }
        trailers.push((name, value.to_string()));
        if trailers.len() > MAX_REQUEST_TRAILER_ENTRIES {
            return Err(ERR_TRAILER_TOO_MANY_ENTRIES);
        }
    }
    if trailers.is_empty() {
        return Err(ERR_TRAILER_BLOCK_EMPTY);
    }
    Ok(trailers)
}

/// Request-side counterpart to [`is_forbidden_grpc_web_trailer_name`].
///
/// End-of-stream metadata must not be able to restate anything the gateway has
/// already decided or forwarded: connection/framing control, initial-only gRPC
/// call parameters, response terminal status, credentials and gateway identity
/// assertions that authentication and authorization already consumed from the
/// header block, or Ferrum-owned forwarding identity (`X-Forwarded-*` and RFC
/// 7239 `Forwarded`). The initial header block already carries the
/// gateway-authored forwarding identity; a trailer must not restate or
/// contradict it for backends that read trailing metadata. The shared backend
/// request-trailer predicate rejects `Forwarded` unconditionally even when
/// primary generation is disabled on a route — trailer parsing has no config
/// object, and failing closed is correct.
#[inline]
fn is_forbidden_grpc_web_request_trailer_name(name: &str) -> bool {
    name.starts_with(':')
        || is_internal_grpc_web_bridge_header(name)
        || field_names_equivalent_for_backends(name, HEADER_GRPC_WEB_MODE)
        || is_forbidden_backend_request_trailer_name(name)
}

/// Whether a `-bin` gRPC metadata value is base64, with or without padding.
///
/// The gRPC wire spec permits producers to omit padding on binary metadata, so
/// both dialects are accepted; anything else is refused rather than forwarded
/// as an unreadable binary field.
///
/// A repeated binary metadata field may also arrive comma-COALESCED
/// (`x-bin: YQ==,Yg==`), which PROTOCOL-HTTP2 defines as equivalent to the
/// repeated form: a receiver splits on `,` before base64-decoding each member.
/// Validating the joined string as ONE base64 blob rejected that legal shape,
/// so each member is checked independently — with optional surrounding OWS,
/// which the same grammar allows around a list member. An empty member is still
/// refused: it decodes to nothing and only exists as a trailing/duplicated
/// separator.
pub(crate) fn is_base64_metadata_value(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    value.split(',').all(|member| {
        base64_metadata_member_is_valid(member.trim_matches(|ch| ch == ' ' || ch == '\t'))
    })
}

/// One member of a (possibly comma-coalesced) binary metadata value.
fn base64_metadata_member_is_valid(member: &str) -> bool {
    !member.is_empty()
        && (BASE64.decode(member).is_ok()
            || base64::engine::general_purpose::STANDARD_NO_PAD
                .decode(member)
                .is_ok())
}

/// Remove a gRPC-Web request-trailer staging key from a transaction-log
/// metadata projection.
///
/// The validated request trailer block is request-private TYPED state
/// ([`StagedRequestTrailers`] on the request context) and is never written to
/// `ctx.metadata`, so it cannot reach a log sink through the metadata map.
/// [`META_GRPC_WEB_REQUEST_TRAILERS`] stays a reserved, log-omitted key anyway,
/// so a value any plugin plants under that name (application trailing metadata
/// may carry credentials) is OMITTED from every summary rather than redacted by
/// outer-key name matching. `metadata_redaction::is_internal_only_metadata_key`
/// classifies the same key so a custom log schema cannot project it back either.
pub(crate) fn redact_internal_log_metadata<MS: std::hash::BuildHasher>(
    metadata: &mut HashMap<String, String, MS>,
) {
    metadata.remove(META_GRPC_WEB_REQUEST_TRAILERS);
}

/// The validated request trailer block the translation owner split off a
/// gRPC-Web request body, as request-private typed state.
///
/// The owner strips the terminal trailer frame from the backend-bound body, so
/// from that point this record is the ONLY representation of those trailers.
/// It therefore lives on the request context rather than in `ctx.metadata`:
/// metadata is writable by every plugin, and a later hook deleting or
/// rewriting a metadata entry would otherwise make dispatch send the DATA
/// without the trailers it already removed. Only this module can populate it
/// (the inner value is private and built solely from entries that passed
/// [`validated_request_trailer_map`]); the H1/H2 body-hook context adopts it
/// back onto the live context, and every gRPC dispatch path — first attempt
/// and retry replay, H1/H2 and H3 — reads it through
/// [`staged_request_trailers`].
#[derive(Clone, Default)]
pub(crate) struct StagedRequestTrailers(Option<std::sync::Arc<http::HeaderMap>>);

/// Application trailing metadata may carry credentials, so a `Debug` rendering
/// of the request context reports only how many trailers are staged.
impl std::fmt::Debug for StagedRequestTrailers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StagedRequestTrailers")
            .field("entries", &self.0.as_ref().map(|map| map.len()))
            .finish()
    }
}

impl StagedRequestTrailers {
    /// Stage a validated trailer block, or `None` when an entry fails the
    /// dispatch-time revalidation (which an admitted block never does).
    pub(crate) fn from_validated_pairs(trailers: Vec<(String, String)>) -> Option<Self> {
        validated_request_trailer_map(trailers).map(|map| Self(Some(std::sync::Arc::new(map))))
    }
}

/// The native HTTP/2 request trailers a gRPC dispatch sends for this request:
/// the owner-validated block split off a gRPC-Web body, or `None` when the
/// request carried no trailer frame. Read from typed request state, never from
/// plugin-writable metadata, so a hook cannot delete or forge them.
pub(crate) fn staged_request_trailers(staged: &StagedRequestTrailers) -> Option<http::HeaderMap> {
    staged.0.as_deref().cloned()
}

/// Build the native trailer map for a request trailer block, re-checking every
/// entry against the same rules [`parse_request_trailer_block`] admitted it
/// under (defense in depth: the map becomes an HTTP/2 header block the backend
/// holds decoded). Any anomaly answers `None`, which the owner turns into a
/// request refusal rather than a dispatch without trailers.
fn validated_request_trailer_map(trailers: Vec<(String, String)>) -> Option<http::HeaderMap> {
    if trailers.is_empty() || trailers.len() > MAX_REQUEST_TRAILER_ENTRIES {
        return None;
    }
    let mut map = http::HeaderMap::with_capacity(trailers.len());
    let mut reconstructed_wire_bytes = 0usize;
    for (name, value) in trailers {
        // Measure the CANONICAL minimal wire form, `name:value\r\n`. Admission
        // bounds the received block, whose every line spells at least that
        // much (the space after the colon is optional OWS the parser trims), so
        // a block `split_request_trailer_frame` admitted can never exceed this
        // bound here. Counting a mandatory `: ` separator instead overcounted
        // one byte per line and refused full-size admitted blocks.
        reconstructed_wire_bytes = reconstructed_wire_bytes
            .checked_add(name.len())?
            .checked_add(value.len())?
            .checked_add(CANONICAL_TRAILER_LINE_OVERHEAD_BYTES)?;
        if !is_grpc_metadata_name(&name)
            || is_forbidden_grpc_web_request_trailer_name(&name)
            || name.len() > MAX_REQUEST_TRAILER_NAME_BYTES
            || value.len() > MAX_REQUEST_TRAILER_VALUE_BYTES
            || reconstructed_wire_bytes > MAX_REQUEST_TRAILER_BLOCK_BYTES
            || !is_valid_trailer_value(&value)
            || (name.ends_with("-bin") && !is_base64_metadata_value(&value))
        {
            return None;
        }
        let header_name = HeaderName::from_bytes(name.as_bytes()).ok()?;
        let header_value = crate::util::http_headers::header_value_from_text(&value).ok()?;
        map.append(header_name, header_value);
    }
    Some(map)
}

/// Whether `data` is a gRPC-Web **text**-mode body: standard base64 whose decoded
/// octets are exactly a complete gRPC-Web binary frame sequence.
///
/// Text mode base64-encodes the whole framed body, so its wire bytes are ASCII
/// and [`binary_frames_are_complete`] cannot recognize them directly. The cheap
/// alphabet/length pre-scan runs first so an ordinary JSON document — whose
/// leading `{`, `[`, or `"` is outside the base64 alphabet — never reaches the
/// decoder. As with the binary case there is no collision to worry about: a body
/// that base64-decodes to valid frames is not a JSON document a field rule could
/// have redacted.
///
/// The encoding is walked segment-wise, with the same grammar as
/// [`decode_grpc_web_text_body`], because a text-mode producer may flush — and
/// therefore pad — at frame or chunk boundaries, so in-stream `=` is valid
/// rather than a defect.
///
/// Reachable ONLY through [`GrpcFramingRepresentation::WebText`]. A native or
/// binary gRPC-Web response body is not base64, so base64-shaped bytes there are
/// an unprovable representation rather than framing.
///
/// The check never materializes the decoded body: each base64 segment is decoded
/// a bounded chunk at a time into a stack buffer and fed to an incremental copy
/// of the [`binary_frames_are_complete`] grammar (issue #7811). Decoding the
/// whole body first allocated three quarters of its size outside any buffer
/// budget just to answer yes or no.
fn bytes_are_grpc_web_text_frames(data: &[u8]) -> bool {
    let mut frames = IncrementalFrameGrammar::new(true);
    let mut chunk_out = [0u8; GRPC_WEB_TEXT_VALIDATE_CHUNK / 4 * 3];
    let walked = walk_grpc_web_text_segments(data, |segment| {
        for chunk in segment.chunks(GRPC_WEB_TEXT_VALIDATE_CHUNK) {
            let decoded_len = BASE64.decode_slice(chunk, &mut chunk_out).ok()?;
            if !frames.feed(chunk_out.get(..decoded_len)?) {
                return None;
            }
        }
        Some(())
    });
    walked.is_some() && frames.is_complete()
}

/// Base64 characters decoded per step by [`bytes_are_grpc_web_text_frames`].
/// A multiple of four, so every chunk but a segment's last is whole unpadded
/// groups and decodes exactly as the same bytes would inside the segment.
const GRPC_WEB_TEXT_VALIDATE_CHUNK: usize = 4096;

/// [`binary_frames_are_complete`] over input that arrives in pieces.
///
/// Same grammar and verdicts: every frame needs a flag byte the mode admits and
/// a length that the remaining bytes cover, a trailer frame must be the final
/// byte of input, and at least one frame is required. `feed` answers `false` as
/// soon as the bytes seen so far can no longer be a valid sequence.
struct IncrementalFrameGrammar {
    trailer_frame_allowed: bool,
    header: [u8; 5],
    header_len: usize,
    /// Payload bytes still owed by the current frame, once its header is read.
    payload_remaining: Option<u64>,
    current_is_trailer: bool,
    frames: usize,
    /// A trailer frame completed: nothing may follow it.
    terminated: bool,
}

impl IncrementalFrameGrammar {
    fn new(trailer_frame_allowed: bool) -> Self {
        Self {
            trailer_frame_allowed,
            header: [0; 5],
            header_len: 0,
            payload_remaining: None,
            current_is_trailer: false,
            frames: 0,
            terminated: false,
        }
    }

    fn feed(&mut self, mut bytes: &[u8]) -> bool {
        while !bytes.is_empty() {
            if self.terminated {
                return false;
            }
            match self.payload_remaining {
                Some(remaining) => {
                    let available = bytes.len() as u64;
                    let take = remaining.min(available);
                    // `take <= bytes.len()`, so the conversion cannot fail.
                    let take_usize = usize::try_from(take).unwrap_or(bytes.len());
                    bytes = &bytes[take_usize..];
                    let left = remaining - take;
                    if left == 0 {
                        self.finish_frame();
                    } else {
                        self.payload_remaining = Some(left);
                    }
                }
                None => {
                    let need = 5 - self.header_len;
                    let take = need.min(bytes.len());
                    self.header[self.header_len..self.header_len + take]
                        .copy_from_slice(&bytes[..take]);
                    self.header_len += take;
                    bytes = &bytes[take..];
                    if self.header_len < 5 {
                        continue;
                    }
                    let is_trailer = match self.header[0] {
                        GRPC_FRAME_DATA | GRPC_FRAME_DATA_COMPRESSED => false,
                        GRPC_FRAME_TRAILER | GRPC_FRAME_TRAILER_COMPRESSED => true,
                        _ => return false,
                    };
                    if is_trailer && !self.trailer_frame_allowed {
                        return false;
                    }
                    let length = u32::from_be_bytes([
                        self.header[1],
                        self.header[2],
                        self.header[3],
                        self.header[4],
                    ]);
                    self.header_len = 0;
                    self.current_is_trailer = is_trailer;
                    if length == 0 {
                        self.finish_frame();
                    } else {
                        self.payload_remaining = Some(u64::from(length));
                    }
                }
            }
        }
        true
    }

    fn finish_frame(&mut self) {
        self.payload_remaining = None;
        self.frames += 1;
        if self.current_is_trailer {
            self.terminated = true;
        }
    }

    /// Whether the input fed so far ends exactly on a frame boundary after at
    /// least one frame.
    fn is_complete(&self) -> bool {
        self.frames > 0 && self.header_len == 0 && self.payload_remaining.is_none()
    }
}

fn is_base64_alphabet(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/'
}

/// Decode a gRPC-Web **text** body that may be a CONCATENATION of independently
/// padded base64 segments, or `None` when the bytes are not a total base64 parse.
///
/// A text-mode producer is free to flush at frame or chunk boundaries, and every
/// flush emits its own complete base64 run — trailing `=` padding included. So a
/// valid text body is `segment+`, where a segment ends at the first group that
/// carries padding, and interior `=` is ordinary in-stream padding rather than
/// corruption. Demanding ONE padded run (strip a single trailing `=`/`==`, then
/// reject any remaining `=`) misclassified those bodies as unframed; with a
/// response body rule configured, the representation gate then claimed a real
/// gRPC-Web reply it could not parse as a document and replaced it with a `502`.
///
/// The parse stays TOTAL, which is what keeps the gate fail-closed: the length
/// must be a whole number of 4-character groups, padding may appear only in a
/// group's last two positions (and `=` in the third position forces `=` in the
/// fourth), every other character must be in the standard alphabet, and each
/// segment must itself decode. Anything else answers `None`, leaving the body
/// claimed. A JSON document still never reaches the decoder — `{`, `[`, and `"`
/// are outside the alphabet, so the very first group rejects.
pub(crate) fn decode_grpc_web_text_body(data: &[u8]) -> Option<Vec<u8>> {
    if data.is_empty() || !data.len().is_multiple_of(4) {
        return None;
    }

    // Every segment decodes straight into this one output buffer. A segment of
    // `n` characters decodes to at most `n / 4 * 3` bytes, so the whole-body
    // bound below always leaves room for the segment being decoded, and a
    // client that pads every group (one segment per four characters) costs no
    // per-segment allocation — only the linear decode itself.
    let mut decoded = vec![0u8; data.len() / 4 * 3];
    let mut written = 0usize;
    walk_grpc_web_text_segments(data, |segment| {
        written = decode_grpc_web_text_segment(segment, &mut decoded, written)?;
        Some(())
    })?;
    decoded.truncate(written);
    Some(decoded)
}

/// Split a gRPC-Web text body into its independently padded base64 segments,
/// calling `on_segment` with each in order, or `None` when the bytes are not a
/// total parse (see [`decode_grpc_web_text_body`] for the grammar) or
/// `on_segment` refuses one.
///
/// The structural checks run here; `on_segment` is responsible for decoding the
/// segment and surfaces a decode failure as `None`.
fn walk_grpc_web_text_segments(
    data: &[u8],
    mut on_segment: impl FnMut(&[u8]) -> Option<()>,
) -> Option<()> {
    if data.is_empty() || !data.len().is_multiple_of(4) {
        return None;
    }
    let mut segment_start = 0usize;
    let mut pos = 0usize;
    while pos < data.len() {
        let group = &data[pos..pos + 4];
        if !is_base64_alphabet(group[0]) || !is_base64_alphabet(group[1]) {
            return None;
        }
        let padded = match (group[2], group[3]) {
            (b'=', b'=') => true,
            // `=` in the third position is padding, so the fourth must be `=`
            // too. `A=BC` is not a base64 group in any dialect.
            (b'=', _) => return None,
            (third, b'=') if is_base64_alphabet(third) => true,
            (third, fourth) if is_base64_alphabet(third) && is_base64_alphabet(fourth) => false,
            _ => return None,
        };
        pos += 4;
        if padded {
            // Padding closes this flush. Decode it on its own so the next group,
            // if any, is read as a fresh segment rather than as trailing garbage.
            on_segment(&data[segment_start..pos])?;
            segment_start = pos;
        }
    }
    if segment_start < data.len() {
        on_segment(&data[segment_start..])?;
    }
    Some(())
}

/// Decode one base64 segment into `output[written..]`, returning the new
/// write offset, or `None` when the segment is not valid base64 (or, which the
/// caller's sizing rules out, does not fit).
fn decode_grpc_web_text_segment(
    segment: &[u8],
    output: &mut [u8],
    written: usize,
) -> Option<usize> {
    let room = output.get_mut(written..)?;
    let decoded_len = BASE64.decode_slice(segment, room).ok()?;
    written.checked_add(decoded_len)
}

/// Returns a header map with `content-type: application/grpc` for gRPC error responses.
fn grpc_content_type_header() -> HashMap<String, String> {
    let mut h = HashMap::new();
    h.insert("content-type".to_string(), "application/grpc".to_string());
    h
}

/// Provenance context for building a gRPC-Web trailer frame from a response.
///
/// Groups the backend trailer provenance that `transform_grpc_web_response_body`
/// forwards to `build_trailer_frame_with_full_provenance`, keeping the
/// provenance boundary explicit at the transform entry point.
struct TrailerFrameProvenance<'a> {
    http_status: Option<u16>,
    trailer_name_allowlist: Option<&'a HashSet<String>>,
    shadowed_trailers: Option<&'a HashMap<String, [String; 2]>>,
    policy_state: Option<&'a BufferedInitialResponseHeaderPolicyState>,
}

pub struct GrpcWebPlugin {
    /// Process-unique id for this constructed instance. Stored in typed request
    /// state (`PluginRequestState::grpc_web_owner_instance_id`) for ownership
    /// checks and folded into namespaced metadata keys so two co-located
    /// instances never share staging or suppress each other.
    instance_id: u64,
    instance_id_str: String,
    /// `grpc_web.instance.{id}.mode` — per-instance copy of the claimed mode.
    instance_mode_key: String,
    /// `grpc_web.instance.{id}.native_ct` — per-instance copy of the native
    /// gRPC `Content-Type` this instance rewrote the request to, including the
    /// preserved message-format suffix.
    instance_native_ct_key: String,
    expose_headers: Vec<String>,
    expose_headers_value: String,
    /// Budget the text-mode request decode is charged to before it allocates.
    /// Production binds the process-global request-decode budget; tests bind
    /// an isolated one.
    request_decode_budget: BudgetRef<'static>,
}

impl GrpcWebPlugin {
    pub fn new(config: &Value) -> Result<Self, String> {
        // Require an explicit object. `null` is not an alias
        // for `{}` — omit the plugin or pass `{}` / a full object instead.
        let object = config
            .as_object()
            .ok_or_else(|| "grpc_web: config must be an object".to_string())?;
        reject_unknown_keys(
            object,
            "config",
            GRPC_WEB_CONFIG_KEYS,
            "grpc_web: `config`: ",
        )?;

        let mut expose_headers = BASE_EXPOSE_HEADERS
            .iter()
            .map(|header| (*header).to_string())
            .collect::<Vec<_>>();
        expose_headers.extend(parse_expose_headers(config)?);
        let expose_headers_value = expose_headers.join(", ");

        let instance_id = INSTANCE_ID_COUNTER.fetch_add(1, Ordering::Relaxed);
        let instance_id_str = instance_id.to_string();
        let instance_mode_key = format!("{INSTANCE_META_PREFIX}{instance_id}.mode");
        let instance_native_ct_key = format!("{INSTANCE_META_PREFIX}{instance_id}.native_ct");

        Ok(Self {
            instance_id,
            instance_id_str,
            instance_mode_key,
            instance_native_ct_key,
            expose_headers,
            expose_headers_value,
            request_decode_budget: BudgetRef::request_decode(),
        })
    }

    /// Charge this instance's text-mode request decode to `budget` instead of
    /// the process-global request-decode budget. Test-only binding.
    #[doc(hidden)]
    pub(crate) fn bind_request_decode_budget_for_test(&mut self, budget: BudgetRef<'static>) {
        self.request_decode_budget = budget;
    }

    fn is_translation_owner(&self, ctx: &RequestContext) -> bool {
        ctx.plugin_state()
            .and_then(|state| state.grpc_web_owner_instance_id)
            == Some(self.instance_id)
    }

    /// Mode for the owned translation. Both the namespaced owner value and the
    /// shared proxy/H3 marker must be present and equal; missing or divergent
    /// staging fails closed instead of borrowing another instance's state.
    fn owned_translation_mode<'a>(&self, ctx: &'a RequestContext) -> Option<&'a str> {
        let owned = ctx.metadata.get(&self.instance_mode_key)?.as_str();
        let shared = ctx.metadata.get(META_GRPC_WEB_MODE)?.as_str();
        if owned != shared {
            return None;
        }
        match owned {
            "text" | "binary" => Some(owned),
            _ => None,
        }
    }

    /// Latch a terminal request-translation failure for the owner's final
    /// request-body hook, and mark the request translated so no later pass can
    /// re-run the decode/split or overwrite the diagnostic. The body transform
    /// cannot reject on its own; leaving the body untouched instead would let
    /// the untranslated bytes reach the envelope validator, which judges only
    /// native framing.
    fn latch_request_translation_error(&self, ctx: &mut RequestContext, error: &'static str) {
        ctx.metadata.insert(
            META_GRPC_WEB_REQUEST_TRAILER_ERROR.to_string(),
            error.to_string(),
        );
        ctx.metadata.insert(
            META_GRPC_WEB_REQUEST_DECODED.to_string(),
            self.instance_id_str.clone(),
        );
    }

    /// Native gRPC `Content-Type` this instance staged for its owned
    /// translation, re-validated before use.
    ///
    /// `ctx.metadata` is plugin-writable, so the staged string is accepted only
    /// when it still parses as a native gRPC media type. Anything else falls
    /// back to the bare `application/grpc` the request was already rewritten to
    /// rather than planting an arbitrary value on the backend request.
    fn owned_native_content_type<'a>(&self, ctx: &'a RequestContext) -> Option<&'a str> {
        let staged = ctx.metadata.get(&self.instance_native_ct_key)?.as_str();
        crate::proxy::backend_dispatch::is_native_grpc_content_type(staged.as_bytes())
            .then_some(staged)
    }

    fn merge_expose_headers(&self, response_headers: &mut HashMap<String, String>) {
        let combined = match response_headers.get("access-control-expose-headers") {
            Some(existing) => {
                let mut out = existing.clone();
                for h in &self.expose_headers {
                    if !existing
                        .split(',')
                        .any(|tok| tok.trim().eq_ignore_ascii_case(h))
                    {
                        out.push_str(", ");
                        out.push_str(h);
                    }
                }
                out
            }
            None => self.expose_headers_value.clone(),
        };
        response_headers.insert("access-control-expose-headers".to_string(), combined);
    }

    /// Frame a gRPC-Web response body inside a `ceiling`-bounded sink.
    ///
    /// The output is the input plus one trailer frame (and, in text mode, the
    /// base64 armouring of both), so it has a finite bound derived from bytes
    /// that are already charged — but the bound is ENFORCED rather than assumed:
    /// every append goes through the sink, which refuses the write that would
    /// carry the buffer past the retained ceiling instead of allocating it
    /// (GHSA-pwcm-6rh8-f2gh). A ceiling refusal returns
    /// [`crate::plugins::BoundedResponseBodyConstruction::CapacityRefused`];
    /// ordinary ineligibility / integrity failures stay
    /// [`crate::plugins::BoundedResponseBodyConstruction::Unchanged`].
    fn transform_grpc_web_response_body(
        &self,
        body: &[u8],
        _content_type: Option<&str>,
        response_headers: &HashMap<String, String>,
        provenance: TrailerFrameProvenance,
        ceiling: usize,
    ) -> (
        crate::plugins::BoundedResponseBodyConstruction,
        Option<GrpcWebTerminal>,
    ) {
        use crate::plugins::BoundedResponseBodyConstruction;

        // Only transform if response content-type is gRPC-Web (set by after_proxy)
        let Some(ct) = response_headers.get("content-type") else {
            return (BoundedResponseBodyConstruction::Unchanged, None);
        };
        if !is_grpc_web_content_type(ct) {
            return (BoundedResponseBodyConstruction::Unchanged, None);
        }

        let is_text = is_grpc_web_text(ct);

        // A trailer frame the backend wrote into its native message stream
        // would be read by the client as the call's trailers, ahead of the
        // governed frame appended below. Refuse the body; the owner treats
        // this as a fail-closed construction failure.
        if backend_body_carries_trailer_frame(body) {
            crate::warn_sampled!(
                plugin = "grpc_web",
                instance = %self.instance_id_str,
                "Refusing gRPC-Web translation: backend body carries a trailer frame"
            );
            return (BoundedResponseBodyConstruction::Unchanged, None);
        }

        // Build the gRPC-Web response:
        // 1. Keep existing data frames from the body
        // 2. Append a trailer frame with gRPC status metadata
        //
        // Text mode base64-expands by 4/3, so the BINARY pre-image is measured
        // under the base64 pre-image of the ceiling while the armoured bytes are
        // written straight into a sink bounded by the ceiling itself. Nothing
        // holds a second complete copy of the encoded replacement.
        let binary_ceiling = if is_text { ceiling / 4 * 3 } else { ceiling };
        use crate::proxy::response_buffer_budget::BoundedResponseBodySink;

        // The trailer payload is emitted TWICE and retained neither time
        // (GHSA-pwcm-6rh8-f2gh). The frame header declares the payload length,
        // so the length must be known before the payload can be written; the
        // counting pass below establishes it under the room the data frames and
        // the frame header leave, WITHOUT holding a single trailer value, and
        // the writing pass then emits the payload straight into the final
        // bounded destination (the binary sink, or the base64 encoder streaming
        // into the text sink). Neither a complete trailer payload nor a complete
        // binary preimage is ever resident beside the output.
        //
        // When the backend omitted a valid grpc-status, the writer synthesizes
        // from the stashed HTTP status (official client mapping). Provenance
        // (when recorded) keeps initial-header-only fields out of the body
        // trailer block. Both passes read the same immutable header map, so they
        // produce identical bytes; the written length is re-checked below
        // anyway, so a disagreement fails closed instead of shipping a frame
        // whose declared length lies.
        let Some(payload_ceiling) = binary_ceiling
            .checked_sub(body.len())
            .and_then(|room| room.checked_sub(GRPC_FRAME_HEADER_BYTES))
        else {
            return (BoundedResponseBodyConstruction::CapacityRefused, None);
        };
        // Select, order, and resolve the trailer fields once; the counting and
        // writing passes both replay this plan, so they emit identical bytes
        // without re-deriving the candidate list per pass.
        let trailer_plan = TrailerFramePlan::new(
            response_headers,
            provenance.http_status,
            provenance.trailer_name_allowlist,
            provenance.shadowed_trailers,
            provenance.policy_state,
        );
        let emitted_terminal = trailer_plan.emitted_terminal();
        let mut counted = CountingTrailerPayloadSink::with_ceiling(payload_ceiling);
        if !trailer_plan.write(&mut counted) {
            return (BoundedResponseBodyConstruction::CapacityRefused, None);
        }
        let payload_len_usize = counted.len;
        let Some(payload_len) = u32::try_from(payload_len_usize).ok() else {
            return (BoundedResponseBodyConstruction::CapacityRefused, None);
        };
        let mut frame_header = [0u8; GRPC_FRAME_HEADER_BYTES];
        frame_header[0] = GRPC_FRAME_TRAILER;
        frame_header[1..].copy_from_slice(&payload_len.to_be_bytes());
        let binary_len = body.len() + frame_header.len() + payload_len_usize;

        let mut output = BoundedResponseBodySink::with_ceiling(ceiling);
        if is_text {
            // Stream the base64 armouring straight into the bounded sink from
            // the FIRST encoded byte: the encoder writes through the ceiling, so
            // neither the binary concatenation nor a complete encoded `String`
            // is ever materialised beside the output.
            let engine = BASE64;
            {
                use std::io::Write;
                let mut encoder = base64::write::EncoderWriter::new(&mut output, &engine);
                if encoder.write_all(body).is_err() || encoder.write_all(&frame_header).is_err() {
                    return (BoundedResponseBodyConstruction::CapacityRefused, None);
                }
                if !trailer_plan.write(&mut WriterTrailerPayloadSink(&mut encoder)) {
                    return (BoundedResponseBodyConstruction::CapacityRefused, None);
                }
                if encoder.finish().is_err() {
                    return (BoundedResponseBodyConstruction::CapacityRefused, None);
                }
            }
            let Some(encoded) = output.finish() else {
                return (BoundedResponseBodyConstruction::CapacityRefused, None);
            };
            // Padded standard base64 is a pure function of the preimage length,
            // so this proves the writing pass emitted exactly the payload the
            // counting pass declared in the frame header.
            let Some(expected_len) = binary_len.div_ceil(3).checked_mul(4) else {
                return (BoundedResponseBodyConstruction::CapacityRefused, None);
            };
            if encoded.len() != expected_len {
                return (BoundedResponseBodyConstruction::Unchanged, None);
            }
            debug!(
                plugin = "grpc_web",
                instance = %self.instance_id_str,
                binary_len,
                encoded_len = encoded.len(),
                "Base64-encoded gRPC-Web text response body"
            );
            (
                BoundedResponseBodyConstruction::Replaced(encoded),
                Some(emitted_terminal),
            )
        } else {
            for segment in [body, &frame_header[..]] {
                if !output.push(segment) {
                    return (BoundedResponseBodyConstruction::CapacityRefused, None);
                }
            }
            if !trailer_plan.write(&mut output) {
                return (BoundedResponseBodyConstruction::CapacityRefused, None);
            }
            if output.len() != binary_len {
                return (BoundedResponseBodyConstruction::Unchanged, None);
            }
            let Some(framed) = output.finish() else {
                return (BoundedResponseBodyConstruction::CapacityRefused, None);
            };
            debug!(
                plugin = "grpc_web",
                instance = %self.instance_id_str,
                body_len = framed.len(),
                "Built gRPC-Web binary response with trailer frame"
            );
            (
                BoundedResponseBodyConstruction::Replaced(framed),
                Some(emitted_terminal),
            )
        }
    }
}

/// Parse the `expose_headers` list.
///
/// The admission rules here are the authoritative contract the OpenAPI
/// component and `docs/plugins.md` model:
///
/// * absent or explicit `null` means the empty list — `null` is accepted at the
///   FIELD level even though the plugin config object itself rejects `null`;
/// * each item is a string, trimmed of ASCII OWS (space / tab) only — HTTP's
///   own definition of surrounding whitespace, and the one a JSON-Schema
///   `pattern` can model without depending on how a regex dialect spells `\s`;
/// * an empty or whitespace-only item is rejected, as is anything that is not a
///   valid HTTP field name (token characters only);
/// * accepted names are lowercased and de-duplicated, preserving first-seen
///   order.
fn parse_expose_headers(config: &Value) -> Result<Vec<String>, String> {
    let Some(value) = config.get("expose_headers") else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }

    let headers = value.as_array().ok_or_else(|| {
        format!(
            "grpc_web: `expose_headers` must be an array, got: {value:?}",
            value = value.to_string()
        )
    })?;

    let mut seen = HashSet::with_capacity(headers.len());
    let mut parsed = Vec::with_capacity(headers.len());
    for (idx, raw) in headers.iter().enumerate() {
        let header = raw.as_str().ok_or_else(|| {
            format!(
                "grpc_web: `expose_headers[{idx}]` must be a string, got: {raw:?}",
                raw = raw.to_string()
            )
        })?;
        let header = header.trim_matches(|ch| ch == ' ' || ch == '\t');
        if header.is_empty() {
            return Err(format!(
                "grpc_web: `expose_headers[{idx}]` must not be empty"
            ));
        }
        let header_name = HeaderName::from_bytes(header.as_bytes()).map_err(|_| {
            format!("grpc_web: `expose_headers[{idx}]` is not a valid HTTP header name")
        })?;
        let normalized = header_name.as_str().to_string();
        if seen.insert(normalized.clone()) {
            parsed.push(normalized);
        }
    }
    Ok(parsed)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GrpcWebMode {
    Binary,
    Text,
}

/// Parsed gRPC-Web media type (request Content-Type or Accept entry).
#[derive(Clone, Debug, Eq, PartialEq)]
struct GrpcWebMediaType {
    mode: GrpcWebMode,
    /// Lowercased message-format subtype without the leading `+`, when present.
    format_suffix: Option<String>,
}

/// Why Accept negotiation refused to select a response media type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GrpcWebAcceptError {
    /// The Accept header could not be parsed as a media-type list.
    Malformed,
    /// No acceptable gRPC-Web representation remains after applying q-values.
    NotAcceptable,
}

#[inline]
fn is_ows(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t')
}

#[inline]
fn trim_ows(mut value: &[u8]) -> &[u8] {
    while value.first().is_some_and(|byte| is_ows(*byte)) {
        value = &value[1..];
    }
    while value.last().is_some_and(|byte| is_ows(*byte)) {
        value = &value[..value.len() - 1];
    }
    value
}

#[inline]
fn is_tchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

#[inline]
fn is_suffix_tchar(byte: u8) -> bool {
    // The gRPC-Web media type permits one optional `+subtype`. Treat another
    // `+` as a second suffix boundary rather than part of that subtype so
    // deceptive values cannot grow arbitrary valid-looking tails.
    byte != b'+' && is_tchar(byte)
}

fn valid_grpc_web_parameters(mut value: &[u8]) -> bool {
    while !value.is_empty() {
        while value.first().is_some_and(|byte| is_ows(*byte)) {
            value = &value[1..];
        }
        if value.first() != Some(&b';') {
            return false;
        }
        value = &value[1..];
        while value.first().is_some_and(|byte| is_ows(*byte)) {
            value = &value[1..];
        }

        let name_len = value.iter().take_while(|byte| is_tchar(**byte)).count();
        if name_len == 0 {
            return false;
        }
        value = &value[name_len..];
        while value.first().is_some_and(|byte| is_ows(*byte)) {
            value = &value[1..];
        }
        if value.first() != Some(&b'=') {
            return false;
        }
        value = &value[1..];
        while value.first().is_some_and(|byte| is_ows(*byte)) {
            value = &value[1..];
        }

        if value.first() == Some(&b'"') {
            value = &value[1..];
            let mut closed = false;
            let mut index = 0;
            while index < value.len() {
                match value[index] {
                    b'"' => {
                        value = &value[index + 1..];
                        closed = true;
                        break;
                    }
                    b'\\' => {
                        index += 1;
                        if index >= value.len()
                            || !(value[index] == b'\t'
                                || value[index] == b' '
                                || value[index].is_ascii_graphic()
                                || value[index] >= 0x80)
                        {
                            return false;
                        }
                    }
                    byte if byte == b'\t'
                        || byte == b' '
                        || byte == b'!'
                        || (b'#'..=b'[').contains(&byte)
                        || (b']'..=b'~').contains(&byte)
                        || byte >= 0x80 => {}
                    _ => return false,
                }
                index += 1;
            }
            if !closed {
                return false;
            }
        } else {
            let value_len = value.iter().take_while(|byte| is_tchar(**byte)).count();
            if value_len == 0 {
                return false;
            }
            value = &value[value_len..];
        }

        while value.first().is_some_and(|byte| is_ows(*byte)) {
            value = &value[1..];
        }
        if !value.is_empty() && value.first() != Some(&b';') {
            return false;
        }
    }
    true
}

/// Parse a quality value per RFC 9110 §12.4.2 (`q` / `Q`).
///
/// Returns `None` when the parameter is present but not a valid weight — callers
/// treat that as a malformed Accept list and fail closed.
fn parse_q_weight(raw: &[u8]) -> Option<u16> {
    let text = std::str::from_utf8(trim_ows(raw)).ok()?;
    if text.is_empty() {
        return None;
    }
    // RFC 9110: 0-1 with at most 3 decimal digits.
    let mut parts = text.splitn(2, '.');
    let whole = parts.next()?;
    if !matches!(whole, "0" | "1") {
        return None;
    }
    let frac = parts.next().unwrap_or("");
    if frac.len() > 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if whole == "1" && !frac.is_empty() && !frac.bytes().all(|b| b == b'0') {
        return None;
    }
    if whole == "1" {
        return Some(1000);
    }
    let mut thousandths = 0u16;
    for (index, digit) in frac.bytes().enumerate() {
        let place = match index {
            0 => 100,
            1 => 10,
            _ => 1,
        };
        thousandths += u16::from(digit - b'0') * place;
    }
    Some(thousandths)
}

/// Parsed media-range parameters: the effective quality weight, plus whether the
/// range carried any parameter OTHER than `q`.
///
/// RFC 9110 §12.5.1 makes non-`q` parameters part of the media range. Ferrum
/// never emits parameterized gRPC-Web types, so those parameters are not
/// used for precedence or quality selection and cannot veto a matching
/// type/subtype/suffix; they are still reported so negotiation can apply that
/// narrower matching rule.
#[derive(Clone, Copy, Debug)]
struct MediaRangeParameters {
    quality: u16,
    has_media_parameters: bool,
}

fn parse_media_range_parameters(
    parameters: &[u8],
) -> Result<MediaRangeParameters, GrpcWebAcceptError> {
    let mut value = parameters;
    let mut quality: Option<u16> = None;
    let mut has_media_parameters = false;
    while !value.is_empty() {
        while value.first().is_some_and(|byte| is_ows(*byte)) {
            value = &value[1..];
        }
        if value.first() != Some(&b';') {
            return Err(GrpcWebAcceptError::Malformed);
        }
        value = &value[1..];
        while value.first().is_some_and(|byte| is_ows(*byte)) {
            value = &value[1..];
        }

        let name_len = value.iter().take_while(|byte| is_tchar(**byte)).count();
        if name_len == 0 {
            return Err(GrpcWebAcceptError::Malformed);
        }
        let name = &value[..name_len];
        value = &value[name_len..];
        while value.first().is_some_and(|byte| is_ows(*byte)) {
            value = &value[1..];
        }
        if value.first() != Some(&b'=') {
            return Err(GrpcWebAcceptError::Malformed);
        }
        value = &value[1..];
        while value.first().is_some_and(|byte| is_ows(*byte)) {
            value = &value[1..];
        }

        let (param_value, rest) = if value.first() == Some(&b'"') {
            value = &value[1..];
            let mut index = 0;
            let mut closed = false;
            while index < value.len() {
                match value[index] {
                    b'"' => {
                        closed = true;
                        break;
                    }
                    b'\\' => {
                        index += 1;
                        if index >= value.len() {
                            return Err(GrpcWebAcceptError::Malformed);
                        }
                    }
                    _ => {}
                }
                index += 1;
            }
            if !closed {
                return Err(GrpcWebAcceptError::Malformed);
            }
            (&value[..index], &value[index + 1..])
        } else {
            let value_len = value.iter().take_while(|byte| is_tchar(**byte)).count();
            if value_len == 0 {
                return Err(GrpcWebAcceptError::Malformed);
            }
            (&value[..value_len], &value[value_len..])
        };
        value = rest;

        if name.eq_ignore_ascii_case(b"q") {
            if quality.is_some() {
                return Err(GrpcWebAcceptError::Malformed);
            }
            quality = Some(parse_q_weight(param_value).ok_or(GrpcWebAcceptError::Malformed)?);
        } else if quality.is_none() {
            // RFC 9110 §12.5.1: `q` separates media-range parameters from
            // Accept extension parameters. Only what precedes `q` is part of
            // the range; everything after it is an accept-ext and does not
            // constrain which representation the range applies to.
            has_media_parameters = true;
        }

        while value.first().is_some_and(|byte| is_ows(*byte)) {
            value = &value[1..];
        }
        if !value.is_empty() && value.first() != Some(&b';') {
            return Err(GrpcWebAcceptError::Malformed);
        }
    }
    Ok(MediaRangeParameters {
        quality: quality.unwrap_or(1000),
        has_media_parameters,
    })
}

fn grpc_web_media_type(ct: &str) -> Option<GrpcWebMediaType> {
    let value = trim_ows(ct.as_bytes());
    let parameter_start = value.iter().position(|byte| *byte == b';');
    let (essence, parameters) = match parameter_start {
        Some(index) => (trim_ows(&value[..index]), &value[index..]),
        None => (value, &[][..]),
    };
    if !valid_grpc_web_parameters(parameters) {
        return None;
    }

    let classify = |base: &[u8], mode| {
        let prefix = essence.get(..base.len())?;
        if !prefix.eq_ignore_ascii_case(base) {
            return None;
        }
        let suffix = &essence[base.len()..];
        if suffix.is_empty() {
            return Some(GrpcWebMediaType {
                mode,
                format_suffix: None,
            });
        }
        let subtype = suffix.strip_prefix(b"+")?;
        if subtype.is_empty() || !subtype.iter().all(|byte| is_suffix_tchar(*byte)) {
            return None;
        }
        let format_suffix = std::str::from_utf8(subtype)
            .ok()
            .map(|s| s.to_ascii_lowercase());
        Some(GrpcWebMediaType {
            mode,
            format_suffix,
        })
    };

    classify(APPLICATION_GRPC_WEB_TEXT.as_bytes(), GrpcWebMode::Text)
        .or_else(|| classify(APPLICATION_GRPC_WEB.as_bytes(), GrpcWebMode::Binary))
}

/// The native gRPC `Content-Type` a gRPC-Web request translates INTO.
///
/// PROTOCOL-HTTP2 defines the native type as
/// `"application/grpc" [("+proto" / "+json" / {custom})]`, and the gRPC-Web
/// format suffix names the very same message serialization. Translation
/// re-frames the transport, never the message payload, so dropping the suffix
/// mislabels the bytes: a backend that dispatches its codec from the native
/// content-type answers a `+json` upload as if it were protobuf.
///
/// A bare `application/grpc-web` and an explicit `+proto` collapse to the bare
/// native type, which the wire format defines as the same (implicit `proto`)
/// serialization — the canonical spelling every native gRPC implementation
/// already accepts. Any other suffix is carried through verbatim.
fn native_grpc_content_type(media: &GrpcWebMediaType) -> String {
    match media.format_suffix.as_deref() {
        None | Some("proto") => "application/grpc".to_string(),
        Some(suffix) => format!("application/grpc+{suffix}"),
    }
}

fn canonical_grpc_web_content_type(media: &GrpcWebMediaType) -> String {
    let base = match media.mode {
        GrpcWebMode::Binary => APPLICATION_GRPC_WEB,
        GrpcWebMode::Text => APPLICATION_GRPC_WEB_TEXT,
    };
    match &media.format_suffix {
        Some(suffix) => format!("{base}+{suffix}"),
        None => base.to_string(),
    }
}

fn ensure_vary_accept(headers: &mut HashMap<String, String>) {
    match headers.get("vary") {
        Some(existing)
            if existing.trim() == "*"
                || existing
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("accept")) => {}
        Some(existing) => {
            let mut merged = String::with_capacity(existing.len() + ", Accept".len());
            merged.push_str(existing);
            if !existing.trim().is_empty() {
                merged.push_str(", ");
            }
            merged.push_str("Accept");
            headers.insert("vary".to_string(), merged);
        }
        None => {
            headers.insert("vary".to_string(), "Accept".to_string());
        }
    }
}

/// Specificity rank for Accept matching: exact > type wildcard > full wildcard.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum AcceptSpecificity {
    FullWildcard = 0,
    TypeWildcard = 1,
    Exact = 2,
}

#[derive(Clone, Copy, Debug)]
enum AcceptRangeKind {
    Exact(GrpcWebMode),
    ApplicationWildcard,
    FullWildcard,
}

struct AcceptRange {
    kind: AcceptRangeKind,
    /// When the Accept entry names a `+suffix`, that suffix is preferred.
    format_suffix: Option<String>,
    quality: u16,
    specificity: AcceptSpecificity,
    /// The range carried at least one media-range parameter other than `q`
    /// (`application/grpc-web+proto;version=2`, `charset=utf-8`, …).
    ///
    /// Type, subtype, and suffix still match the bare canonical media type
    /// Ferrum emits, so a parameterized range can accept a candidate. It is
    /// ignored for precedence/quality selection and, at `q=0`, cannot veto an
    /// unparameterized representation the same list already accepted.
    has_media_parameters: bool,
}

fn parse_accept_range(entry: &str) -> Result<Option<AcceptRange>, GrpcWebAcceptError> {
    let value = trim_ows(entry.as_bytes());
    if value.is_empty() {
        return Ok(None);
    }
    let parameter_start = value.iter().position(|byte| *byte == b';');
    let (essence, parameters) = match parameter_start {
        Some(index) => (trim_ows(&value[..index]), &value[index..]),
        None => (value, &[][..]),
    };
    if essence.is_empty() {
        return Err(GrpcWebAcceptError::Malformed);
    }
    let MediaRangeParameters {
        quality,
        has_media_parameters,
    } = parse_media_range_parameters(parameters)?;

    if essence == b"*/*" {
        return Ok(Some(AcceptRange {
            kind: AcceptRangeKind::FullWildcard,
            format_suffix: None,
            quality,
            specificity: AcceptSpecificity::FullWildcard,
            has_media_parameters,
        }));
    }
    if essence.eq_ignore_ascii_case(b"application/*") {
        return Ok(Some(AcceptRange {
            kind: AcceptRangeKind::ApplicationWildcard,
            format_suffix: None,
            quality,
            specificity: AcceptSpecificity::TypeWildcard,
            has_media_parameters,
        }));
    }

    // Exact gRPC-Web types only — lookalikes such as application/grpc-website
    // must not participate in negotiation.
    let Some(media) = grpc_web_media_type(
        // Re-parse with parameters stripped for the media-type helper; quality
        // was already extracted above. Reconstruct essence alone.
        std::str::from_utf8(essence).map_err(|_| GrpcWebAcceptError::Malformed)?,
    ) else {
        // Non-gRPC-Web types are ignored for selection (they do not make the
        // list malformed); they simply cannot win.
        return Ok(None);
    };
    Ok(Some(AcceptRange {
        kind: AcceptRangeKind::Exact(media.mode),
        format_suffix: media.format_suffix,
        quality,
        specificity: AcceptSpecificity::Exact,
        has_media_parameters,
    }))
}

fn split_accept_list(accept: &str) -> Result<Vec<&str>, GrpcWebAcceptError> {
    // Commas inside quoted parameter values are rare for Accept; still scan so
    // a quoted comma cannot split an entry. Fail closed on an unclosed quote.
    let bytes = accept.as_bytes();
    let mut entries = Vec::new();
    let mut start = 0usize;
    let mut index = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    while index < bytes.len() {
        let byte = bytes[index];
        if in_quotes {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_quotes = false;
            }
        } else if byte == b'"' {
            in_quotes = true;
        } else if byte == b',' {
            entries.push(
                std::str::from_utf8(&bytes[start..index])
                    .map_err(|_| GrpcWebAcceptError::Malformed)?,
            );
            start = index + 1;
        }
        index += 1;
    }
    if in_quotes || escaped {
        return Err(GrpcWebAcceptError::Malformed);
    }
    entries.push(std::str::from_utf8(&bytes[start..]).map_err(|_| GrpcWebAcceptError::Malformed)?);
    Ok(entries)
}

/// Negotiate the client-facing gRPC-Web response media type from request
/// `Content-Type` and optional `Accept`.
///
/// See the module docs for defaults and the fail-closed `406` cases.
pub fn negotiate_response_media_type(
    request_content_type: &str,
    accept: Option<&str>,
) -> Result<String, GrpcWebAcceptError> {
    let request = grpc_web_media_type(request_content_type).ok_or(GrpcWebAcceptError::Malformed)?;
    let default = canonical_grpc_web_content_type(&request);

    let Some(accept) = accept.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(default);
    };

    let mut ranges = Vec::new();
    for entry in split_accept_list(accept)? {
        if let Some(range) = parse_accept_range(entry)? {
            ranges.push(range);
        }
    }
    if ranges.is_empty() {
        // Accept listed only non-gRPC-Web types — nothing we can produce.
        return Err(GrpcWebAcceptError::NotAcceptable);
    }

    // Candidate representations are the request message format in both wire
    // modes. Accept selects the wire encoding; Ferrum does not transcode the
    // message payload between proto/json/thrift/custom formats. Treat an absent
    // request suffix as the protocol's implicit `+proto`, while allowing an
    // explicit Accept `+proto` to make that suffix visible on the response.
    let request_effective_format = request.format_suffix.as_deref().unwrap_or("proto");
    let mut candidates = vec![
        GrpcWebMediaType {
            mode: GrpcWebMode::Binary,
            format_suffix: request.format_suffix.clone(),
        },
        GrpcWebMediaType {
            mode: GrpcWebMode::Text,
            format_suffix: request.format_suffix.clone(),
        },
    ];
    for range in &ranges {
        // A parameterized `q=0` range cannot veto, so it also must not add a
        // candidate that a wildcard could then select. `q>0` parameterized
        // ranges still name a type/suffix Ferrum can produce.
        if range.has_media_parameters && range.quality == 0 {
            continue;
        }
        if let AcceptRangeKind::Exact(mode) = range.kind {
            let candidate_suffix = range
                .format_suffix
                .clone()
                .or_else(|| request.format_suffix.clone());
            if candidate_suffix.as_deref().unwrap_or("proto") != request_effective_format {
                continue;
            }
            let candidate = GrpcWebMediaType {
                mode,
                format_suffix: candidate_suffix,
            };
            if !candidates.contains(&candidate) {
                candidates.push(candidate);
            }
        }
    }

    let mut best: Option<(u16, AcceptSpecificity, bool, usize, GrpcWebMediaType)> = None;
    for candidate in candidates {
        // RFC 9110 selection is per representation: the most specific matching
        // range supplies its quality. The later entry wins only when the same
        // representation has duplicate ranges at equal specificity.
        let mut controlling: Option<(AcceptSpecificity, usize, u16)> = None;
        for (index, range) in ranges.iter().enumerate() {
            let matches = match range.kind {
                AcceptRangeKind::Exact(mode) => {
                    mode == candidate.mode
                        && range
                            .format_suffix
                            .as_deref()
                            .or(request.format_suffix.as_deref())
                            == candidate.format_suffix.as_deref()
                }
                AcceptRangeKind::ApplicationWildcard | AcceptRangeKind::FullWildcard => true,
            };
            if !matches {
                continue;
            }
            // Non-`q` parameters still match type/subtype/suffix (so
            // `charset=utf-8` cannot 406 a client on its own). They keep their
            // specificity against wildcards, but they cannot veto (`q=0`)
            // and cannot overwrite an unparameterized range at equal
            // specificity — that overwrite is what turned
            // `application/grpc-web+proto;q=1, application/grpc-web+proto;version=2;q=0`
            // into a 406 and would let an unrelated range win on stolen quality.
            if range.has_media_parameters && range.quality == 0 {
                continue;
            }
            if controlling
                .as_ref()
                .is_none_or(|(specificity, previous_index, _)| {
                    range.specificity > *specificity
                        || (range.specificity == *specificity
                            && index > *previous_index
                            && (!range.has_media_parameters
                                || ranges[*previous_index].has_media_parameters))
                })
            {
                controlling = Some((range.specificity, index, range.quality));
            }
        }
        let Some((specificity, index, quality)) = controlling else {
            continue;
        };
        if quality == 0 {
            continue;
        }
        let matches_request_mode = candidate.mode == request.mode;
        let replace = best.as_ref().is_none_or(
            |(best_quality, best_specificity, best_matches_request, best_index, _)| {
                quality > *best_quality
                    || (quality == *best_quality && specificity > *best_specificity)
                    || (quality == *best_quality
                        && specificity == *best_specificity
                        && matches_request_mode
                        && !*best_matches_request)
                    || (quality == *best_quality
                        && specificity == *best_specificity
                        && matches_request_mode == *best_matches_request
                        && index < *best_index)
            },
        );
        if replace {
            best = Some((quality, specificity, matches_request_mode, index, candidate));
        }
    }

    best.map(|(_, _, _, _, media)| canonical_grpc_web_content_type(&media))
        .ok_or(GrpcWebAcceptError::NotAcceptable)
}

/// Check if a content-type indicates a gRPC-Web request.
pub(crate) fn is_grpc_web_content_type(ct: &str) -> bool {
    grpc_web_media_type(ct).is_some()
}

/// Check if a gRPC-Web content-type uses text (base64) encoding.
pub(crate) fn is_grpc_web_text(ct: &str) -> bool {
    grpc_web_media_type(ct).is_some_and(|media_type| media_type.mode == GrpcWebMode::Text)
}

/// Whether the PRISTINE backend response is an HTTP error carrying an entity
/// that is not a gRPC message stream.
///
/// A gRPC response is always HTTP `200` with an `application/grpc*` type, so a
/// non-`200` answer labelled `text/plain`, `text/html`, or nothing at all is an
/// HTTP error document written by the origin or an intermediary — not frames.
/// gRPC-Web response bodies are a frame SEQUENCE: prepending that document to
/// the synthesized terminal frame produces bytes no client can parse, so the
/// mapped status the client is supposed to read becomes unreachable at byte 0.
/// Such an entity is dropped and only the terminal frame is emitted.
///
/// Both conjuncts are load-bearing. Requiring a non-`200` status keeps every
/// ordinary RPC reply — including a backend that answers `200` with an unusual
/// or absent content-type — on the pass-through path, so no message bytes are
/// ever discarded on a successful call. Requiring a non-gRPC media type keeps a
/// backend that genuinely framed its error (`grpc-status` in trailers under
/// `application/grpc`) forwarding those frames.
///
/// Decided once, from the backend's own headers, before `after_proxy` relabels
/// the representation as gRPC-Web — never re-derived from the rewritten type
/// and never sniffed from body bytes.
fn unframed_backend_error_entity(status: u16, headers: &HashMap<String, String>) -> bool {
    if status == 200 {
        return false;
    }
    let Some(content_type) = headers.get("content-type") else {
        return true;
    };
    !crate::proxy::backend_dispatch::is_native_grpc_content_type(content_type.as_bytes())
        && !is_grpc_web_content_type(content_type)
}

/// True when the translation owner recorded a non-gRPC HTTP error entity for
/// this request. Both the streaming adapter and the buffered transform drop the
/// entity so the client receives a valid terminal-only gRPC-Web body.
pub(crate) fn response_entity_is_unframed_backend_error(ctx: &RequestContext) -> bool {
    ctx.metadata
        .contains_key(META_GRPC_WEB_UNFRAMED_ERROR_ENTITY)
}

/// True when the `grpc_web` plugin translated this request from gRPC-Web to
/// native gRPC framing.
///
/// Backed by the typed [`request_was_translated`] plugin-state flag stamped
/// when `on_request_received` claims translation ownership (never the
/// plugin-writable `ctx.metadata["grpc_web_mode"]` key, which is kept only as
/// an informational value for logging; #7811).
///
/// Dispatch paths use this to tell a translated gRPC-Web request apart from
/// native gRPC: by dispatch time both carry `content-type: application/grpc`
/// (rewritten in `on_request_received` / `before_proxy`), but a translated
/// response must convert the backend's terminal trailers (`grpc-status` /
/// `grpc-message`) into one gRPC-Web body frame while native gRPC relays them
/// on the wire.
pub fn request_is_grpc_web_translated(ctx: &RequestContext) -> bool {
    request_was_translated(ctx)
}

/// Whether the `grpc_web` translation owner claimed and translated THIS request
/// to native gRPC. Typed request state, never metadata: stamped in
/// `on_request_received` when translation ownership is claimed (and kept in
/// `before_proxy`), so every runtime gate — assertion-route refusals, request
/// buffering, trailer handling, and H3 flavor promotion — trusts only typed
/// state rather than plugin-writable metadata (#7811).
pub(crate) fn request_was_translated(ctx: &RequestContext) -> bool {
    ctx.plugin_state()
        .is_some_and(|state| state.grpc_web_translated)
}

/// Retain a recognized client representation for gateway-generated errors
/// without claiming that request translation occurred. Test support only:
/// the production frontends (H1/H2 and H3, including pass-through deployments
/// that intentionally omit the `grpc_web` plugin) retain through
/// [`retain_negotiated_response_content_type`], so policy and error shaping
/// remain gRPC-Web-aware while backend dispatch stays on the original
/// plain-HTTP transport.
///
/// When `Accept` is present and valid, the retained type is the negotiated
/// response media type (so early errors match what a successful response would
/// have used). On Accept failure the request Content-Type canonical form is
/// retained so other gateway errors still have a browser-safe shape; the
/// `grpc_web` plugin itself fails closed with `406` when translation is enabled.
pub(crate) fn retain_client_content_type_for_errors(ctx: &mut RequestContext, content_type: &str) {
    if !is_grpc_web_content_type(content_type) {
        return;
    }
    let accept = request_accept_header(ctx);
    let retained = match accept
        .and_then(|accept| negotiate_response_media_type(content_type, accept.as_deref()))
    {
        Ok(negotiated) => negotiated,
        Err(_) => response_content_type(content_type),
    };
    retain_negotiated_response_content_type(ctx, &retained);
}

fn combine_accept_header_values<'a>(
    values: impl IntoIterator<Item = &'a [u8]>,
    max_bytes: usize,
) -> Result<Option<String>, GrpcWebAcceptError> {
    let mut combined = String::new();
    for value in values {
        let value = std::str::from_utf8(value).map_err(|_| GrpcWebAcceptError::Malformed)?;
        let separator_len = if combined.is_empty() { 0 } else { 1 };
        if combined
            .len()
            .checked_add(separator_len)
            .and_then(|length| length.checked_add(value.len()))
            .is_none_or(|length| length > max_bytes)
        {
            return Err(GrpcWebAcceptError::Malformed);
        }
        if !combined.is_empty() {
            combined.push(',');
        }
        combined.push_str(value);
    }
    Ok((!combined.is_empty()).then_some(combined))
}

fn request_accept_header(ctx: &RequestContext) -> Result<Option<String>, GrpcWebAcceptError> {
    if ctx.has_raw_headers() {
        return combine_accept_header_values(ctx.raw_header_value_bytes("accept"), usize::MAX);
    }
    Ok(ctx.headers.get("accept").cloned())
}

/// Negotiate from every `Accept` field line in an HTTP header map. Frontend
/// early-error classification uses this same parser as the plugin request hook
/// so duplicate field lines, invalid bytes, and list semantics cannot diverge.
pub(crate) fn negotiate_response_media_type_from_headers(
    request_content_type: &str,
    headers: &http::HeaderMap,
    max_accept_bytes: usize,
) -> Result<String, GrpcWebAcceptError> {
    let accept = combine_accept_header_values(
        headers
            .get_all(http::header::ACCEPT)
            .iter()
            .map(|value| value.as_bytes()),
        max_accept_bytes,
    )?;
    negotiate_response_media_type(request_content_type, accept.as_deref())
}

/// Store an already-negotiated (or defaulted) gRPC-Web response media type for
/// gateway-generated error shaping and the buffered representation gate.
pub(crate) fn retain_negotiated_response_content_type(
    ctx: &mut RequestContext,
    response_content_type: &str,
) {
    if is_grpc_web_content_type(response_content_type) {
        ctx.metadata.insert(
            META_GRPC_WEB_ORIGINAL_CT.to_string(),
            self::response_content_type(response_content_type),
        );
    }
}

pub(crate) fn client_uses_grpc_web(ctx: &RequestContext) -> bool {
    retained_response_content_type(ctx).is_some()
}

/// Which gRPC framing grammar this request's buffered response body may use, or
/// `None` for traffic that is not gRPC at all.
///
/// Decided entirely from immutable request state — the request's HTTP flavor,
/// the translation marker, and the retained client content type — because every
/// live header the response carries has already passed through `after_proxy` and
/// can name whatever a rule rewrote it to.
///
/// The ordering is load-bearing, and it is about WHEN the representation gate
/// runs relative to this plugin's own re-encoding:
///
/// * A **translated** gRPC-Web request ([`request_was_translated`] true) reached the
///   backend as `application/grpc`, so the backend answered in NATIVE framing.
///   This plugin appends the trailer frame and base64-encodes in
///   `transform_response_body` — plugin phase 9, AFTER the gate — so at gate time
///   the bytes are still native, in text mode exactly as in binary mode.
/// * A **retained-only** gRPC-Web request (`META_GRPC_WEB_ORIGINAL_CT` without
///   typed translation state) is the pass-through deployment that intentionally omits
///   this plugin's translation: the backend saw the client's own gRPC-Web type
///   and answered in that representation, so the retained type — text or binary
///   — is the grammar of the bytes the gate is looking at.
/// * Otherwise a native gRPC request answers in native framing, and anything
///   else is not gRPC and has no framing to preserve.
pub(crate) fn client_grpc_framing_representation(
    ctx: &RequestContext,
) -> Option<GrpcFramingRepresentation> {
    if request_is_grpc_web_translated(ctx) {
        return Some(GrpcFramingRepresentation::Native);
    }
    if let Some(retained) = retained_response_content_type(ctx) {
        return Some(if is_grpc_web_text(retained) {
            GrpcFramingRepresentation::WebText
        } else {
            GrpcFramingRepresentation::WebBinary
        });
    }
    ctx.is_native_grpc_request()
        .then_some(GrpcFramingRepresentation::Native)
}

/// The negotiated (or defaulted) client-facing gRPC-Web response media type.
///
/// Stored already-canonical by [`retain_negotiated_response_content_type`] /
/// `on_request_received`, so callers must not re-derive it from request
/// `Content-Type` alone — that would ignore Accept negotiation.
pub(crate) fn retained_response_content_type(ctx: &RequestContext) -> Option<&str> {
    if ctx.metadata.contains_key(META_GRPC_WEB_ACCEPT_REJECTED) {
        return None;
    }
    ctx.metadata
        .get(META_GRPC_WEB_ORIGINAL_CT)
        .map(String::as_str)
}

pub struct GrpcWebErrorResponse {
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
    terminal_headers: HashMap<String, String>,
}

/// Rebuild a synthesized error's body trailer frame after finalized rejection
/// metadata has been merged into its temporary header map. Preserve the
/// originally selected status/message when decorators contribute no terminal
/// fields, while letting case-insensitive finalized fields replace them.
pub(crate) fn rebuild_error_body_from_headers(response: &mut GrpcWebErrorResponse) {
    let response_ct = response
        .headers
        .get("content-type")
        .map(String::as_str)
        .unwrap_or(APPLICATION_GRPC_WEB);
    let mut trailer_headers = response.terminal_headers.clone();
    for (name, value) in &response.headers {
        if is_valid_trailer_header(name).is_none() {
            continue;
        }
        if let Some(existing) = trailer_headers
            .keys()
            .find(|existing| existing.eq_ignore_ascii_case(name))
            .cloned()
        {
            trailer_headers.remove(&existing);
        }
        trailer_headers.insert(name.clone(), value.clone());
    }
    let mut body = build_trailer_frame(&trailer_headers, None);
    if is_grpc_web_text(response_ct) {
        body = BASE64.encode(&body).into_bytes();
    }
    response.body = body;
}

/// Build the client-visible gRPC-Web error shape for an early gateway refusal
/// that happens before normal response hooks can run.
pub fn error_response_for_content_type(
    response_ct: &str,
    status: u32,
    message: &str,
) -> GrpcWebErrorResponse {
    let response_ct = response_content_type(response_ct);
    let mut headers = HashMap::with_capacity(4);
    headers.insert("content-type".to_string(), response_ct.clone());
    headers.insert("x-grpc-web".to_string(), "1".to_string());
    headers.insert(
        "access-control-expose-headers".to_string(),
        BASE_EXPOSE_HEADERS_VALUE.to_string(),
    );
    ensure_vary_accept(&mut headers);

    // gRPC-Web carries terminal metadata in its body trailer frame, never as
    // native response headers. Keep a separate trailer map so an early gateway
    // refusal has the same client-visible shape as a transformed backend
    // response.
    let trailer_headers = HashMap::from([
        ("grpc-status".to_string(), status.to_string()),
        ("grpc-message".to_string(), message.to_string()),
    ]);
    let mut body = build_trailer_frame(&trailer_headers, None);
    if is_grpc_web_text(&response_ct) {
        body = BASE64.encode(&body).into_bytes();
    }
    GrpcWebErrorResponse {
        headers,
        body,
        terminal_headers: trailer_headers,
    }
}

/// Build the client-visible gRPC-Web error shape for a recognized request that
/// happens before normal response hooks can run. The retained representation
/// may belong to a translated request or an intentional H3 pass-through.
pub fn translated_error_response(
    ctx: &RequestContext,
    status: u32,
    message: &str,
) -> Option<GrpcWebErrorResponse> {
    let response_ct = retained_response_content_type(ctx)?;
    Some(error_response_for_content_type(
        response_ct,
        status,
        message,
    ))
}

/// Whether `name` is a reserved gRPC terminal-status metadata key.
#[inline]
fn is_reserved_grpc_web_terminal_metadata(name: &str) -> bool {
    matches!(
        name,
        "grpc-status" | "grpc-message" | "grpc-status-details-bin"
    )
}

/// HTTP / gateway fields that may appear in the merged response-header view
/// but must never be copied into the gRPC-Web body trailer frame.
#[inline]
fn is_forbidden_grpc_web_trailer_name(name: &str) -> bool {
    // Pseudo-headers are rejected by `HeaderName::from_bytes` already; keep an
    // explicit `:` guard for defense in depth if a non-normalized key arrives.
    name.starts_with(':')
        || is_backend_response_strip_header(name)
        || matches!(
            name,
            "content-type"
                | "content-length"
                | "content-encoding"
                | "content-disposition"
                | "content-range"
                | "set-cookie"
                | "set-cookie2"
                | "host"
                | "accept"
                | "accept-encoding"
                | "user-agent"
                | "date"
                | "server"
                | "vary"
                | "via"
                | "location"
                | "x-grpc-web"
                | "access-control-allow-origin"
                | "access-control-allow-credentials"
                | "access-control-allow-headers"
                | "access-control-allow-methods"
                | "access-control-expose-headers"
                | "access-control-max-age"
                | "access-control-request-headers"
                | "access-control-request-method"
        )
        || is_internal_grpc_web_bridge_header(name)
}

/// gRPC Custom-Metadata header-name charset (PROTOCOL-HTTP2): `0-9` / `a-z` /
/// `_` / `-` / `.`. Stricter than the HTTP token set so hostile names that
/// survive `HeaderName` parsing still cannot enter the trailer frame.
#[inline]
pub(crate) fn is_grpc_metadata_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'z' | b'_' | b'-' | b'.'))
}

fn is_valid_trailer_header(key: &str) -> Option<HeaderName> {
    let header = HeaderName::from_bytes(key.trim().as_bytes()).ok()?;
    let normalized = header.as_str();
    if is_forbidden_grpc_web_trailer_name(normalized) || !is_grpc_metadata_name(normalized) {
        None
    } else {
        Some(header)
    }
}

/// gRPC ASCII-Value (PROTOCOL-HTTP2): space and printable ASCII only. Also
/// rejects embedded CR/LF so a hostile trailer cannot smuggle header lines
/// into the gRPC-Web trailer block.
pub(crate) fn is_valid_trailer_value(value: &str) -> bool {
    value.bytes().all(|b| (0x20..=0x7E).contains(&b))
}

/// Encode backend trailer names for gRPC-Web body-frame provenance.
fn encode_trailer_names_for_frame(trailers: &HashMap<String, String>) -> String {
    let mut names: Vec<&str> = trailers.keys().map(String::as_str).collect();
    names.sort_unstable();
    names.join("\n")
}

/// Record the backend trailer names that may be embedded in the gRPC-Web body
/// trailer frame for a translated request.
///
/// Callers pass the backend trailer map *after* hop-by-hop collection. An empty
/// map still records provenance (empty allowlist) so initial-header-only fields
/// in the merged plugin view cannot leak into the frame. Unit helpers that never
/// call this keep the metadata key absent and therefore unrestricted beyond the
/// ordinary name/value safety filters.
pub fn record_backend_trailer_names_for_frame<MS: std::hash::BuildHasher>(
    metadata: &mut HashMap<String, String, MS>,
    trailers: &HashMap<String, String>,
) {
    metadata.insert(
        META_GRPC_WEB_TRAILER_NAMES.to_string(),
        encode_trailer_names_for_frame(trailers),
    );
    // A names-only caller has no same-name initial/trailer collisions to
    // preserve. Still install a valid empty collision map so a missing payload
    // can unambiguously mean corrupt/incomplete internal provenance later.
    metadata.insert(
        META_GRPC_WEB_SHADOWED_TRAILERS.to_string(),
        BASE64.encode(b"{}"),
    );
}

fn encode_shadowed_trailers_for_frame(
    response_headers: &HashMap<String, String>,
    trailers: &HashMap<String, String>,
) -> String {
    let shadowed = trailers
        .iter()
        .filter_map(|(name, trailer_value)| {
            response_headers.get(name).and_then(|initial_value| {
                (!is_reserved_grpc_web_terminal_metadata(name))
                    .then(|| (name.clone(), [initial_value.clone(), trailer_value.clone()]))
            })
        })
        .collect::<BTreeMap<_, _>>();
    match serde_json::to_vec(&shadowed) {
        Ok(encoded) => BASE64.encode(encoded),
        // String-keyed/string-valued JSON serialization has no data-dependent
        // failure mode. Keep the boundary fail-closed if that invariant ever
        // changes: an empty map cannot introduce a backend value into a frame.
        Err(_) => BASE64.encode(b"{}"),
    }
}

fn shadowed_trailers_from_metadata<MS: std::hash::BuildHasher>(
    metadata: &HashMap<String, String, MS>,
) -> Option<HashMap<String, [String; 2]>> {
    let encoded = metadata.get(META_GRPC_WEB_SHADOWED_TRAILERS)?;
    decode_shadowed_trailers_payload(encoded)
}

/// Record both the backend trailer allowlist and collision provenance needed
/// to preserve a true trailer value when the same name also appeared in the
/// backend's initial headers.
pub fn record_backend_trailer_provenance_for_frame<MS: std::hash::BuildHasher>(
    metadata: &mut HashMap<String, String, MS>,
    response_headers: &HashMap<String, String>,
    trailers: &HashMap<String, String>,
) {
    record_backend_trailer_names_for_frame(metadata, trailers);
    metadata.insert(
        META_GRPC_WEB_SHADOWED_TRAILERS.to_string(),
        encode_shadowed_trailers_for_frame(response_headers, trailers),
    );
}

/// Embed trailer-name provenance in a response-header bridge for dispatch paths
/// that cannot mutate `RequestContext` (sidecar mesh-mTLS). [`GrpcWebPlugin::after_proxy`]
/// promotes the value into metadata and strips the bridge header.
pub fn bridge_backend_trailer_names_for_frame(
    response_headers: &mut HashMap<String, String>,
    trailers: &HashMap<String, String>,
) {
    response_headers.insert(
        HEADER_GRPC_WEB_TRAILER_NAMES.to_string(),
        encode_trailer_names_for_frame(trailers),
    );
    response_headers.insert(
        HEADER_GRPC_WEB_SHADOWED_TRAILERS.to_string(),
        BASE64.encode(b"{}"),
    );
}

/// Bridge full trailer provenance through a response-header-only dispatch
/// boundary. Both internal headers are removed by `after_proxy`.
pub fn bridge_backend_trailer_provenance_for_frame(
    response_headers: &mut HashMap<String, String>,
    trailers: &HashMap<String, String>,
) {
    let shadowed = encode_shadowed_trailers_for_frame(response_headers, trailers);
    bridge_backend_trailer_names_for_frame(response_headers, trailers);
    response_headers.insert(HEADER_GRPC_WEB_SHADOWED_TRAILERS.to_string(), shadowed);
}

/// Reconstructed backend initial-header / trailer split from bridged
/// provenance on the merged response-header map.
///
/// Returned by [`capture_bridged_trailer_split_for_policy`] so callers can
/// track genuine initial headers separately from application trailers.
pub struct BridgedTrailerSplit {
    pub initial_headers: HashMap<String, String>,
    pub trailers: HashMap<String, String>,
    pub shadowed_keys: HashSet<String>,
}

/// Reconstruct the backend initial-header / trailer split from bridged
/// provenance still present on the merged response-header map.
///
/// Used by the mesh-mTLS translated path before `after_proxy` promotes the
/// bridge headers into metadata, so [`BufferedInitialResponseHeaderPolicyState`]
/// can track genuine initial headers separately from application trailers.
pub fn capture_bridged_trailer_split_for_policy(
    response_headers: &HashMap<String, String>,
) -> Option<BridgedTrailerSplit> {
    let encoded_names = response_headers.get(HEADER_GRPC_WEB_TRAILER_NAMES)?;
    // Collision provenance is always installed alongside trailer names by the
    // bridge helpers. Missing or undecodable payloads are incomplete/corrupt
    // internal state — fail closed like
    // `transform_response_body_with_context` so a same-name initial header is
    // never substituted for the true trailer value.
    let Some(encoded_shadowed) = response_headers.get(HEADER_GRPC_WEB_SHADOWED_TRAILERS) else {
        return Some(fail_closed_bridged_trailer_split(
            response_headers,
            encoded_names,
        ));
    };
    let Some(shadowed) = decode_shadowed_trailers_payload(encoded_shadowed.as_str()) else {
        return Some(fail_closed_bridged_trailer_split(
            response_headers,
            encoded_names,
        ));
    };
    let mut trailers = HashMap::new();
    let mut shadowed_keys = HashSet::new();
    for name in encoded_names.split('\n').filter(|name| !name.is_empty()) {
        if let Some([_, trailer_value]) = shadowed.get(name) {
            trailers.insert(name.to_string(), trailer_value.clone());
            shadowed_keys.insert(name.to_string());
        } else if let Some(value) = response_headers.get(name).cloned().or_else(|| {
            response_headers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.clone())
        }) {
            trailers.insert(name.to_string(), value);
        }
    }
    let mut initial = response_headers.clone();
    initial.remove(HEADER_GRPC_WEB_TRAILER_NAMES);
    initial.remove(HEADER_GRPC_WEB_SHADOWED_TRAILERS);
    for name in trailers.keys() {
        if let Some([initial_value, _]) = shadowed.get(name) {
            initial.insert(name.clone(), initial_value.clone());
        } else {
            initial.retain(|key, _| !key.eq_ignore_ascii_case(name));
        }
    }
    Some(BridgedTrailerSplit {
        initial_headers: initial,
        trailers,
        shadowed_keys,
    })
}

/// Reconstruct a bridged split when collision provenance is missing/corrupt.
///
/// Only reserved terminal metadata may be treated as trailers; application
/// trailer names listed in the allowlist are removed from the initial-header
/// view without being re-sourced from merged header values.
fn fail_closed_bridged_trailer_split(
    response_headers: &HashMap<String, String>,
    encoded_names: &str,
) -> BridgedTrailerSplit {
    let mut trailers = HashMap::new();
    for name in encoded_names.split('\n').filter(|name| !name.is_empty()) {
        if !is_reserved_grpc_web_terminal_metadata(name) {
            continue;
        }
        if let Some(value) = response_headers.get(name).cloned().or_else(|| {
            response_headers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.clone())
        }) {
            trailers.insert(name.to_string(), value);
        }
    }
    let mut initial = response_headers.clone();
    initial.remove(HEADER_GRPC_WEB_TRAILER_NAMES);
    initial.remove(HEADER_GRPC_WEB_SHADOWED_TRAILERS);
    for name in encoded_names.split('\n').filter(|name| !name.is_empty()) {
        initial.retain(|key, _| !key.eq_ignore_ascii_case(name));
    }
    BridgedTrailerSplit {
        initial_headers: initial,
        trailers,
        shadowed_keys: HashSet::new(),
    }
}

/// Move mesh-mTLS trailer provenance out of the response-header map before
/// response hooks run. The collision payload can contain application metadata
/// values and therefore must become redacted request-local metadata before a
/// debugger or custom hook can observe the backend response headers.
pub fn promote_bridged_trailer_provenance<MS: std::hash::BuildHasher>(
    metadata: &mut HashMap<String, String, MS>,
    response_headers: &mut HashMap<String, String>,
) {
    if let Some(encoded) = response_headers.remove(HEADER_GRPC_WEB_TRAILER_NAMES) {
        metadata.insert(META_GRPC_WEB_TRAILER_NAMES.to_string(), encoded);
    }
    if let Some(encoded) = response_headers.remove(HEADER_GRPC_WEB_SHADOWED_TRAILERS) {
        metadata.insert(META_GRPC_WEB_SHADOWED_TRAILERS.to_string(), encoded);
    }
}

fn decode_shadowed_trailers_payload(encoded: &str) -> Option<HashMap<String, [String; 2]>> {
    let decoded = BASE64.decode(encoded).ok()?;
    serde_json::from_slice(&decoded).ok()
}

fn trailer_name_allowlist_from_metadata<MS: std::hash::BuildHasher>(
    metadata: &HashMap<String, String, MS>,
) -> Option<HashSet<String>> {
    metadata.get(META_GRPC_WEB_TRAILER_NAMES).map(|encoded| {
        encoded
            .split('\n')
            .filter(|name| !name.is_empty())
            .map(str::to_string)
            .collect()
    })
}

/// Official HTTP→gRPC client mapping for responses that omit `grpc-status`.
///
/// Spec: <https://github.com/grpc/grpc/blob/master/doc/http-grpc-status-mapping.md>.
/// Used only when a numeric `grpc-status` is absent; a valid supplied status
/// remains authoritative. HTTP 404 → UNIMPLEMENTED matches Ferrum's
/// reject-path mapper (`http_reject_status_to_grpc_status`) so gRPC-Web
/// trailer synthesis and native trailers-only rejects stay aligned for
/// Gateway API `GRPCExactMethodMatching` unmatched methods.
pub(crate) fn http_response_status_to_grpc_status(http_status: u16) -> u32 {
    match http_status {
        400 => 13,                   // INTERNAL
        401 => 16,                   // UNAUTHENTICATED
        403 => 7,                    // PERMISSION_DENIED
        404 => 12,                   // UNIMPLEMENTED
        429 | 502 | 503 | 504 => 14, // UNAVAILABLE
        _ => 2,                      // UNKNOWN (includes HTTP 200)
    }
}

/// Build a gRPC-Web trailer frame from response headers.
///
/// The trailer frame format is:
/// - 1 byte: 0x80 (trailer flag)
/// - 4 bytes: big-endian u32 length of trailer payload
/// - N bytes: trailer payload (HTTP header encoding: `key: value\r\n`)
///
/// When no present, numeric `grpc-status` exists, synthesize one from
/// `http_status` via [`http_response_status_to_grpc_status`]. Passing `None`
/// is equivalent to HTTP 200 (UNKNOWN), matching the mapping doc's default
/// for a completed response that still lacks status.
///
/// Valid ASCII custom trailing metadata is preserved alongside `grpc-*` and
/// `*-bin` fields, subject to hop-by-hop / forbidden / pseudo / connection-
/// listed exclusions and printable-ASCII value checks. Duplicate values stored
/// as newline-separated entries (gRPC multi-value metadata) emit as separate
/// `key: value\r\n` lines. Encoding order is sorted by lowercase header name
/// for deterministic frames.
pub(crate) fn build_trailer_frame(
    response_headers: &HashMap<String, String>,
    http_status: Option<u16>,
) -> Vec<u8> {
    build_trailer_frame_with_provenance(response_headers, http_status, None)
}

/// Build one terminal gRPC-Web DATA frame for a streaming response.
///
/// DATA emitted before this frame is relayed incrementally. The caller passes
/// only genuine backend trailers (or a Trailers-Only initial-header snapshot),
/// so initial response metadata cannot be copied into the terminal block.
/// Text mode deliberately base64-encodes this frame as its own padded segment;
/// the gRPC-Web protocol permits padding at runtime flush boundaries.
pub(crate) fn build_streaming_trailer_data(
    trailers: &HashMap<String, String>,
    http_status: u16,
    text_mode: bool,
) -> (Bytes, u32) {
    // Derive both the emitted frame bytes and the recorded status from one
    // `TrailerFramePlan` (#7811). A looser parse here let a backend's
    // `grpc-status: \t13` / `grpc-status: 0` pair be logged as 13 while the
    // client received 0.
    let plan = TrailerFramePlan::new(trailers, Some(http_status), None, None, None);
    let grpc_status = plan.emitted_grpc_status();
    let frame = encode_trailer_frame_from_plan(&plan);
    let data = if text_mode {
        Bytes::from(BASE64.encode(frame))
    } else {
        Bytes::from(frame)
    };
    (data, grpc_status)
}

/// Encode one streaming gRPC DATA chunk for the selected gRPC-Web transport.
///
/// Binary mode is zero-copy. Text mode emits a self-contained base64 segment
/// so arbitrary backend chunk boundaries stay independently flushable and the
/// adapter never retains an unbounded tail.
pub(crate) fn encode_streaming_data(data: Bytes, text_mode: bool) -> Bytes {
    if text_mode {
        Bytes::from(BASE64.encode(data))
    } else {
        data
    }
}

/// `grpc-message` of the terminal that replaces a translated response whose
/// backend wrote a trailer frame into its message stream.
pub(crate) const BACKEND_TRAILER_FRAME_REJECTED_MESSAGE: &str =
    "backend response carried a trailer frame in the message stream";

/// Follows gRPC length-prefixed frame boundaries across the native backend
/// body of a TRANSLATED gRPC-Web response, the way a gRPC-Web client will parse
/// the relayed bytes.
///
/// A gRPC-Web client stops at the first frame whose flag byte has the trailer
/// bit (`0x80`) set and reads that frame as the call's trailers. Native gRPC
/// never puts such a frame in the body (terminal metadata rides in HTTP
/// trailers), so one found there was authored by the backend and would reach
/// the client ahead of the gateway's own trailer frame — the frame
/// `response_transformer`, WAF trailer rules, the forbidden-name filter and the
/// trailer governor actually produced. The translators refuse it instead of
/// relaying it.
///
/// Only the trailer bit is judged. Any other flag byte, a frame cut short by a
/// chunk boundary, and a body that ends inside a frame keep their pre-existing
/// handling: a client never reads those bytes as trailers.
///
/// Allocation-free and `Copy`; the payload of each frame is skipped in bulk.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct BackendFrameBoundaryTracker {
    /// Header bytes of the current frame consumed so far; `0` means the next
    /// byte starts a frame.
    header_filled: u8,
    /// Big-endian length assembled from header bytes 1..=4.
    pending_len: u32,
    /// Payload bytes the current frame still owes.
    payload_remaining: u64,
}

impl BackendFrameBoundaryTracker {
    /// Advance over `data`, the next contiguous bytes of the backend body.
    ///
    /// Returns the offset in `data` of the first byte of a frame whose flag
    /// has the trailer bit set. Every byte before that offset belongs to frames
    /// the client reads as messages. After a `Some`, the tracker is left at
    /// that frame and the caller must stop relaying.
    pub(crate) fn find_trailer_frame(&mut self, data: &[u8]) -> Option<usize> {
        let mut index = 0;
        while index < data.len() {
            if self.payload_remaining > 0 {
                let available = data.len() - index;
                // `skip <= available`, so the narrowing cast is lossless.
                let skip = self.payload_remaining.min(available as u64);
                self.payload_remaining -= skip;
                index += skip as usize;
                continue;
            }
            let byte = data[index];
            if self.header_filled == 0 {
                if byte & GRPC_FRAME_TRAILER != 0 {
                    return Some(index);
                }
                self.pending_len = 0;
            } else {
                self.pending_len = (self.pending_len << 8) | u32::from(byte);
            }
            self.header_filled += 1;
            index += 1;
            if usize::from(self.header_filled) == GRPC_FRAME_HEADER_BYTES {
                self.payload_remaining = u64::from(self.pending_len);
                self.header_filled = 0;
            }
        }
        None
    }
}

/// Whether a complete buffered native backend body contains a frame a gRPC-Web
/// client would read as trailers. See [`BackendFrameBoundaryTracker`].
pub(crate) fn backend_body_carries_trailer_frame(body: &[u8]) -> bool {
    BackendFrameBoundaryTracker::default()
        .find_trailer_frame(body)
        .is_some()
}

/// Separate initial terminal metadata from the client-visible header map.
///
/// A genuine Trailers-Only response uses its pristine END_STREAM HEADERS block
/// as terminal provenance. Response hooks may remove or sanitize those fields,
/// but a later gateway-authored initial header must not become trailing
/// application metadata merely because the response has no DATA. Reserved
/// terminal fields are removed from ordinary initial headers on every
/// translated stream, including malformed non-ended responses.
pub(crate) fn take_streaming_initial_terminal_metadata(
    response_headers: &mut HashMap<String, String>,
    body_ended: bool,
    pristine_terminal_names: Option<&HashSet<String>>,
) -> HashMap<String, String> {
    let mut terminal = HashMap::new();
    if body_ended && let Some(pristine_terminal_names) = pristine_terminal_names {
        for (name, value) in response_headers.iter() {
            if pristine_terminal_names.contains(name) {
                terminal.insert(name.clone(), value.clone());
            }
        }
    }
    let application_terminal_names = terminal
        .keys()
        .filter(|name| {
            !is_reserved_grpc_web_terminal_metadata(name)
                && is_valid_trailer_header(name).is_some()
                && !is_forbidden_grpc_web_trailer_name(name)
        })
        .cloned()
        .collect::<Vec<_>>();
    for name in application_terminal_names {
        response_headers.remove(&name);
    }
    for name in ["grpc-status", "grpc-message", "grpc-status-details-bin"] {
        if let Some(value) = response_headers.remove(name)
            && body_ended
            && pristine_terminal_names.is_some_and(|names| names.contains(name))
        {
            terminal.insert(name.to_string(), value);
        }
    }
    terminal
}

/// Like [`build_trailer_frame`], optionally restricting embedded names to a
/// backend-trailer provenance allowlist (plus reserved gRPC terminal keys).
pub(crate) fn build_trailer_frame_with_provenance(
    response_headers: &HashMap<String, String>,
    http_status: Option<u16>,
    trailer_name_allowlist: Option<&HashSet<String>>,
) -> Vec<u8> {
    build_trailer_frame_with_full_provenance(
        response_headers,
        http_status,
        trailer_name_allowlist,
        None,
        None,
    )
}

/// Resolve the trailer value that should enter the gRPC-Web body frame.
///
/// Mirrors [`crate::proxy::grpc_proxy::reconcile_grpc_trailers_from_view`]:
/// a final initial-header policy set/override restores the pre-policy
/// application trailer, a final policy removal suppresses ordinary trailers
/// (reserved terminal metadata stays trailer-authoritative), and a later
/// genuine rewrite/removal (no remaining policy outcome) follows the live
/// merged view — including shadowed-name restoration while untouched.
///
/// The returned slice borrows from `view_value`, `shadowed_trailers`, or
/// `policy_state` — never a cloned upstream-controlled value — so the
/// two-pass trailer writer can emit each field straight through without
/// materialising a complete would-be payload segment beside the sink.
fn resolve_trailer_frame_value<'a>(
    name: &str,
    view_value: Option<&'a str>,
    shadowed_trailers: Option<&'a HashMap<String, [String; 2]>>,
    policy_state: Option<&'a BufferedInitialResponseHeaderPolicyState>,
) -> Option<&'a str> {
    if let Some((pre_policy_value, final_policy_value_present)) = policy_state
        .and_then(|state| state.application_trailer_initial_response_policy_outcome(name))
    {
        if !final_policy_value_present && !is_reserved_grpc_web_terminal_metadata(name) {
            return None;
        }
        if let Some(pre_policy_value) = pre_policy_value {
            if let Some([initial_value, trailer_value]) =
                shadowed_trailers.and_then(|shadowed| shadowed.get(name))
            {
                // Same-name collision: when the pre-policy outcome is the
                // genuine initial header, keep the true backend trailer.
                if initial_value.as_str() == pre_policy_value {
                    return Some(trailer_value.as_str());
                }
            }
            return Some(pre_policy_value);
        }
        return None;
    }
    let view_value = view_value?;
    // The compatibility view keeps an initial-header value when a backend
    // supplied the same name in HEADERS and TRAILERS. Use the true trailer
    // value only while that view is untouched. A hook-rewritten value wins,
    // and a removed name stays removed.
    if let Some([_initial_value, trailer_value]) = shadowed_trailers
        .and_then(|shadowed| shadowed.get(name))
        .filter(|[initial_value, _]| initial_value.as_str() == view_value)
    {
        return Some(trailer_value.as_str());
    }
    Some(view_value)
}

/// Outcome of a ceiling-bounded gRPC-Web trailer-frame reconciliation.
///
/// The charged original body stays alive for [`SyncTranslatedTrailerOutcome::Unchanged`]
/// and [`SyncTranslatedTrailerOutcome::NoRewrite`]. A
/// [`SyncTranslatedTrailerOutcome::Replaced`] buffer is built entirely through
/// a [`crate::proxy::response_buffer_budget::BoundedResponseBodySink`] and is
/// ready for [`crate::proxy::response_buffer_budget::ResponseTransformWindow::charge`].
#[derive(Debug)]
pub(crate) enum SyncTranslatedTrailerOutcome {
    /// Trailer suffix already matched the reconciled trailers; keep the original.
    Unchanged,
    /// Replacement bytes constructed under the retained ceiling.
    Replaced(Vec<u8>),
    /// Not gRPC-Web, malformed frames, or corrupt text armouring — leave the
    /// original body untouched.
    NoRewrite,
    /// Replacement admission failed, a write would have exceeded the retained
    /// ceiling, or u32/arithmetic overflow occurred while measuring the frame.
    Overflow,
}

/// Replace any trailing gRPC-Web trailer frame(s) in a buffered body with a
/// frame built from already-reconciled wire trailers.
///
/// Called after [`crate::proxy::grpc_proxy::reconcile_grpc_trailers_from_view`]
/// and *before* [`crate::proxy::grpc_proxy::discard_grpc_application_trailers_after_body_rewrite`]
/// so body-framed trailers match native H2/H3 policy semantics — including
/// ASCII/binary custom metadata — even when the transform-phase draft frame
/// still saw the post-policy merged view. Callers that discard application
/// trailers first leave only reserved terminal keys and rebuild a sparse frame.
///
/// Test-facing wrapper around [`sync_translated_body_trailer_frame_into`]: uses a
/// generous ceiling so behavioural unit tests that do not exercise the budget
/// keep working. Production final reconciliation goes through
/// [`crate::proxy::store_charged_grpc_web_reframed_body`], which reserves a real
/// transform window and publishes only a sink-built replacement
/// (GHSA-pwcm-6rh8-f2gh).
#[allow(dead_code)] // reached via `_test_support` from the external test crate
pub(crate) fn sync_translated_body_trailer_frame_from_trailers(
    body: &mut Vec<u8>,
    content_type: Option<&str>,
    reconciled_trailers: &HashMap<String, String>,
    http_status: Option<u16>,
) -> bool {
    let ceiling = body
        .len()
        .saturating_mul(2)
        .saturating_add(16 * 1024)
        .max(16 * 1024);
    match sync_translated_body_trailer_frame_into(
        body.as_slice(),
        content_type,
        reconciled_trailers,
        http_status,
        ceiling,
        || true,
    ) {
        SyncTranslatedTrailerOutcome::Unchanged => true,
        SyncTranslatedTrailerOutcome::Replaced(rebuilt) => {
            *body = rebuilt;
            true
        }
        SyncTranslatedTrailerOutcome::NoRewrite | SyncTranslatedTrailerOutcome::Overflow => false,
    }
}

/// Ceiling-bounded trailer-frame sync over an immutable collected body.
///
/// Binary and text modes validate a complete frame sequence and replace only the
/// contiguous trailer-frame suffix at end of stream. Construction writes from
/// the first replacement byte into a [`BoundedResponseBodySink`]; text mode
/// stream-decodes with a fixed scratch and stream-encodes through
/// [`base64::write::EncoderWriter`] so neither a decoded binary preimage, a
/// separately built trailer frame, nor a complete encoded `String` is ever
/// resident beside the output (GHSA-pwcm-6rh8-f2gh).
///
/// `admit_replacement` is invoked only after a rewrite is proven necessary and
/// immediately before the bounded sink can allocate. Production uses it to
/// reserve the covering aggregate-budget window; test-only callers admit
/// directly while exercising construction bounds.
pub(crate) fn sync_translated_body_trailer_frame_into(
    body: &[u8],
    content_type: Option<&str>,
    reconciled_trailers: &HashMap<String, String>,
    http_status: Option<u16>,
    ceiling: usize,
    admit_replacement: impl FnOnce() -> bool,
) -> SyncTranslatedTrailerOutcome {
    use crate::proxy::response_buffer_budget::BoundedResponseBodySink;

    let Some(content_type) = content_type.filter(|ct| is_grpc_web_content_type(ct)) else {
        return SyncTranslatedTrailerOutcome::NoRewrite;
    };
    let is_text = is_grpc_web_text(content_type);

    // Text mode: the one full-body decode pass. It also records where the
    // trailer suffix sits in the ENCODED body, so the identity check below
    // decodes only that suffix instead of the whole body again.
    let (suffix_start, binary_len, text_suffix) = if is_text {
        match scan_text_grpc_web_trailer_suffix(body) {
            Some(scan) => (scan.suffix_start, scan.binary_len, Some(scan.resume)),
            // The body transform always emits a complete trailing frame. Refuse
            // to invent frames when that invariant cannot be proven.
            None => return SyncTranslatedTrailerOutcome::NoRewrite,
        }
    } else {
        match trailing_trailer_suffix_start(body) {
            Some(start) => (start, body.len(), None),
            None => return SyncTranslatedTrailerOutcome::NoRewrite,
        }
    };

    // Select, order, and resolve the reconciled trailer fields once; the
    // counting, comparing, and rebuilding passes below all replay this plan.
    let trailer_plan = TrailerFramePlan::new(reconciled_trailers, http_status, None, None, None);

    // Measure the rebuilt trailer payload without retaining it. The counting
    // ceiling is the gRPC u32 frame-length domain (not the output sink): identity
    // short-circuit must not become a capacity refusal, and the bounded sink
    // still refuses any over-ceiling write during a real rebuild.
    let mut counted = CountingTrailerPayloadSink::with_ceiling(u32::MAX as usize);
    if !trailer_plan.write(&mut counted) {
        return SyncTranslatedTrailerOutcome::Overflow;
    }
    let payload_len_usize = counted.len;
    let Ok(payload_len) = u32::try_from(payload_len_usize) else {
        return SyncTranslatedTrailerOutcome::Overflow;
    };
    let mut frame_header = [0u8; GRPC_FRAME_HEADER_BYTES];
    frame_header[0] = GRPC_FRAME_TRAILER;
    frame_header[1..].copy_from_slice(&payload_len.to_be_bytes());
    let Some(expected_frame_len) = GRPC_FRAME_HEADER_BYTES.checked_add(payload_len_usize) else {
        return SyncTranslatedTrailerOutcome::Overflow;
    };
    let Some(existing_suffix_len) = binary_len.checked_sub(suffix_start) else {
        return SyncTranslatedTrailerOutcome::NoRewrite;
    };

    // Identity short-circuit: when hooks/policy left the trailer frame
    // byte-identical, keep the existing body (and avoid a text-mode re-encode).
    if existing_suffix_len == expected_frame_len
        && trailer_suffix_matches_reconciled(
            body,
            text_suffix,
            suffix_start,
            &frame_header,
            &trailer_plan,
        )
    {
        return SyncTranslatedTrailerOutcome::Unchanged;
    }

    // Refuse a rebuild that cannot fit under the retained ceiling before the
    // sink materialises any replacement bytes.
    let binary_ceiling = if is_text { ceiling / 4 * 3 } else { ceiling };
    let Some(rebuild_binary_len) = suffix_start.checked_add(expected_frame_len) else {
        return SyncTranslatedTrailerOutcome::Overflow;
    };
    if rebuild_binary_len > binary_ceiling {
        return SyncTranslatedTrailerOutcome::Overflow;
    }
    if is_text {
        let Some(encoded_len) = rebuild_binary_len.div_ceil(3).checked_mul(4) else {
            return SyncTranslatedTrailerOutcome::Overflow;
        };
        if encoded_len > ceiling {
            return SyncTranslatedTrailerOutcome::Overflow;
        }
    } else if rebuild_binary_len > ceiling {
        return SyncTranslatedTrailerOutcome::Overflow;
    }

    // The caller reserves the covering aggregate-budget window only once a
    // replacement is proven necessary, and immediately before the sink can
    // make its first allocation. NoRewrite/Unchanged therefore cannot become
    // spurious capacity refusals under aggregate pressure.
    if !admit_replacement() {
        return SyncTranslatedTrailerOutcome::Overflow;
    }
    let mut output = BoundedResponseBodySink::with_ceiling(ceiling);
    let rebuilt_ok = if is_text {
        rebuild_text_grpc_web_trailer_suffix(
            body,
            suffix_start,
            &frame_header,
            &trailer_plan,
            &mut output,
        )
    } else {
        rebuild_binary_grpc_web_trailer_suffix(
            body,
            suffix_start,
            &frame_header,
            &trailer_plan,
            &mut output,
        )
    };
    if !rebuilt_ok || output.overflowed() {
        return SyncTranslatedTrailerOutcome::Overflow;
    }
    match output.finish() {
        Some(rebuilt) => SyncTranslatedTrailerOutcome::Replaced(rebuilt),
        None => SyncTranslatedTrailerOutcome::Overflow,
    }
}

/// Stream-decode standard base64 with a fixed 3-byte scratch and drive `consume`
/// for every decoded group. Rejects alphabet / padding / length errors.
///
/// `consume` returns `false` to abort early as a hard failure (caller maps that
/// to malformed or mismatch). No O(body) allocation is retained.
fn stream_decode_base64_groups(encoded: &[u8], mut consume: impl FnMut(&[u8]) -> bool) -> bool {
    if encoded.is_empty() {
        return true;
    }
    if !encoded.len().is_multiple_of(4) {
        return false;
    }
    let mut scratch = [0u8; 3];
    let mut pos = 0usize;
    while pos < encoded.len() {
        let group = &encoded[pos..pos + 4];
        if !is_base64_alphabet(group[0]) || !is_base64_alphabet(group[1]) {
            return false;
        }
        match (group[2], group[3]) {
            (b'=', b'=') => {}
            (b'=', _) => return false,
            (third, b'=') if is_base64_alphabet(third) => {}
            (third, fourth) if is_base64_alphabet(third) && is_base64_alphabet(fourth) => {}
            _ => return false,
        }
        let Ok(decoded_len) = BASE64.decode_slice(group, &mut scratch) else {
            return false;
        };
        if !consume(&scratch[..decoded_len]) {
            return false;
        }
        pos += 4;
        // Padding closes a flush segment; subsequent groups remain valid input
        // (gRPC-Web text permits padding at runtime flush boundaries).
    }
    true
}

/// Where a gRPC-Web text body's trailer-frame suffix sits.
struct TextTrailerSuffixScan {
    /// Binary offset of the first trailer-frame header byte.
    suffix_start: usize,
    /// Total decoded (binary) length of the body.
    binary_len: usize,
    /// The base64 group the suffix's first byte decodes from, so a later pass
    /// can resume decoding there instead of from the start of the body.
    resume: Base64GroupPosition,
}

/// A 4-character base64 group: its offset in the encoded body and the binary
/// offset of its first decoded byte. Interior flush padding makes the mapping
/// between the two non-arithmetic, so it is recorded rather than computed.
#[derive(Debug, Clone, Copy)]
struct Base64GroupPosition {
    encoded_offset: usize,
    binary_offset: usize,
}

/// Locate the trailer-frame suffix of a gRPC-Web text body by streaming the
/// base64 armouring through a fixed scratch. This is the only full-body decode
/// the identity short-circuit needs: it validates the whole armouring and
/// records the group the suffix starts in.
fn scan_text_grpc_web_trailer_suffix(encoded: &[u8]) -> Option<TextTrailerSuffixScan> {
    let mut scanner = GrpcWebFrameScanner::new();
    let mut encoded_offset = 0usize;
    // `stream_decode_base64_groups` hands over exactly one 4-character group
    // per call, in order.
    let ok = stream_decode_base64_groups(encoded, |decoded| {
        scanner.begin_group(encoded_offset);
        encoded_offset = encoded_offset.saturating_add(4);
        scanner.push(decoded)
    });
    if !ok || !scanner.finish() {
        return None;
    }
    Some(TextTrailerSuffixScan {
        suffix_start: scanner.suffix_start?,
        binary_len: scanner.binary_len,
        resume: scanner.suffix_group?,
    })
}

/// Incremental gRPC/gRPC-Web frame scanner used over stream-decoded bytes.
struct GrpcWebFrameScanner {
    header: [u8; GRPC_FRAME_HEADER_BYTES],
    header_filled: usize,
    /// Binary offset of the first byte of the frame header currently being
    /// assembled. Meaningful only while `header_filled > 0`.
    header_frame_start: usize,
    payload_remaining: usize,
    current_flag: u8,
    in_payload: bool,
    binary_len: usize,
    suffix_start: Option<usize>,
    malformed: bool,
    /// Base64 group currently being pushed, as recorded by
    /// [`Self::begin_group`].
    current_group: Base64GroupPosition,
    /// Group in which the frame header currently being assembled began.
    header_frame_group: Base64GroupPosition,
    /// Group in which `suffix_start` lies; set and cleared with it.
    suffix_group: Option<Base64GroupPosition>,
}

impl GrpcWebFrameScanner {
    fn new() -> Self {
        let origin = Base64GroupPosition {
            encoded_offset: 0,
            binary_offset: 0,
        };
        Self {
            header: [0u8; GRPC_FRAME_HEADER_BYTES],
            header_filled: 0,
            header_frame_start: 0,
            payload_remaining: 0,
            current_flag: 0,
            in_payload: false,
            binary_len: 0,
            suffix_start: None,
            malformed: false,
            current_group: origin,
            header_frame_group: origin,
            suffix_group: None,
        }
    }

    /// Record that the next pushed bytes decode from the base64 group at
    /// `encoded_offset`.
    fn begin_group(&mut self, encoded_offset: usize) {
        self.current_group = Base64GroupPosition {
            encoded_offset,
            binary_offset: self.binary_len,
        };
    }

    fn push(&mut self, bytes: &[u8]) -> bool {
        if self.malformed {
            return false;
        }
        for &byte in bytes {
            if !self.push_byte(byte) {
                self.malformed = true;
                return false;
            }
        }
        true
    }

    fn push_byte(&mut self, byte: u8) -> bool {
        let offset = self.binary_len;
        self.binary_len = match self.binary_len.checked_add(1) {
            Some(n) => n,
            None => return false,
        };
        if !self.in_payload {
            if self.header_filled == 0 {
                self.header_frame_start = offset;
                self.header_frame_group = self.current_group;
            }
            self.header[self.header_filled] = byte;
            self.header_filled += 1;
            if self.header_filled < GRPC_FRAME_HEADER_BYTES {
                return true;
            }
            self.current_flag = self.header[0];
            let len = u32::from_be_bytes([
                self.header[1],
                self.header[2],
                self.header[3],
                self.header[4],
            ]) as usize;
            self.payload_remaining = len;
            self.header_filled = 0;
            self.in_payload = true;
            if self.current_flag == GRPC_FRAME_TRAILER {
                if self.suffix_start.is_none() {
                    self.suffix_start = Some(self.header_frame_start);
                    self.suffix_group = Some(self.header_frame_group);
                }
            } else {
                self.suffix_start = None;
                self.suffix_group = None;
            }
            if self.payload_remaining == 0 {
                self.in_payload = false;
            }
            return true;
        }
        self.payload_remaining -= 1;
        if self.payload_remaining == 0 {
            self.in_payload = false;
        }
        true
    }

    fn finish(&self) -> bool {
        !self.malformed
            && !self.in_payload
            && self.header_filled == 0
            && self.suffix_start.is_some()
    }
}

/// Longest trailer line [`GrpcWebTrailerStatusObserver`] buffers while looking
/// for `grpc-status`. A well-formed `grpc-status: <code>` line is far shorter;
/// a longer line is skipped without being retained.
const TRAILER_STATUS_LINE_CAP: usize = 64;

/// The terminal `grpc-status` and `grpc-message` of one gRPC-Web trailer frame.
/// They are read and recorded together, so transaction metadata never pairs a
/// frame's status with a message from another source (#8099).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GrpcWebTerminal {
    pub(crate) status: u32,
    /// `None` when the frame carries no `grpc-message` or only empty ones.
    pub(crate) message: Option<String>,
}

impl GrpcWebTerminal {
    /// Record both values, dropping any earlier message the frame does not
    /// carry.
    pub(crate) fn record<MS: std::hash::BuildHasher>(
        &self,
        metadata: &mut HashMap<String, String, MS>,
    ) {
        crate::proxy::insert_grpc_error_metadata(
            metadata,
            self.status,
            self.message.as_deref().unwrap_or(""),
        );
    }
}

/// Why a pass-through gRPC-Web response's terminal status could not be read
/// although its body carries one.
///
/// The transaction log then leaves `grpc_status` unset and names the reason
/// under [`crate::proxy::grpc_proxy::GRPC_STATUS_UNREADABLE_METADATA_KEY`]
/// instead of reporting an `UNKNOWN` (2) the client never received. `UNKNOWN`
/// stays reserved for a body that has no final trailer frame at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GrpcWebTrailerUnreadable {
    /// The body ends on a compressed trailer frame (flag `0x81`, exactly).
    CompressedTrailerFrame,
    /// The response carries an HTTP content-coding, so the relayed bytes are
    /// not gRPC-Web frames the gateway can parse. Reported only once at least
    /// one body byte was relayed: an empty body carries no status at all.
    ContentEncodedBody,
}

impl GrpcWebTrailerUnreadable {
    /// Bounded, fixed-cardinality log value.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::CompressedTrailerFrame => "compressed_trailer_frame",
            Self::ContentEncodedBody => "content_encoded_body",
        }
    }
}

/// What a complete PASS-THROUGH gRPC-Web body's final frame says about the
/// RPC's terminal status. Callers hold it as an `Option`: `None` means the
/// body has no final trailer frame naming a status, which stays `UNKNOWN`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PassthroughGrpcStatus {
    /// The final trailer frame names this `grpc-status`.
    Status(u32),
    /// The body carries a terminal status the gateway cannot read.
    Unreadable(GrpcWebTrailerUnreadable),
}

impl PassthroughGrpcStatus {
    /// The readable status, if any.
    pub(crate) fn status(self) -> Option<u32> {
        match self {
            Self::Status(code) => Some(code),
            Self::Unreadable(_) => None,
        }
    }

    /// The reason the status cannot be read, if any.
    pub(crate) fn unreadable(self) -> Option<GrpcWebTrailerUnreadable> {
        match self {
            Self::Status(_) => None,
            Self::Unreadable(reason) => Some(reason),
        }
    }

    /// Record this outcome in transaction metadata, unless a status is already
    /// recorded there: a gateway-authored terminal owns its own status. A
    /// `grpc_message` without a status describes no response the client
    /// receives, so it is dropped rather than paired with this outcome (#8099).
    pub(crate) fn record<MS: std::hash::BuildHasher>(
        self,
        metadata: &mut HashMap<String, String, MS>,
    ) {
        if metadata.contains_key("grpc_status") {
            return;
        }
        metadata.remove("grpc_message");
        match self {
            Self::Status(code) => {
                metadata.insert("grpc_status".to_string(), code.to_string());
            }
            Self::Unreadable(reason) => {
                metadata.insert(
                    crate::proxy::grpc_proxy::GRPC_STATUS_UNREADABLE_METADATA_KEY.to_string(),
                    reason.as_str().to_string(),
                );
            }
        }
    }
}

/// Framing of a PASS-THROUGH gRPC-Web response body, fixed when its headers
/// are known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PassthroughFraming {
    /// Base64 (`application/grpc-web-text`) framing.
    pub(crate) text_mode: bool,
    /// The body carries an HTTP content-coding that hides its frames.
    pub(crate) content_encoded: bool,
}

impl PassthroughFraming {
    /// Framing of a response body in `text_mode`, read from its headers.
    pub(crate) fn from_response(
        text_mode: bool,
        response_headers: &HashMap<String, String>,
    ) -> Self {
        Self {
            text_mode,
            content_encoded: response_body_is_content_encoded(response_headers),
        }
    }

    /// A trailer status observer for a body in this framing.
    pub(crate) fn observer(self) -> GrpcWebTrailerStatusObserver {
        let mut observer = GrpcWebTrailerStatusObserver::new(self.text_mode);
        observer.content_encoded = self.content_encoded;
        observer
    }
}

/// Whether a response body carries an HTTP content-coding other than
/// `identity`, which hides its gRPC-Web frames from the observer.
fn response_body_is_content_encoded(response_headers: &HashMap<String, String>) -> bool {
    let Some(coding) = response_headers.get("content-encoding") else {
        return false;
    };
    let coding = coding.trim();
    !coding.is_empty() && !coding.eq_ignore_ascii_case("identity")
}

/// Which part of a gRPC-Web frame the observer is reading.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ObservedGrpcWebFrame {
    /// Assembling the 5-byte frame header.
    Header,
    /// Skipping a message payload.
    Message,
    /// Reading an uncompressed trailer payload line by line.
    Trailer,
    /// Skipping a compressed trailer payload (flag `0x81`) the observer cannot
    /// read.
    OpaqueTrailer,
    /// Skipping a trailer-flagged frame whose reserved flag bits are set (e.g.
    /// `0x82`, `0xC0`). It is not a status frame the gateway can name, so a
    /// body ending on one has no terminal status.
    ReservedTrailer,
}

/// Incremental reader of the terminal `grpc-status` in a PASS-THROUGH gRPC-Web
/// response body.
///
/// A route without the `grpc_web` translator relays a gRPC-Web backend's body
/// unchanged, so the backend's own trailer frame (flag `0x80`) is the only
/// terminal status the client receives. Transaction logging and backend
/// outcome classification read that frame through this observer instead of
/// synthesizing a status. The observer never alters or retains the body: a
/// message payload is skipped by length, text mode decodes one 4-character
/// base64 group at a time, and at most one bounded trailer line is buffered.
///
/// A trailer frame counts only while it is the final frame: any later frame, a
/// truncated frame, malformed base64, or a final trailer-flagged frame with
/// reserved flag bits leaves no observed status. A final compressed (`0x81`)
/// trailer frame, or a non-empty content-encoded body, is reported as present
/// but unreadable (see [`PassthroughGrpcStatus`]). A declared frame length is
/// only ever counted down, never allocated.
///
/// The observer also counts the complete MESSAGE frames it walked (every frame
/// without the trailer flag), on the decoded frame stream: a pass-through body's
/// trailer frame is metadata, and text framing is base64, so neither may be
/// counted by a native length-prefix scanner over the relayed bytes.
pub(crate) struct GrpcWebTrailerStatusObserver {
    text_mode: bool,
    content_encoded: bool,
    observed_bytes: bool,
    messages: u64,
    text_group: [u8; 4],
    text_group_len: u8,
    header: [u8; GRPC_FRAME_HEADER_BYTES],
    header_len: u8,
    frame: ObservedGrpcWebFrame,
    payload_remaining: u32,
    line: [u8; TRAILER_STATUS_LINE_CAP],
    line_len: u8,
    line_overflowed: bool,
    frame_status: Option<u32>,
    terminal_status: Option<u32>,
    terminal_unreadable: bool,
    malformed: bool,
    /// Payload of the latest uncompressed trailer frame, retained only for a
    /// reader of a complete buffered body that also needs its `grpc-message`
    /// ([`grpc_web_body_trailer_terminal`]). Streaming observers leave it unset
    /// and retain nothing.
    trailer_payload: Option<Vec<u8>>,
}

impl GrpcWebTrailerStatusObserver {
    pub(crate) fn new(text_mode: bool) -> Self {
        Self {
            text_mode,
            content_encoded: false,
            observed_bytes: false,
            messages: 0,
            text_group: [0u8; 4],
            text_group_len: 0,
            header: [0u8; GRPC_FRAME_HEADER_BYTES],
            header_len: 0,
            frame: ObservedGrpcWebFrame::Header,
            payload_remaining: 0,
            line: [0u8; TRAILER_STATUS_LINE_CAP],
            line_len: 0,
            line_overflowed: false,
            frame_status: None,
            terminal_status: None,
            terminal_unreadable: false,
            malformed: false,
            trailer_payload: None,
        }
    }

    /// Observe the next client-visible body bytes, in wire order. This decoder
    /// and `GrpcLengthPrefixedScanner` must agree: decode base64 per 4-character
    /// group, and a frame is a message iff `flag & 0x80 == 0`, so a change to one
    /// decoder must be mirrored in the other.
    pub(crate) fn push(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.observed_bytes = true;
        if self.malformed || self.content_encoded {
            return;
        }
        if !self.text_mode {
            self.push_binary(data);
            return;
        }
        for &byte in data {
            self.text_group[usize::from(self.text_group_len)] = byte;
            self.text_group_len += 1;
            if self.text_group_len < 4 {
                continue;
            }
            self.text_group_len = 0;
            let mut decoded = [0u8; 3];
            // gRPC-Web text may pad at every flush boundary, so each 4-character
            // group decodes independently.
            match BASE64.decode_slice(self.text_group, &mut decoded) {
                Ok(len) => self.push_binary(&decoded[..len]),
                Err(_) => self.malformed = true,
            }
            if self.malformed {
                return;
            }
        }
    }

    /// Terminal status carried by the bytes observed so far, when they end
    /// exactly on a final trailer frame that names one or that the gateway
    /// cannot read. `None` for no body bytes at all, no trailer frame, a later
    /// frame, truncation, malformed base64, a final trailer frame with reserved
    /// flag bits, or a readable trailer frame without `grpc-status`.
    pub(crate) fn outcome(&self) -> Option<PassthroughGrpcStatus> {
        if self.content_encoded {
            // An empty or never-polled content-coded body carries no status;
            // it is missing (`UNKNOWN`), not present but unreadable.
            if !self.observed_bytes {
                return None;
            }
            let reason = GrpcWebTrailerUnreadable::ContentEncodedBody;
            return Some(PassthroughGrpcStatus::Unreadable(reason));
        }
        if self.malformed
            || self.text_group_len != 0
            || self.header_len != 0
            || self.frame != ObservedGrpcWebFrame::Header
        {
            return None;
        }
        if self.terminal_unreadable {
            let reason = GrpcWebTrailerUnreadable::CompressedTrailerFrame;
            return Some(PassthroughGrpcStatus::Unreadable(reason));
        }
        self.terminal_status.map(PassthroughGrpcStatus::Status)
    }

    /// `grpc-status` of the body's final trailer frame, when the bytes observed
    /// so far end exactly on that frame and it names a readable status.
    pub(crate) fn status(&self) -> Option<u32> {
        self.outcome().and_then(PassthroughGrpcStatus::status)
    }

    /// Complete gRPC-Web message frames (no trailer flag) observed so far,
    /// counted on the decoded frame stream. Trailer frames, a truncated final
    /// frame, and bytes the observer cannot parse (malformed base64, a
    /// content-coded body) are not counted.
    pub(crate) fn messages(&self) -> u64 {
        self.messages
    }

    /// Walk decoded frames using the same rules as `GrpcLengthPrefixedScanner`:
    /// base64 is decoded per 4-character group, and a frame is a message iff
    /// `flag & 0x80 == 0`. A change to one decoder must be mirrored in the other.
    fn push_binary(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.frame == ObservedGrpcWebFrame::Header {
                let filled = usize::from(self.header_len);
                let take = (GRPC_FRAME_HEADER_BYTES - filled).min(data.len());
                self.header[filled..filled + take].copy_from_slice(&data[..take]);
                self.header_len += take as u8;
                data = &data[take..];
                if usize::from(self.header_len) == GRPC_FRAME_HEADER_BYTES {
                    self.header_len = 0;
                    self.begin_frame();
                }
                continue;
            }
            let take = (self.payload_remaining as usize).min(data.len());
            if self.frame == ObservedGrpcWebFrame::Trailer {
                self.read_trailer_bytes(&data[..take]);
            }
            data = &data[take..];
            self.payload_remaining -= take as u32;
            if self.payload_remaining == 0 {
                self.end_frame();
            }
        }
    }

    fn begin_frame(&mut self) {
        let flag = self.header[0];
        self.payload_remaining = u32::from_be_bytes([
            self.header[1],
            self.header[2],
            self.header[3],
            self.header[4],
        ]);
        // The trailer frame ends a gRPC-Web response; a status followed by any
        // further frame was not terminal.
        self.terminal_status = None;
        self.terminal_unreadable = false;
        self.frame_status = None;
        self.line_len = 0;
        self.line_overflowed = false;
        if let Some(payload) = self.trailer_payload.as_mut() {
            payload.clear();
        }
        self.frame = if flag & GRPC_FRAME_TRAILER == 0 {
            ObservedGrpcWebFrame::Message
        } else if flag == GRPC_FRAME_TRAILER {
            ObservedGrpcWebFrame::Trailer
        } else if flag == GRPC_FRAME_TRAILER_COMPRESSED {
            ObservedGrpcWebFrame::OpaqueTrailer
        } else {
            ObservedGrpcWebFrame::ReservedTrailer
        };
        if self.payload_remaining == 0 {
            self.end_frame();
        }
    }

    fn end_frame(&mut self) {
        match self.frame {
            ObservedGrpcWebFrame::Trailer => {
                // The final trailer line may omit its CRLF.
                self.finish_trailer_line();
                self.terminal_status = self.frame_status;
            }
            ObservedGrpcWebFrame::OpaqueTrailer => self.terminal_unreadable = true,
            ObservedGrpcWebFrame::Message => self.messages = self.messages.saturating_add(1),
            ObservedGrpcWebFrame::Header | ObservedGrpcWebFrame::ReservedTrailer => {}
        }
        self.frame = ObservedGrpcWebFrame::Header;
    }

    fn read_trailer_bytes(&mut self, bytes: &[u8]) {
        if let Some(payload) = self.trailer_payload.as_mut() {
            payload.extend_from_slice(bytes);
        }
        for &byte in bytes {
            if byte == b'\n' {
                self.finish_trailer_line();
            } else if usize::from(self.line_len) == TRAILER_STATUS_LINE_CAP {
                self.line_overflowed = true;
            } else if !self.line_overflowed {
                self.line[usize::from(self.line_len)] = byte;
                self.line_len += 1;
            }
        }
    }

    fn finish_trailer_line(&mut self) {
        let len = usize::from(self.line_len);
        let overflowed = self.line_overflowed;
        self.line_len = 0;
        self.line_overflowed = false;
        // The first `grpc-status` line wins, matching the translated path.
        if overflowed || self.frame_status.is_some() {
            return;
        }
        let line = &self.line[..len];
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Some(colon) = line.iter().position(|&byte| byte == b':') else {
            return;
        };
        if !line[..colon]
            .trim_ascii()
            .eq_ignore_ascii_case(b"grpc-status")
        {
            return;
        }
        self.frame_status = Some(match std::str::from_utf8(&line[colon + 1..]) {
            Ok(value) => crate::proxy::grpc_proxy::parse_grpc_status_value(value),
            Err(_) => u32::MAX,
        });
    }
}

/// Whether this exchange's response is PASS-THROUGH gRPC-Web in text (base64)
/// framing, or `None` when it is not pass-through gRPC-Web at all.
///
/// Pass-through means the client spoke gRPC-Web and no `grpc_web` translator
/// rewrote the request, so the backend answers in gRPC-Web itself. The
/// response's own gRPC-Web media type decides the framing; the client's
/// negotiated type is the fallback when the response names none.
pub(crate) fn passthrough_response_text_mode(
    ctx: &RequestContext,
    response_content_type: Option<&str>,
) -> Option<bool> {
    let client_content_type = retained_response_content_type(ctx)?;
    if request_is_grpc_web_translated(ctx) {
        return None;
    }
    Some(
        match response_content_type.filter(|ct| is_grpc_web_content_type(ct)) {
            Some(content_type) => is_grpc_web_text(content_type),
            None => is_grpc_web_text(client_content_type),
        },
    )
}

/// [`PassthroughFraming`] of this exchange's response when it is PASS-THROUGH
/// gRPC-Web (see [`passthrough_response_text_mode`]), else `None`.
pub(crate) fn passthrough_response_framing(
    ctx: &RequestContext,
    response_headers: &HashMap<String, String>,
) -> Option<PassthroughFraming> {
    let content_type = response_headers.get("content-type").map(String::as_str);
    let text_mode = passthrough_response_text_mode(ctx, content_type)?;
    Some(PassthroughFraming::from_response(
        text_mode,
        response_headers,
    ))
}

/// [`passthrough_response_framing`] for a caller that already knows the
/// exchange is pass-through gRPC-Web: `client_content_type` names the framing
/// when the context retained no client representation.
pub(crate) fn passthrough_response_framing_or(
    ctx: &RequestContext,
    response_headers: &HashMap<String, String>,
    client_content_type: &str,
) -> PassthroughFraming {
    if let Some(framing) = passthrough_response_framing(ctx, response_headers) {
        return framing;
    }
    let text_mode = is_grpc_web_text(client_content_type);
    PassthroughFraming::from_response(text_mode, response_headers)
}

/// Start a [`GrpcWebTrailerStatusObserver`] for this exchange's response when
/// it is PASS-THROUGH gRPC-Web (see [`passthrough_response_text_mode`]).
///
/// Boxed so the streaming relays that hold it across awaits pay one pointer in
/// their future state, and only pass-through gRPC-Web pays the allocation.
pub(crate) fn passthrough_trailer_status_observer(
    ctx: &RequestContext,
    response_headers: &HashMap<String, String>,
) -> Option<Box<GrpcWebTrailerStatusObserver>> {
    passthrough_response_framing(ctx, response_headers).map(|framing| Box::new(framing.observer()))
}

/// The terminal status a complete PASS-THROUGH gRPC-Web response body carries
/// in its final frame. `None` when the exchange is not pass-through gRPC-Web
/// or the body has no final trailer frame naming a status.
pub(crate) fn passthrough_body_trailer_status(
    ctx: &RequestContext,
    response_headers: &HashMap<String, String>,
    body: &[u8],
) -> Option<PassthroughGrpcStatus> {
    let framing = passthrough_response_framing(ctx, response_headers)?;
    let mut observer = framing.observer();
    observer.push(body);
    observer.outcome()
}

/// The first non-empty `grpc-message` line of an uncompressed gRPC-Web trailer
/// frame payload, as it is on the wire. A value that is not UTF-8 is skipped.
fn trailer_payload_grpc_message(payload: &[u8]) -> Option<String> {
    payload.split(|&byte| byte == b'\n').find_map(|line| {
        let colon = line.iter().position(|&byte| byte == b':')?;
        let (name, value) = (&line[..colon], &line[colon + 1..]);
        if !name.trim_ascii().eq_ignore_ascii_case(b"grpc-message") {
            return None;
        }
        // The trim also takes the line's own carriage return.
        let value = std::str::from_utf8(value).ok()?.trim();
        (!value.is_empty()).then(|| value.to_string())
    })
}

/// The terminal status and message the final trailer frame of a complete
/// gRPC-Web body carries, read in the framing its own `content-type` declares,
/// whether the exchange is pass-through or translated. `Err` names why a frame
/// that is present cannot be read. `None` when the headers do not declare
/// gRPC-Web or the body has no final trailer frame naming a status.
pub(crate) fn grpc_web_body_trailer_terminal(
    response_headers: &HashMap<String, String>,
    body: &[u8],
) -> Option<Result<GrpcWebTerminal, GrpcWebTrailerUnreadable>> {
    let content_type = response_headers.get("content-type")?;
    if !is_grpc_web_content_type(content_type) {
        return None;
    }
    let mut observer =
        PassthroughFraming::from_response(is_grpc_web_text(content_type), response_headers)
            .observer();
    observer.trailer_payload = Some(Vec::new());
    observer.push(body);
    Some(match observer.outcome()? {
        PassthroughGrpcStatus::Status(status) => Ok(GrpcWebTerminal {
            status,
            message: observer
                .trailer_payload
                .as_deref()
                .and_then(trailer_payload_grpc_message),
        }),
        PassthroughGrpcStatus::Unreadable(reason) => Err(reason),
    })
}

/// Record the authoritative response message count for a complete, buffered
/// backend body, when the transaction observes gRPC messages.
///
/// A PASS-THROUGH gRPC-Web body is counted on its decoded frame stream (see
/// [`GrpcWebTrailerStatusObserver::messages`]): its own trailer frame is
/// metadata and `grpc-web-text` is base64, so neither is a native message.
/// Every other body is already the backend's native length-prefixed framing.
/// `fetch_max` keeps a retried or replayed buffer from inflating the count.
pub(crate) fn record_backend_response_grpc_message_count(
    ctx: &RequestContext,
    response_headers: &HashMap<String, String>,
    body: &[u8],
) {
    use crate::plugins::mesh::prometheus_helpers as helpers;
    if !helpers::request_observes_grpc_messages(ctx) {
        return;
    }
    let Some(framing) = passthrough_response_framing(ctx, response_headers) else {
        helpers::record_complete_grpc_message_count(&ctx.grpc_response_messages_observed, body);
        return;
    };
    let mut observer = framing.observer();
    observer.push(body);
    ctx.grpc_response_messages_observed
        .fetch_max(observer.messages(), Ordering::Release);
}

/// Whether this request uploads PASS-THROUGH gRPC-Web in text (base64)
/// framing, or `None` when its upload is not pass-through gRPC-Web at all.
///
/// Pass-through means the client spoke gRPC-Web and no `grpc_web` translator
/// rewrote the request, so the backend receives the client's own framing. The
/// request's own `Content-Type`, classified at frontend intake, decides the
/// mode: the negotiated response type can name the other one.
fn passthrough_request_text_mode(ctx: &RequestContext) -> Option<bool> {
    if !ctx.request_is_grpc_web() || request_is_grpc_web_translated(ctx) {
        return None;
    }
    Some(ctx.request_is_grpc_web_text())
}

/// Count the gRPC messages in a complete request body into `counter`.
///
/// A PASS-THROUGH gRPC-Web upload (`passthrough_text_mode` is `Some`) is
/// counted on its decoded frame stream: `grpc-web-text` is base64 and a
/// trailer frame is metadata, so neither is a native message. Every other body
/// is already native length-prefixed framing (a translated upload was decoded
/// by this plugin's request transform). `fetch_max` keeps a retried or
/// replayed buffer from inflating the count.
fn record_request_messages(counter: &AtomicU64, passthrough_text_mode: Option<bool>, body: &[u8]) {
    use crate::plugins::mesh::prometheus_helpers as helpers;
    let Some(text_mode) = passthrough_text_mode else {
        helpers::record_complete_grpc_message_count(counter, body);
        return;
    };
    let mut observer = GrpcWebTrailerStatusObserver::new(text_mode);
    observer.push(body);
    counter.fetch_max(observer.messages(), Ordering::Release);
}

/// Record the authoritative request message count for a complete, buffered
/// backend-visible body, when the transaction observes gRPC messages. See
/// [`record_request_messages`] for how a pass-through gRPC-Web upload counts.
pub(crate) fn record_request_grpc_message_count(ctx: &RequestContext, body: &[u8]) {
    if crate::plugins::mesh::prometheus_helpers::request_observes_grpc_messages(ctx) {
        record_request_messages(
            &ctx.grpc_request_messages_observed,
            passthrough_request_text_mode(ctx),
            body,
        );
    }
}

/// A request's gRPC message counter, captured with its upload framing so a
/// dispatch whose context a later phase consumes can still count the
/// backend-visible body.
pub(crate) struct RequestGrpcMessageCounter {
    messages: std::sync::Arc<AtomicU64>,
    passthrough_text_mode: Option<bool>,
}

impl RequestGrpcMessageCounter {
    /// `None` when the transaction does not observe gRPC messages.
    pub(crate) fn for_request(ctx: &RequestContext) -> Option<Self> {
        use crate::plugins::mesh::prometheus_helpers as helpers;
        if !helpers::request_observes_grpc_messages(ctx) {
            return None;
        }
        Some(Self {
            messages: std::sync::Arc::clone(&ctx.grpc_request_messages_observed),
            passthrough_text_mode: passthrough_request_text_mode(ctx),
        })
    }

    /// Count a complete backend-visible request body.
    pub(crate) fn record(&self, body: &[u8]) {
        record_request_messages(&self.messages, self.passthrough_text_mode, body);
    }
}

/// Framing of this request's backend-visible upload, as a gRPC message scanner
/// reads it while the upload streams.
///
/// A PASS-THROUGH gRPC-Web upload keeps the client's framing: its trailer
/// frame is metadata and `grpc-web-text` is base64, so neither is read as
/// native length prefixes. Every other upload is native framing (a translated
/// upload was decoded by this plugin's request transform).
pub(crate) fn request_upload_grpc_message_framing(
    ctx: &RequestContext,
) -> crate::plugins::mesh::prometheus_helpers::GrpcMessageFraming {
    use crate::plugins::mesh::prometheus_helpers::GrpcMessageFraming;
    match passthrough_request_text_mode(ctx) {
        Some(text_mode) => GrpcMessageFraming::grpc_web(text_mode),
        None => GrpcMessageFraming::Native,
    }
}

/// The message tap a STREAMED upload's body adapter feeds for gRPC message
/// accounting, reading the upload's own framing (see
/// [`request_upload_grpc_message_framing`]). `None` when the transaction does
/// not observe gRPC messages.
pub(crate) fn request_stream_grpc_message_tap(
    ctx: &RequestContext,
) -> Option<crate::plugins::mesh::prometheus_helpers::GrpcMessageTap> {
    use crate::plugins::mesh::prometheus_helpers as helpers;
    if !helpers::request_observes_grpc_messages(ctx) {
        return None;
    }
    Some(helpers::GrpcMessageTap::new(
        std::sync::Arc::clone(&ctx.grpc_request_messages_observed),
        request_upload_grpc_message_framing(ctx),
    ))
}

/// Whether this request uploads PASS-THROUGH `grpc-web-text` (base64), which
/// only a text-mode message scanner can read.
pub(crate) fn request_uploads_passthrough_grpc_web_text(ctx: &RequestContext) -> bool {
    passthrough_request_text_mode(ctx) == Some(true)
}

/// Compare an existing trailer-frame suffix against the reconciled trailers
/// without retaining a rebuilt frame or a decoded body copy.
///
/// `text_suffix` is `Some` for a text-mode body: the group the suffix starts
/// in, recorded by the full-body scan that already validated the armouring.
/// Decoding resumes there, so the comparison decodes only the trailer suffix
/// (header and payload in ONE pass) rather than re-decoding the whole body.
fn trailer_suffix_matches_reconciled(
    body: &[u8],
    text_suffix: Option<Base64GroupPosition>,
    suffix_start: usize,
    frame_header: &[u8; GRPC_FRAME_HEADER_BYTES],
    trailer_plan: &TrailerFramePlan<'_>,
) -> bool {
    if let Some(group) = text_suffix {
        if group.binary_offset > suffix_start {
            return false;
        }
        let mut iter = Base64DecodedByteIter::resuming(body, group, suffix_start);
        if frame_header
            .iter()
            .any(|&expected| iter.next() != Some(expected))
        {
            return false;
        }
        let mut cmp = PullByteComparer {
            iter: &mut iter,
            mismatch: false,
        };
        if !trailer_plan.write(&mut cmp) {
            return false;
        }
        !cmp.mismatch && iter.next().is_none()
    } else {
        if suffix_start > body.len() {
            return false;
        }
        let suffix = &body[suffix_start..];
        if suffix.len() < GRPC_FRAME_HEADER_BYTES
            || suffix[..GRPC_FRAME_HEADER_BYTES] != frame_header[..]
        {
            return false;
        }
        let mut cmp = ObservedSliceComparer {
            observed: &suffix[GRPC_FRAME_HEADER_BYTES..],
            pos: 0,
            mismatch: false,
        };
        if !trailer_plan.write(&mut cmp) {
            return false;
        }
        !cmp.mismatch && cmp.pos == cmp.observed.len()
    }
}

/// Pull-comparer: [`TrailerFramePlan::write`] expected bytes against an
/// observed byte iterator (text-mode stream decode).
struct PullByteComparer<'a, I: Iterator<Item = u8>> {
    iter: &'a mut I,
    mismatch: bool,
}

impl<I: Iterator<Item = u8>> TrailerPayloadSink for PullByteComparer<'_, I> {
    fn append(&mut self, bytes: &[u8]) -> bool {
        if self.mismatch {
            return false;
        }
        for &expected in bytes {
            match self.iter.next() {
                Some(observed) if observed == expected => {}
                _ => {
                    self.mismatch = true;
                    return false;
                }
            }
        }
        true
    }
}

/// Slice comparer for binary-mode trailer payloads (random access, no copy).
struct ObservedSliceComparer<'a> {
    observed: &'a [u8],
    pos: usize,
    mismatch: bool,
}

impl TrailerPayloadSink for ObservedSliceComparer<'_> {
    fn append(&mut self, bytes: &[u8]) -> bool {
        if self.mismatch {
            return false;
        }
        let Some(end) = self.pos.checked_add(bytes.len()) else {
            self.mismatch = true;
            return false;
        };
        if end > self.observed.len() || self.observed[self.pos..end] != *bytes {
            self.mismatch = true;
            return false;
        }
        self.pos = end;
        true
    }
}

/// Fixed-scratch iterator over standard-base64-decoded bytes, resuming at a
/// recorded group and skipping up to a binary offset so callers can address a
/// trailer region without retaining — or re-decoding — the body before it.
struct Base64DecodedByteIter<'a> {
    encoded: &'a [u8],
    enc_pos: usize,
    scratch: [u8; 3],
    scratch_len: usize,
    scratch_pos: usize,
    binary_emitted: usize,
    skip_until: usize,
    failed: bool,
}

impl<'a> Base64DecodedByteIter<'a> {
    /// Start decoding at `group` (an already-validated group boundary) and
    /// yield bytes from binary offset `skip_until` onward.
    fn resuming(encoded: &'a [u8], group: Base64GroupPosition, skip_until: usize) -> Self {
        Self {
            encoded,
            enc_pos: group.encoded_offset,
            scratch: [0u8; 3],
            scratch_len: 0,
            scratch_pos: 0,
            binary_emitted: group.binary_offset,
            skip_until,
            failed: false,
        }
    }

    fn refill(&mut self) -> bool {
        if self.failed {
            return false;
        }
        if self.enc_pos >= self.encoded.len() {
            return false;
        }
        if self.enc_pos + 4 > self.encoded.len() || !self.encoded.len().is_multiple_of(4) {
            self.failed = true;
            return false;
        }
        let group = &self.encoded[self.enc_pos..self.enc_pos + 4];
        if !is_base64_alphabet(group[0]) || !is_base64_alphabet(group[1]) {
            self.failed = true;
            return false;
        }
        match (group[2], group[3]) {
            (b'=', b'=') => {}
            (b'=', _) => {
                self.failed = true;
                return false;
            }
            (third, b'=') if is_base64_alphabet(third) => {}
            (third, fourth) if is_base64_alphabet(third) && is_base64_alphabet(fourth) => {}
            _ => {
                self.failed = true;
                return false;
            }
        }
        match BASE64.decode_slice(group, &mut self.scratch) {
            Ok(n) => {
                self.scratch_len = n;
                self.scratch_pos = 0;
                self.enc_pos += 4;
                true
            }
            Err(_) => {
                self.failed = true;
                false
            }
        }
    }
}

impl Iterator for Base64DecodedByteIter<'_> {
    type Item = u8;

    fn next(&mut self) -> Option<u8> {
        loop {
            if self.failed {
                return None;
            }
            if self.scratch_pos < self.scratch_len {
                let byte = self.scratch[self.scratch_pos];
                self.scratch_pos += 1;
                let at = self.binary_emitted;
                self.binary_emitted = self.binary_emitted.saturating_add(1);
                if at < self.skip_until {
                    continue;
                }
                return Some(byte);
            }
            if !self.refill() {
                return None;
            }
        }
    }
}

fn rebuild_binary_grpc_web_trailer_suffix(
    body: &[u8],
    suffix_start: usize,
    frame_header: &[u8; GRPC_FRAME_HEADER_BYTES],
    trailer_plan: &TrailerFramePlan<'_>,
    output: &mut crate::proxy::response_buffer_budget::BoundedResponseBodySink,
) -> bool {
    if suffix_start > body.len() {
        return false;
    }
    if !output.push(&body[..suffix_start]) {
        return false;
    }
    if !output.push(frame_header) {
        return false;
    }
    trailer_plan.write(output)
}

fn rebuild_text_grpc_web_trailer_suffix(
    encoded: &[u8],
    suffix_start: usize,
    frame_header: &[u8; GRPC_FRAME_HEADER_BYTES],
    trailer_plan: &TrailerFramePlan<'_>,
    output: &mut crate::proxy::response_buffer_budget::BoundedResponseBodySink,
) -> bool {
    use std::io::Write;
    let engine = BASE64;
    {
        let mut encoder = base64::write::EncoderWriter::new(&mut *output, &engine);
        let mut binary_pos = 0usize;
        let prefix_ok = stream_decode_base64_groups(encoded, |decoded| {
            if binary_pos >= suffix_start {
                return true;
            }
            let remaining = suffix_start - binary_pos;
            let take = remaining.min(decoded.len());
            if encoder.write_all(&decoded[..take]).is_err() {
                return false;
            }
            binary_pos = binary_pos.saturating_add(take);
            true
        });
        if !prefix_ok || binary_pos != suffix_start {
            return false;
        }
        if encoder.write_all(frame_header).is_err() {
            return false;
        }
        if !trailer_plan.write(&mut WriterTrailerPayloadSink(&mut encoder)) {
            return false;
        }
        if encoder.finish().is_err() {
            return false;
        }
    }
    true
}

/// Locate the start of the contiguous trailer-frame suffix that reaches
/// end-of-stream on a fully valid gRPC/gRPC-Web frame sequence.
///
/// Returns `None` when the stream is malformed (length overrun / trailing
/// garbage) or does not end in a trailer frame — matching the fail-closed
/// contract of the previous quadratic truncate loop without mutating `data`.
fn trailing_trailer_suffix_start(data: &[u8]) -> Option<usize> {
    let mut pos = 0;
    let mut suffix_start: Option<usize> = None;
    while pos + 5 <= data.len() {
        let flag = data[pos];
        let len = u32::from_be_bytes([data[pos + 1], data[pos + 2], data[pos + 3], data[pos + 4]])
            as usize;
        let frame_start = pos;
        pos += 5;
        if pos + len > data.len() {
            return None;
        }
        if flag == GRPC_FRAME_TRAILER {
            if suffix_start.is_none() {
                suffix_start = Some(frame_start);
            }
        } else {
            // A data (or non-trailer) frame ends any trailer suffix so far.
            suffix_start = None;
        }
        pos += len;
    }
    if pos != data.len() {
        return None;
    }
    suffix_start
}

/// Drop trailing gRPC-Web trailer frames (flag `0x80`) from a binary body so a
/// reconciled frame can replace the transform-phase draft.
///
/// Single O(n) scan: identify the contiguous trailer-frame suffix at EOS and
/// truncate once. Malformed streams leave `data` untouched and return `false`.
pub(crate) fn truncate_trailing_trailer_frames(data: &mut Vec<u8>) -> bool {
    let Some(start) = trailing_trailer_suffix_start(data) else {
        return false;
    };
    data.truncate(start);
    true
}

/// Append-only sink for the trailer-frame payload.
///
/// The payload is built exactly once, by [`TrailerFramePlan::write`], for
/// two very different destinations: the gateway-authored error frames (which are
/// fixed-shape and unbounded by construction) and the retained producer frame,
/// whose upstream-controlled trailer values must not be able to materialise a
/// complete over-ceiling `Vec` before the output bound applies
/// (GHSA-pwcm-6rh8-f2gh). One writer, two sinks — so the two can never drift.
trait TrailerPayloadSink {
    /// `false` means the append was refused and nothing was written.
    fn append(&mut self, bytes: &[u8]) -> bool;
}

impl TrailerPayloadSink for Vec<u8> {
    fn append(&mut self, bytes: &[u8]) -> bool {
        self.extend_from_slice(bytes);
        true
    }
}

impl TrailerPayloadSink for crate::proxy::response_buffer_budget::BoundedResponseBodySink {
    fn append(&mut self, bytes: &[u8]) -> bool {
        self.push(bytes)
    }
}

/// Measure the trailer payload without retaining a byte of it.
///
/// The frame header carries the payload LENGTH, so the length has to be known
/// before the payload can be written — and the retained-response bound
/// (GHSA-pwcm-6rh8-f2gh) forbids learning it by building the payload first and
/// measuring it afterwards, because that complete payload is upstream-controlled
/// and would be resident beside the output sink. So the payload is emitted
/// TWICE from the same writer: once into this counter, once into the final
/// bounded destination. Both passes read the same immutable header map, so they
/// cannot disagree — and the caller re-checks the written length anyway.
///
/// The counter is itself bounded, so a header block that could not fit the frame
/// is refused during the counting pass rather than after it.
struct CountingTrailerPayloadSink {
    len: usize,
    ceiling: usize,
    overflowed: bool,
}

impl CountingTrailerPayloadSink {
    fn with_ceiling(ceiling: usize) -> Self {
        Self {
            len: 0,
            ceiling,
            overflowed: false,
        }
    }
}

impl TrailerPayloadSink for CountingTrailerPayloadSink {
    fn append(&mut self, bytes: &[u8]) -> bool {
        if self.overflowed {
            return false;
        }
        // Checked, not saturating: an arithmetic overflow is an impossible total
        // and must fail closed rather than wrap into an affordable length.
        let Some(next) = self.len.checked_add(bytes.len()) else {
            self.overflowed = true;
            return false;
        };
        if next > self.ceiling {
            self.overflowed = true;
            return false;
        }
        self.len = next;
        true
    }
}

/// Write the payload straight through an [`std::io::Write`] — the base64
/// encoder that streams into the text-mode output sink.
///
/// The encoder writes armoured bytes into the ceiling-bounded sink as they are
/// produced, so neither a complete binary preimage nor a complete encoded
/// `String` is ever materialised beside the output.
struct WriterTrailerPayloadSink<'w, W: std::io::Write>(&'w mut W);

impl<W: std::io::Write> TrailerPayloadSink for WriterTrailerPayloadSink<'_, W> {
    fn append(&mut self, bytes: &[u8]) -> bool {
        self.0.write_all(bytes).is_ok()
    }
}

/// Bytes of the gRPC frame header: one compressed flag plus a 4-byte
/// big-endian message length.
const GRPC_FRAME_HEADER_BYTES: usize = 5;

fn encode_trailer_frame_from_plan(plan: &TrailerFramePlan<'_>) -> Vec<u8> {
    let mut payload: Vec<u8> = Vec::new();
    // A `Vec` sink never refuses, so this is total for the gateway-authored
    // callers; the bounded producer paths build a `TrailerFramePlan` and
    // replay it against a ceiling-bounded sink.
    let _ = plan.write(&mut payload);
    let mut frame = Vec::with_capacity(GRPC_FRAME_HEADER_BYTES + payload.len());
    frame.push(GRPC_FRAME_TRAILER);
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend(payload);
    frame
}

fn build_trailer_frame_with_full_provenance(
    response_headers: &HashMap<String, String>,
    http_status: Option<u16>,
    trailer_name_allowlist: Option<&HashSet<String>>,
    shadowed_trailers: Option<&HashMap<String, [String; 2]>>,
    policy_state: Option<&BufferedInitialResponseHeaderPolicyState>,
) -> Vec<u8> {
    let mut payload: Vec<u8> = Vec::new();
    // A `Vec` sink never refuses, so this is total for the gateway-authored
    // callers; the bounded producer paths build a `TrailerFramePlan` and
    // replay it against a ceiling-bounded sink.
    write_trailer_frame_payload(
        &mut payload,
        response_headers,
        http_status,
        trailer_name_allowlist,
        shadowed_trailers,
        policy_state,
    );
    let mut frame = Vec::with_capacity(GRPC_FRAME_HEADER_BYTES + payload.len());
    frame.push(GRPC_FRAME_TRAILER);
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend(payload);
    frame
}

/// Write the trailer-frame payload (the `name: value\r\n` block that follows the
/// 5-byte frame header) into `payload`.
///
/// Returns `false` only when the sink refused a write, which the bounded
/// producer path treats as "no translation" and fails closed on.
///
/// Single-pass convenience over [`TrailerFramePlan`]. Producers that emit the
/// payload more than once (count, then write or compare) build the plan once
/// and replay it instead, so candidate selection, sorting, and value resolution
/// are not repeated per pass.
fn write_trailer_frame_payload<'a, S: TrailerPayloadSink>(
    payload: &mut S,
    response_headers: &'a HashMap<String, String>,
    http_status: Option<u16>,
    trailer_name_allowlist: Option<&HashSet<String>>,
    shadowed_trailers: Option<&'a HashMap<String, [String; 2]>>,
    policy_state: Option<&'a BufferedInitialResponseHeaderPolicyState>,
) -> bool {
    TrailerFramePlan::new(
        response_headers,
        http_status,
        trailer_name_allowlist,
        shadowed_trailers,
        policy_state,
    )
    .write(payload)
}

/// The trailer-frame fields of one response, selected, ordered, and resolved
/// ONCE.
///
/// The bounded producer paths emit the trailer payload more than once — a
/// counting pass that fixes the frame length, then a writing (or comparing)
/// pass — and every pass must produce identical bytes. Candidate selection,
/// sorting, Connection-listed and provenance filtering, and value resolution
/// are all pure functions of the same immutable inputs, so they run here once
/// and every pass replays the plan.
///
/// Nothing upstream-controlled is CLONED: every value is borrowed from the
/// immutable response map / provenance state, and names are borrowed too
/// unless a key needed normalizing to its lowercase field name. That is what
/// lets the bounded producer path run the plan against a counter and then
/// against the final sink without ever holding a complete trailer payload or a
/// copied upstream value (GHSA-pwcm-6rh8-f2gh).
struct TrailerFramePlan<'a> {
    /// `(lowercase name, resolved value)` in deterministic name order.
    fields: Vec<(std::borrow::Cow<'a, str>, &'a str)>,
    http_status: Option<u16>,
}

impl<'a> TrailerFramePlan<'a> {
    fn new(
        response_headers: &'a HashMap<String, String>,
        http_status: Option<u16>,
        trailer_name_allowlist: Option<&'a HashSet<String>>,
        shadowed_trailers: Option<&'a HashMap<String, [String; 2]>>,
        policy_state: Option<&'a BufferedInitialResponseHeaderPolicyState>,
    ) -> Self {
        use std::borrow::Cow;

        let connection_listed = parse_connection_listed_from_str_map(response_headers);
        // Candidate names are the live view plus any allowlisted trailer that a
        // final initial-header policy removed from the compatibility view.
        // Reserved terminal metadata must still frame from the pre-policy
        // trailer outcome (matching `reconcile_grpc_trailers_from_view`).
        let mut candidate_names: Vec<Cow<'a, str>> = response_headers
            .keys()
            .filter_map(|key| {
                let header = is_valid_trailer_header(key)?;
                let trimmed = key.trim();
                Some(if trimmed == header.as_str() {
                    Cow::Borrowed(trimmed)
                } else {
                    Cow::Owned(header.as_str().to_string())
                })
            })
            .collect();
        // Deterministic ordering: sort by name. Equal names are identical
        // strings, so an unstable sort orders them exactly as a stable one,
        // and every occurrence a candidate contributes carries its name.
        candidate_names.sort_unstable();
        if let Some(allowlist) = trailer_name_allowlist {
            let from_view = candidate_names.len();
            for name in allowlist {
                if is_valid_trailer_header(name).is_some()
                    && candidate_names[..from_view]
                        .binary_search_by(|existing| Ord::cmp(&**existing, name.as_str()))
                        .is_err()
                {
                    candidate_names.push(Cow::Borrowed(name.as_str()));
                }
            }
            if candidate_names.len() > from_view {
                candidate_names.sort_unstable();
            }
        }

        let mut fields = Vec::with_capacity(candidate_names.len());
        for name in candidate_names {
            let name_str: &str = &name;
            if connection_listed
                .iter()
                .any(|listed| listed.eq_ignore_ascii_case(name_str))
            {
                continue;
            }
            if let Some(allowlist) = trailer_name_allowlist
                && !allowlist.contains(name_str)
                && !is_reserved_grpc_web_terminal_metadata(name_str)
            {
                continue;
            }
            let view_value = response_headers
                .get(name_str)
                .map(String::as_str)
                .or_else(|| {
                    response_headers
                        .iter()
                        .find(|(key, _)| key.eq_ignore_ascii_case(name_str))
                        .map(|(_, value)| value.as_str())
                });
            let Some(value) =
                resolve_trailer_frame_value(name_str, view_value, shadowed_trailers, policy_state)
            else {
                continue;
            };
            fields.push((name, value));
        }
        Self {
            fields,
            http_status,
        }
    }

    /// The terminal status [`Self::write`] emits: the first `grpc-status`
    /// occurrence the frame forwards, else the status mapped from the HTTP
    /// status. Callers that record the status read it here so the record and
    /// the client-visible frame cannot disagree (#7811).
    fn emitted_grpc_status(&self) -> u32 {
        self.fields
            .iter()
            .filter(|(name, _)| &**name == "grpc-status")
            .find_map(|(_, value)| first_emittable_grpc_status(value))
            .unwrap_or_else(|| http_response_status_to_grpc_status(self.http_status.unwrap_or(200)))
    }

    /// The terminal status and message [`Self::write`] emits, for callers that
    /// record what the client receives (#8099). The message is the first
    /// non-empty `grpc-message` occurrence the frame forwards.
    fn emitted_terminal(&self) -> GrpcWebTerminal {
        GrpcWebTerminal {
            status: self.emitted_grpc_status(),
            message: self
                .fields
                .iter()
                .filter(|(name, _)| &**name == "grpc-message")
                .find_map(|(_, value)| first_emittable_grpc_message(value))
                .map(str::to_owned),
        }
    }

    /// Emit the planned payload into `payload`. Returns `false` only when the
    /// sink refused a write.
    fn write<S: TrailerPayloadSink>(&self, payload: &mut S) -> bool {
        let mut has_grpc_status = false;
        for (name, value) in &self.fields {
            let name: &str = name;
            let value: &str = value;
            if name == "grpc-status" {
                // Only a present, numeric grpc-status is a valid terminal
                // status, and the first one wins when duplicates are present
                // ([`first_emittable_grpc_status`], shared with
                // [`Self::emitted_grpc_status`]). A malformed one is skipped so
                // the synthesized mapped status below is emitted instead of a
                // bogus (or duplicated) status. The normalized (parsed) value is
                // written, not the raw header, so the frame is self-consistent
                // with what was validated.
                if has_grpc_status {
                    continue;
                }
                let Some(code) = first_emittable_grpc_status(value) else {
                    continue;
                };
                has_grpc_status = true;
                if !payload.append(b"grpc-status: ")
                    || !payload.append(code.to_string().as_bytes())
                    || !payload.append(b"\r\n")
                {
                    return false;
                }
                continue;
            }
            // Multi-value gRPC metadata is stored LF-joined in the string map
            // (see `collect_buffered_grpc_trailers`). A carriage return can only
            // come from a malformed value, not that representation; reject the
            // entire field before splitting so `line\r\ninjected` cannot turn
            // its suffix into a second, apparently valid metadata occurrence.
            if value.contains('\r') {
                continue;
            }
            // Emit each occurrence as its own trailer line and retain the
            // ordinary printable-ASCII check for every LF-separated value. The
            // occurrence is written straight through and never accumulated.
            for occurrence in value.split('\n') {
                if !is_valid_trailer_value(occurrence) {
                    continue;
                }
                if !payload.append(name.as_bytes())
                    || !payload.append(b": ")
                    || !payload.append(occurrence.as_bytes())
                    || !payload.append(b"\r\n")
                {
                    return false;
                }
            }
        }

        // A backend response without a present, numeric grpc-status is
        // malformed / non-gRPC. Apply the official client HTTP→gRPC mapping so
        // intermediaries that return 401/403/404/429/502/503/504 without
        // grpc-status do not collapse to UNKNOWN and break retry
        // classification.
        if !has_grpc_status {
            let mapped = http_response_status_to_grpc_status(self.http_status.unwrap_or(200));
            if !payload.append(b"grpc-status: ")
                || !payload.append(mapped.to_string().as_bytes())
                || !payload.append(b"\r\n")
            {
                return false;
            }
        }
        true
    }
}

/// The first `grpc-status` occurrence a gRPC-Web trailer frame forwards from a
/// stored (LF-joined) value: a value carrying a carriage return is rejected
/// whole, an occurrence must be printable ASCII
/// ([`is_valid_trailer_value`], so a tab is refused) and parse as a number
/// once surrounding spaces are trimmed. An empty (`grpc-status:`) or
/// non-numeric (`grpc-status: abc`) occurrence is malformed and skipped.
pub(crate) fn first_emittable_grpc_status(value: &str) -> Option<u32> {
    if value.contains('\r') {
        return None;
    }
    value
        .split('\n')
        .filter(|occurrence| is_valid_trailer_value(occurrence))
        .find_map(|occurrence| occurrence.trim().parse::<u32>().ok())
}

/// The first non-empty `grpc-message` occurrence a gRPC-Web trailer frame
/// forwards from a stored (LF-joined) value, under the same rules
/// [`TrailerFramePlan::write`] applies: a value carrying a carriage return is
/// rejected whole, and each occurrence must be printable ASCII
/// ([`is_valid_trailer_value`]).
fn first_emittable_grpc_message(value: &str) -> Option<&str> {
    if value.contains('\r') {
        return None;
    }
    value
        .split('\n')
        .filter(|occurrence| is_valid_trailer_value(occurrence))
        .map(str::trim)
        .find(|occurrence| !occurrence.is_empty())
}

/// The terminal status and message of the trailer frame a buffered translated
/// gRPC-Web response is reframed with: the frame
/// [`sync_translated_body_trailer_frame_into`] writes (or found already
/// identical) from `reconciled_trailers` and `http_status`. The buffered
/// gRPC paths record this pair once that sync validated the body's trailer
/// frame, so the logged values are the ones the client receives (#7811,
/// #8099); the map-based refresh reads `grpc-status` without the frame's value
/// checks.
pub(crate) fn translated_trailer_frame_terminal(
    reconciled_trailers: &HashMap<String, String>,
    http_status: Option<u16>,
) -> GrpcWebTerminal {
    TrailerFramePlan::new(reconciled_trailers, http_status, None, None, None).emitted_terminal()
}

/// Parse gRPC length-prefixed frames from a byte buffer.
///
/// Returns a list of (flag, payload) tuples. Used to separate data frames
/// from trailer frames in gRPC-Web responses.
#[allow(dead_code)]
pub(crate) fn parse_grpc_frames(data: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut frames = Vec::new();
    let mut pos = 0;
    while pos + 5 <= data.len() {
        let flag = data[pos];
        let len = u32::from_be_bytes([data[pos + 1], data[pos + 2], data[pos + 3], data[pos + 4]])
            as usize;
        pos += 5;
        if pos + len > data.len() {
            break;
        }
        frames.push((flag, data[pos..pos + len].to_vec()));
        pos += len;
    }
    frames
}

/// Map an original gRPC-Web content-type to the canonical response content-type.
///
/// Preserves any supported message-format suffix (`+proto`, `+json`, `+thrift`,
/// or another valid `+subtype`). Unrecognized inputs fall back to binary
/// `application/grpc-web` rather than reflecting hostile values.
pub(crate) fn response_content_type(original_ct: &str) -> String {
    match grpc_web_media_type(original_ct) {
        Some(media) => canonical_grpc_web_content_type(&media),
        None => APPLICATION_GRPC_WEB.to_string(),
    }
}

#[async_trait]
impl Plugin for GrpcWebPlugin {
    fn name(&self) -> &str {
        "grpc_web"
    }

    fn is_authorize_plugin(&self) -> bool {
        false
    }

    fn priority(&self) -> u16 {
        super::priority::GRPC_WEB
    }

    fn lifecycle_hooks(&self) -> crate::plugins::PluginHooks {
        crate::plugins::PluginHooks::ON_REQUEST_RECEIVED
            | crate::plugins::PluginHooks::BEFORE_PROXY
            | crate::plugins::PluginHooks::AFTER_PROXY
    }

    fn supported_protocols(&self) -> &'static [ProxyProtocol] {
        HTTP_GRPC_PROTOCOLS
    }

    fn enforces_finalized_request_policy(&self) -> bool {
        true
    }

    fn modifies_request_headers(&self) -> bool {
        true
    }

    fn modifies_request_body(&self) -> bool {
        true
    }

    fn needs_final_request_body_context(&self) -> bool {
        // H1/H2 creates the mutable body-hook context only for plugins that opt
        // in here. Multi-instance text decode and final framing validation must
        // see the owner/once metadata just like the H3 path does.
        true
    }

    fn should_buffer_request_body(&self, ctx: &RequestContext) -> bool {
        // gRPC-Web does not support client/request streaming. Buffer both
        // owned modes so binary passthrough and decoded text traverse the same
        // complete-envelope validation boundary before backend dispatch.
        // Native gRPC requests have no translation state and remain streaming.
        //
        // Keyed on typed plugin state (`request_was_translated`), never on
        // plugin-writable `ctx.metadata["grpc_web_mode"]` (#7811): a custom
        // plugin writing that metadata key cannot force buffering, and a
        // claimed request whose metadata staging was later corrupted still
        // buffers so the owner's final request-body hook can fail closed.
        request_was_translated(ctx)
    }

    fn requires_response_body_buffering(&self) -> bool {
        // The shared streaming adapter relays DATA incrementally and converts
        // the terminal native trailer block into one body-framed gRPC-Web
        // trailer. Explicit buffer mode and other body plugins may still select
        // the slice-based transform below.
        false
    }

    fn should_buffer_response_body(&self, _ctx: &RequestContext) -> bool {
        false
    }

    fn should_buffer_response_body_for_content_type(
        &self,
        _ctx: &RequestContext,
        _content_type: Option<&str>,
        _response_status: u16,
        _response_headers: &HashMap<String, String>,
    ) -> bool {
        false
    }

    fn should_release_response_body_before_content_type_rewrite(
        &self,
        _ctx: &RequestContext,
        _response_status: u16,
        _response_headers: &HashMap<String, String>,
    ) -> bool {
        false
    }

    async fn on_request_received(&self, ctx: &mut RequestContext) -> PluginResult {
        // Always strip the reserved mode header from inbound headers. The
        // plugin keeps translation mode in owner-scoped metadata and never
        // emits this header, so a client-supplied copy is never gateway state
        // and must not reach the backend, in any spelling a backend reads as it.
        remove_backend_equivalent_request_headers(&mut ctx.headers, HEADER_GRPC_WEB_MODE);

        let Some(content_type) = ctx.headers.get("content-type") else {
            return PluginResult::Continue;
        };
        let Some(request_media) = grpc_web_media_type(content_type) else {
            return PluginResult::Continue;
        };
        // Owned only once the request is known to be gRPC-Web: the headers
        // are mutated below while the original value is still logged.
        let content_type = content_type.clone();

        // First effective instance in configured order owns translation. A
        // later instance must not overwrite shared staging or re-claim when the
        // content-type is somehow still gRPC-Web (fail closed).
        if let Some(owner) = ctx
            .plugin_state()
            .and_then(|state| state.grpc_web_owner_instance_id)
        {
            debug!(
                plugin = "grpc_web",
                instance = %self.instance_id_str,
                owner,
                "Skipping gRPC-Web claim; another instance already owns translation"
            );
            return PluginResult::Continue;
        }

        // Request decoding mode follows Content-Type only.
        let mode = if request_media.mode == GrpcWebMode::Text {
            "text"
        } else {
            "binary"
        };
        // Native gRPC label for the backend-bound request. The wire MODE is
        // translated; the message serialization named by the format suffix is
        // not, so the suffix has to survive onto `application/grpc`.
        let native_ct = native_grpc_content_type(&request_media);

        // Response encoding follows Accept negotiation (default: request CT).
        // Negotiate before claiming ownership so a 406 does not leave a
        // half-owned translation claim for later hooks to honor.
        let accept = request_accept_header(ctx);
        let response_ct = match accept
            .and_then(|accept| negotiate_response_media_type(&content_type, accept.as_deref()))
        {
            Ok(negotiated) => negotiated,
            Err(err) => {
                debug!(
                    plugin = "grpc_web",
                    instance = %self.instance_id_str,
                    ?err,
                    "Rejecting gRPC-Web request: Accept negotiation failed"
                );
                ctx.metadata
                    .insert(META_GRPC_WEB_ACCEPT_REJECTED.to_string(), "1".to_string());
                return PluginResult::Reject {
                    status_code: 406,
                    body:
                        r#"{"error":"Not Acceptable: no supported gRPC-Web response media type"}"#
                            .to_string(),
                    headers: HashMap::from([
                        ("content-type".to_string(), "application/json".to_string()),
                        ("vary".to_string(), "Accept".to_string()),
                        (HEADER_GRPC_WEB_ACCEPT_REJECTED.to_string(), "1".to_string()),
                    ]),
                };
            }
        };

        debug!(
            plugin = "grpc_web",
            instance = %self.instance_id_str,
            mode = mode,
            original_ct = %content_type,
            response_ct = %response_ct,
            "Detected gRPC-Web request; claiming translation ownership"
        );

        // Typed translation state and ownership for every runtime gate
        // (assertion-route refusal, request buffering, trailer handling, H3
        // flavor promotion, and fail-closed owner hooks; #7811).
        // `META_GRPC_WEB_OWNER` and `META_GRPC_WEB_MODE` below are retained as
        // informational metadata for logging and staging consistency checks.
        {
            let state = ctx.plugin_state_mut();
            state.grpc_web_translated = true;
            state.grpc_web_owner_instance_id = Some(self.instance_id);
        }

        // Canonical shared markers for proxy/H3 consumers, plus namespaced
        // per-instance staging so siblings cannot collide on mode state.
        // `META_GRPC_WEB_ORIGINAL_CT` stores the negotiated response media type
        // (already canonical), not the request Content-Type.
        ctx.metadata.insert(
            META_GRPC_WEB_OWNER.to_string(),
            self.instance_id_str.clone(),
        );
        ctx.metadata
            .insert(META_GRPC_WEB_MODE.to_string(), mode.to_string());
        ctx.metadata
            .insert(META_GRPC_WEB_ORIGINAL_CT.to_string(), response_ct);
        ctx.metadata
            .insert(self.instance_mode_key.clone(), mode.to_string());
        ctx.metadata
            .insert(self.instance_native_ct_key.clone(), native_ct.clone());

        // Rewrite content-type so downstream plugins and the gRPC proxy
        // treat this as a native gRPC request. Sibling instances then see
        // `application/grpc*` and do not attempt a second claim.
        ctx.headers.insert("content-type".to_string(), native_ct);

        PluginResult::Continue
    }

    async fn before_proxy(
        &self,
        ctx: &mut RequestContext,
        headers: &mut HashMap<String, String>,
    ) -> PluginResult {
        // Only the translation owner rewrites the outgoing request headers.
        if !self.is_translation_owner(ctx) {
            return PluginResult::Continue;
        }

        if self.owned_translation_mode(ctx).is_none() {
            debug!(
                plugin = "grpc_web",
                instance = %self.instance_id_str,
                "Fail closed: translation owner missing or malformed mode staging"
            );
            // The claim rewrote the request to native gRPC, so dispatching it
            // without the owner's translation would hand the backend an
            // undecoded, unvalidated gRPC-Web envelope.
            return invalid_grpc_web_request(ERR_TRANSLATION_STATE_INVALID);
        }

        // Ensure outgoing content-type is native gRPC, keeping the request's
        // message-format suffix (`+json`, a custom codec) that
        // `on_request_received` already translated onto it.
        let native_ct = self
            .owned_native_content_type(ctx)
            .unwrap_or("application/grpc")
            .to_string();
        headers.insert("content-type".to_string(), native_ct);
        ctx.plugin_state_mut().grpc_web_translated = true;

        // Remove headers that are gRPC-Web specific and shouldn't reach the
        // backend, in every spelling a backend reads as `x-grpc-web`.
        remove_backend_equivalent_request_headers(headers, "x-grpc-web");

        PluginResult::Continue
    }

    async fn transform_request_body_with_context(
        &self,
        ctx: &mut RequestContext,
        body: &[u8],
        _content_type: Option<&str>,
        _request_headers: &HashMap<String, String>,
    ) -> Option<Vec<u8>> {
        if !self.is_translation_owner(ctx) {
            return None;
        }
        // Exactly-once translation across the effective instance chain.
        if ctx.metadata.contains_key(META_GRPC_WEB_REQUEST_DECODED) {
            return None;
        }
        // Copy the mode out before touching `ctx.metadata` below.
        let is_text = match self.owned_translation_mode(ctx) {
            Some(mode) => mode == "text",
            None => {
                debug!(
                    plugin = "grpc_web",
                    instance = %self.instance_id_str,
                    "Fail closed: refusing request-body decode without valid mode staging"
                );
                // Refuse the decode AND latch the refusal: the final hook must
                // reject even if the staging is later restored to a valid mode,
                // because this body was never translated.
                self.latch_request_translation_error(ctx, ERR_TRANSLATION_STATE_INVALID);
                return None;
            }
        };
        if body.is_empty() {
            return None;
        }

        // Decode from owner-scoped metadata so sibling instances never collide.
        let decoded = if is_text {
            // Charge the decoded size (at most three quarters of the base64
            // input) to the request-decode budget BEFORE the decoder allocates
            // it, as `body_validator` does. The charge is handed to the
            // transform chain, which keeps it until the buffered-request
            // charge covers the replacement (`with_replacement_decode_charge`).
            let mut decode_charge = ResponseBufferReservation::new();
            if !decode_charge.reserve_in(self.request_decode_budget, body.len() / 4 * 3) {
                crate::warn_sampled!(
                    plugin = "grpc_web",
                    "Request-decode budget refused a gRPC-Web text request decode"
                );
                // Latched like a decode failure so the final hook refuses the
                // request instead of forwarding untranslated base64.
                self.latch_request_translation_error(ctx, ERR_TEXT_DECODE_CAPACITY);
                return None;
            }
            match decode_grpc_web_text_body(body) {
                Some(decoded) => {
                    hand_off_replacement_decode_charge(DecodeChargeHold::new(decode_charge));
                    debug!(
                        plugin = "grpc_web",
                        instance = %self.instance_id_str,
                        original_len = body.len(),
                        decoded_len = decoded.len(),
                        "Base64-decoded gRPC-Web text request body"
                    );
                    Some(decoded)
                }
                None => {
                    debug!(
                        plugin = "grpc_web",
                        instance = %self.instance_id_str,
                        "Failed to base64-decode gRPC-Web text request body"
                    );
                    // Latch the failure instead of relying on the envelope
                    // validator: it judges native framing only, so raw binary
                    // frames sent under a text media type (which are not
                    // base64) would otherwise pass it and reach the backend
                    // without ever being decoded.
                    self.latch_request_translation_error(ctx, ERR_TEXT_BODY_NOT_BASE64);
                    return None;
                }
            }
        } else {
            None
        };
        let framed = decoded.as_deref().unwrap_or(body);

        // Split the terminal trailer frame, if any, off the message frames. The
        // backend-bound body keeps only DATA; the trailer block is staged for
        // conversion into a real HTTP/2 TRAILERS frame at dispatch.
        let split = match split_request_trailer_frame(framed) {
            Ok(split) => split,
            Err(error) => {
                debug!(
                    plugin = "grpc_web",
                    instance = %self.instance_id_str,
                    reason = error,
                    "Rejecting gRPC-Web request trailer frame"
                );
                // This hook cannot reject. Stage the diagnostic and mark the
                // request translated so `on_final_request_body_with_context`
                // fails it closed with a field-specific message.
                self.latch_request_translation_error(ctx, error);
                return None;
            }
        };

        let stripped = match split {
            Some(frame) => {
                debug!(
                    plugin = "grpc_web",
                    instance = %self.instance_id_str,
                    trailer_count = frame.trailers.len(),
                    data_len = frame.data_end,
                    "Converted gRPC-Web request trailer frame to native gRPC trailers"
                );
                let RequestTrailerFrame {
                    data_end,
                    mut trailers,
                } = frame;
                // A route-configured credential header location (a `key_auth`
                // `header:<name>`, a custom JWT header) or an owned claim
                // destination (`claim_headers`) is per-route, so the static
                // trailer predicate cannot know it. Drop it here, the same
                // late-boundary rule every native trailer relay applies
                // (`strip_configured_credential_request_trailers`).
                let received_entries = trailers.len();
                trailers.retain(|(name, _)| !ctx.request_trailer_must_be_stripped(name));
                let carried_only_credentials = received_entries > 0 && trailers.is_empty();
                // The trailer frame is about to leave the body for good, so the
                // validated block goes into request-private TYPED state that
                // dispatch reads directly — not into plugin-writable metadata,
                // where a later hook could delete or rewrite the only copy. A
                // block that carried only credential locations stages nothing;
                // every other block (an empty one included) keeps the staging
                // validation.
                if !carried_only_credentials {
                    let Some(staged) = StagedRequestTrailers::from_validated_pairs(trailers) else {
                        self.latch_request_translation_error(ctx, ERR_TRAILER_STAGING_FAILED);
                        return None;
                    };
                    ctx.grpc_web_request_trailers = staged;
                }
                Some(data_end)
            }
            None => None,
        };
        // `framed` borrows `decoded`; that borrow ends above so the text-mode
        // decode can be moved out below.
        let output = match (stripped, decoded) {
            // Text mode: drop the trailer frame from the decoded buffer in place
            // rather than copying its message frames into a second buffer that
            // nothing charges until the transform returns (issue #7811).
            (Some(data_end), Some(mut decoded)) => {
                decoded.truncate(data_end);
                decoded
            }
            (Some(data_end), None) => body.get(..data_end)?.to_vec(),
            // Nothing to strip: forward the decoded bytes in text mode, and
            // leave a binary body untouched.
            (None, decoded) => decoded?,
        };

        ctx.metadata.insert(
            META_GRPC_WEB_REQUEST_DECODED.to_string(),
            self.instance_id_str.clone(),
        );
        Some(output)
    }

    async fn on_final_request_body_with_context(
        &self,
        ctx: &mut RequestContext,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> PluginResult {
        // Only the translation owner validates gRPC-Web framing. Followers
        // must not re-validate (or reject) after the owner's decode.
        if !self.is_translation_owner(ctx) {
            return PluginResult::Continue;
        }
        if self.owned_translation_mode(ctx).is_none() {
            debug!(
                plugin = "grpc_web",
                instance = %self.instance_id_str,
                "Fail closed: translation owner missing mode staging at final request body"
            );
            // This is the owner's last decision before dispatch: without valid
            // staging the body was never provably translated.
            return invalid_grpc_web_request(ERR_TRANSLATION_STATE_INVALID);
        }
        // A request-body translation failure latched by the body transform (a
        // trailer frame that failed validation, an undecodable text body, or
        // missing staging) is a terminal client error: reject with its
        // field-specific diagnostic before the request can reach the backend.
        // A text decode the request-decode budget refused is the gateway's
        // capacity terminal instead.
        if let Some(error) = ctx.metadata.get(META_GRPC_WEB_REQUEST_TRAILER_ERROR) {
            if error == ERR_TEXT_DECODE_CAPACITY {
                return request_decode_capacity_refusal(ctx);
            }
            return invalid_grpc_web_request(error);
        }
        validate_grpc_web_request_frames(body, headers)
            .map_or_else(invalid_grpc_web_request, |()| PluginResult::Continue)
    }

    fn may_modify_response_content_type(
        &self,
        ctx: &RequestContext,
        _response_content_type: Option<&str>,
    ) -> bool {
        // `after_proxy` relabels the response `Content-Type` to the gRPC-Web
        // variant exactly when `on_request_received` recorded the original
        // gRPC-Web content-type — independent of the backend response type, so
        // the request marker alone is the precise signal. Signal that so an
        // already-buffered response is inspected against its final gRPC-Web
        // representation instead of trusting the backend's
        // `application/grpc` header for the content-type refinement decision.
        retained_response_content_type(ctx).is_some()
    }

    /// An untranslated gRPC-Web request keeps the Plain wire flavor and can
    /// therefore reach a trailer-forwarding HTTP/3 relay while this
    /// `after_proxy` still runs its unconditional bridge-header strip. Declaring
    /// the bounded owned set keeps that strip — and the negotiated
    /// `content-type` / `x-grpc-web` / `vary` /
    /// `access-control-expose-headers` writes — binding on the trailer section
    /// instead of only the initial header map.
    fn response_trailer_policy(&self) -> super::ResponseTrailerPolicy<'_> {
        super::ResponseTrailerPolicy::Names(&GRPC_WEB_RESPONSE_POLICY_NAMES)
    }

    async fn after_proxy(
        &self,
        ctx: &mut RequestContext,
        response_status: u16,
        response_headers: &mut HashMap<String, String>,
    ) -> PluginResult {
        // Always strip the internal trailer-name bridge header first so a
        // preserved 206/226 (or any early-return path) cannot leak provenance
        // metadata to the client. Promote into request metadata when present
        // so a later allowed rewrite can still honor trailer provenance.
        if let Some(encoded) = response_headers.remove(HEADER_GRPC_WEB_TRAILER_NAMES) {
            ctx.metadata
                .insert(META_GRPC_WEB_TRAILER_NAMES.to_string(), encoded);
        }
        if let Some(encoded) = response_headers.remove(HEADER_GRPC_WEB_SHADOWED_TRAILERS) {
            ctx.metadata
                .insert(META_GRPC_WEB_SHADOWED_TRAILERS.to_string(), encoded);
        }

        if ctx.metadata.contains_key(META_GRPC_WEB_ACCEPT_REJECTED) {
            return PluginResult::Continue;
        }

        // The shared lifecycle cannot embed trailers or base64-rewrite a
        // preserved 206/226 representation. Leave its native headers coherent
        // with the untouched bytes instead of falsely labelling it gRPC-Web.
        if !super::response_body_rewrite_allowed(response_status) {
            return PluginResult::Continue;
        }

        // Require a claimed translation owner. Retained-only client content
        // types (H3 pass-through without this plugin's claim) must not be
        // rewritten by a co-located instance, and missing ownership is fail
        // closed rather than inferred from response content-type alone.
        if !request_was_translated(ctx) {
            return PluginResult::Continue;
        }

        let Some(original_ct) = ctx.metadata.get(META_GRPC_WEB_ORIGINAL_CT).cloned() else {
            debug!(
                plugin = "grpc_web",
                instance = %self.instance_id_str,
                "Fail closed: translation owner present without original content-type staging"
            );
            return PluginResult::Continue;
        };

        let is_owner = self.is_translation_owner(ctx);

        if is_owner {
            // Stash the backend HTTP status for trailer-frame synthesis. A valid
            // backend `grpc-status` stays authoritative; the mapper only runs when
            // that status is absent/malformed. The client-visible HTTP status is
            // intentionally not rewritten here (see module docs). Only the owner
            // writes this shared key so siblings cannot overwrite it.
            ctx.metadata.insert(
                META_GRPC_WEB_HTTP_STATUS.to_string(),
                response_status.to_string(),
            );

            // Judge the entity against the PRISTINE backend labelling, before
            // the rewrite below relabels it gRPC-Web. A non-gRPC HTTP error
            // document is not a frame sequence and must not be framed as one.
            if unframed_backend_error_entity(response_status, response_headers) {
                debug!(
                    plugin = "grpc_web",
                    instance = %self.instance_id_str,
                    status = response_status,
                    "Dropping non-gRPC backend error entity from the translated gRPC-Web body"
                );
                ctx.metadata.insert(
                    META_GRPC_WEB_UNFRAMED_ERROR_ENTITY.to_string(),
                    "1".to_string(),
                );
            }

            // Rewrite response content-type to the negotiated gRPC-Web variant
            // (already canonical in metadata from Accept negotiation).
            let resp_ct = original_ct;
            response_headers.insert("content-type".to_string(), resp_ct.clone());

            // Signal to clients that this is a gRPC-Web response
            response_headers.insert("x-grpc-web".to_string(), "1".to_string());
            ensure_vary_accept(response_headers);

            debug!(
                plugin = "grpc_web",
                instance = %self.instance_id_str,
                response_ct = %resp_ct,
                "Rewrote response headers for gRPC-Web"
            );
        }

        // Every effective instance contributes its expose_headers union so a
        // multi-instance composition (distinct priority_override / scoped
        // duplicates) remains CORS-complete for browsers.
        self.merge_expose_headers(response_headers);

        // The expose list is the ONE field here whose gateway contribution a
        // deadline rebuild could lose. `content-type` and `x-grpc-web` are
        // regenerated by the gRPC-Web error builder itself, but the expose list
        // is only merged from what provenance retained
        // (`merge_grpc_web_expose_headers`), so a backend that pre-populated the
        // identical combined list would make this insert invisible to net-diff
        // mutation tracking and the DEADLINE_EXCEEDED response would carry only
        // the base list — browsers could not read the operator-configured
        // trailer headers.
        //
        // Whole-field ownership is the wrong instrument: the live value may also
        // carry backend-only tokens this plugin merely preserved, and claiming
        // the field would cross them onto the synthesized response. Declaring
        // the configured elements as authored retires exactly one backend
        // baseline occurrence each, so the ordinary occurrence partition credits
        // the gateway's configured list and nothing else.
        //
        // Gated on provenance being tracked so the common path never builds the
        // borrowed element slice. Applies to every gRPC-Web surface — binary and
        // text, H1/H2/H3 — because all of them run this one `after_proxy`.
        if ctx.has_buffered_deadline_response_header_provenance() {
            let authored = self
                .expose_headers
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>();
            ctx.record_deadline_authored_response_header_elements(
                "access-control-expose-headers",
                &authored,
                response_headers,
            );
        }

        PluginResult::Continue
    }

    async fn transform_response_body_with_context(
        &self,
        ctx: &mut RequestContext,
        body: &[u8],
        content_type: Option<&str>,
        response_headers: &HashMap<String, String>,
    ) -> Option<Vec<u8>> {
        // Non-owners and already-translated bodies must not append another
        // trailer frame or re-base64-encode text mode output.
        if !self.is_translation_owner(ctx) {
            return None;
        }
        if ctx.metadata.contains_key(META_GRPC_WEB_RESPONSE_TRANSLATED) {
            return None;
        }
        // Fail closed: do not invent a gRPC-Web body from content-type alone
        // when owner mode staging is missing or malformed.
        if self.owned_translation_mode(ctx).is_none() {
            debug!(
                plugin = "grpc_web",
                instance = %self.instance_id_str,
                "Fail closed: refusing response translation without valid mode staging"
            );
            ctx.mark_buffered_response_capacity_refusal_pending();
            return None;
        }

        let http_status = ctx
            .metadata
            .get(META_GRPC_WEB_HTTP_STATUS)
            .and_then(|value| value.parse::<u16>().ok());
        let mut allowlist = trailer_name_allowlist_from_metadata(&ctx.metadata);
        let shadowed_trailers = shadowed_trailers_from_metadata(&ctx.metadata);
        if allowlist.is_some() && shadowed_trailers.is_none() {
            // Corrupt internal provenance must not fall back to framing a
            // same-name initial header. Every core and names-only recorder
            // installs a collision payload, so absence is incomplete internal
            // state. Retain only reserved terminal metadata.
            allowlist = Some(HashSet::new());
        }
        // A non-gRPC HTTP error document never becomes gRPC-Web message frames:
        // frame only the terminal status. See `unframed_backend_error_entity`.
        let body: &[u8] = if response_entity_is_unframed_backend_error(ctx) {
            &[]
        } else {
            body
        };
        let (translated, emitted_terminal) = match self.transform_grpc_web_response_body(
            body,
            content_type,
            response_headers,
            TrailerFrameProvenance {
                http_status,
                trailer_name_allowlist: allowlist.as_ref(),
                shadowed_trailers: shadowed_trailers.as_ref(),
                policy_state: ctx.buffered_initial_response_header_policy(),
            },
            ctx.retained_response_body_ceiling(),
        ) {
            (
                crate::plugins::BoundedResponseBodyConstruction::Replaced(bytes),
                Some(emitted_terminal),
            ) => (bytes, emitted_terminal),
            _ => {
                // Once this instance owns the translation, every construction
                // failure is fail-closed. `after_proxy` has already relabelled
                // the representation as gRPC-Web, so treating a missing live
                // content type or an internal length/provenance mismatch as an
                // ordinary no-op would forward raw native-gRPC bytes under the
                // gRPC-Web media type.
                ctx.mark_buffered_response_capacity_refusal_pending();
                return None;
            }
        };
        // Record the exact status and message emitted in the trailer frame
        // built above (#7811, #8099), so buffered translated paths without a
        // subsequent trailer reframe (Trailers-Only mesh, native H3, generic
        // buffered) log the same pair the client receives. Later reframes
        // (`store_charged_*` / `reconcile_mesh_translated_grpc_web_body`) and
        // replacement terminals update both keys if they rewrite or replace
        // the response.
        emitted_terminal.record(&mut ctx.metadata);
        ctx.metadata.insert(
            META_GRPC_WEB_RESPONSE_TRANSLATED.to_string(),
            self.instance_id_str.clone(),
        );
        Some(translated)
    }
}
