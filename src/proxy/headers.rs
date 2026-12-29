//! Canonical hop-by-hop header strip predicates for the request and response
//! paths. RFC 9110 §7.6.1 names two disjoint sets — request-direction and
//! response-direction — and the proxy must apply the right one at each
//! boundary. Centralising the predicates here keeps the protocol dispatchers
//! (reqwest, direct H2 pool, gRPC pool, native H3 pool, H3 cross-protocol
//! bridge, H3 frontend response writer) from drifting; previous copies in five
//! sites already disagreed and one — the H3 outbound writer — only stripped
//! four of the eight RFC-mandated names.
//!
//! The names below are lowercase. Hyper normalises header names per HTTP/2
//! and HTTP/3 (RFC 9113 §8.2.2 / RFC 9114 §4.2), and the proxy's plugin
//! pipeline lowercases keys at admission, so callers may match against these
//! predicates without a separate normalisation step.
//!
//! Secondary-request builders (`request_mirror`, `load_testing`) call the
//! hot-path predicates below directly (via
//! [`is_secondary_request_strip_header`]), so newly added strip arms are
//! honored automatically. That boundary also takes the request's
//! immediate-peer trust verdict so client-asserted identity is refused on a
//! mirror / synthetic target under exactly the rule the primary backend
//! builders apply. The `*_NAMES` consts are the same inventory as the
//! predicates — generated together — and exist for documentation and tests
//! that enumerate the closed set, not as a second allowlist that must be kept
//! in sync by hand.

/// Expand one closed header-name inventory into both a `&[&str]` const and the
/// matching hot-path `matches!` predicate so documentation inventories cannot
/// drift from the predicate arms.
///
/// The `backend_folded` form matches the way CGI-style backends read a field
/// name ([`field_names_equivalent_for_backends`]: ASCII case-insensitive, `_`
/// read as `-`), so `Transfer_Encoding` or `X_Grpc_Web_Mode` is in the set
/// too. Its hot path stays the exact `matches!`: a lowercase hyphenated name
/// that misses it costs one bit test against the set's compile-time length
/// mask, and only a name of a member's length that carries an uppercase byte
/// or an underscore is compared under the folding. Nothing allocates.
macro_rules! define_header_name_set {
    (
        $(#[$const_meta:meta])*
        $const_vis:vis const $const_name:ident;
        $(#[$fn_meta:meta])*
        $fn_vis:vis fn $fn_name:ident;
        [$($name:literal),+ $(,)?]
    ) => {
        $(#[$const_meta])*
        $const_vis const $const_name: &[&str] = &[$($name),+];

        $(#[$fn_meta])*
        #[inline]
        $fn_vis fn $fn_name(name: &str) -> bool {
            matches!(name, $($name)|+)
        }
    };
    (
        $(#[$const_meta:meta])*
        $const_vis:vis const $const_name:ident;
        $(#[$fn_meta:meta])*
        $fn_vis:vis fn $fn_name:ident;
        backend_folded [$($name:literal),+ $(,)?]
    ) => {
        $(#[$const_meta])*
        $const_vis const $const_name: &[&str] = &[$($name),+];

        $(#[$fn_meta])*
        #[inline]
        $fn_vis fn $fn_name(name: &str) -> bool {
            const LENGTH_MASK: u64 = header_name_length_mask($const_name);
            matches!(name, $($name)|+)
                || matches_backend_folded_member(name, $const_name, LENGTH_MASK)
        }
    };
}

/// Bit `n` is set when some member of `names` is `n` bytes long. Evaluated at
/// compile time; a member of 64 bytes or more fails the build rather than
/// silently escaping the folded comparison.
const fn header_name_length_mask(names: &[&str]) -> u64 {
    let mut mask = 0u64;
    let mut index = 0;
    while index < names.len() {
        let len = names[index].len();
        assert!(
            len < 64,
            "header name set members must be shorter than 64 bytes"
        );
        mask |= 1u64 << len;
        index += 1;
    }
    mask
}

/// The folded half of a `backend_folded` name set: whether `name` is a
/// non-exact spelling (uppercase byte or `_`) of a member of `names` under
/// [`field_names_equivalent_for_backends`]. `length_mask` comes from
/// [`header_name_length_mask`] over the same `names`, so a name of no member's
/// length returns after one bit test, with no byte scan.
#[inline]
fn matches_backend_folded_member(name: &str, names: &[&str], length_mask: u64) -> bool {
    let len = name.len();
    len < 64
        && length_mask & (1u64 << len) != 0
        && name.bytes().any(|b| b == b'_' || b.is_ascii_uppercase())
        && names
            .iter()
            .any(|member| field_names_equivalent_for_backends(name, member))
}

define_header_name_set! {
    /// Closed set of lowercase names stripped by
    /// [`is_backend_request_strip_header`]. Secondary-request builders call that
    /// predicate directly; this const is the shared inventory for docs/tests.
    pub const BACKEND_REQUEST_STRIP_HEADER_NAMES;
    /// Returns `true` for headers that must NOT be forwarded on a backend
    /// request. This is the union of:
    ///
    /// - **RFC 9110 §7.6.1 hop-by-hop headers (request-direction set):**
    ///   `connection`, `keep-alive`, `proxy-authorization`, `proxy-connection`,
    ///   `te`, `trailer`, `transfer-encoding`, `upgrade`.
    ///
    /// - **`content-length`:** managed by the transport layer. Reqwest
    ///   recomputes it from the body, hyper H2 frames the body via DATA frames
    ///   so any forwarded value is informational only, h3 likewise frames via
    ///   QUIC streams. Forwarding an upstream value risks disagreeing with the
    ///   actual body length when a request_transformer plugin mutated the body
    ///   without correcting the header — the backend may reject the mismatch
    ///   per RFC 9110 §8.6.
    ///
    /// - **`x-ferrum-original-content-encoding`:** internal Ferrum marker used
    ///   by the compression plugin to track the pre-compression encoding;
    ///   never forward to the backend.
    ///
    /// - **`x-grpc-web-mode`:** reserved grpc_web name. The plugin keeps its
    ///   mode in request metadata and never emits it; a client copy is never
    ///   forwarded to the backend.
    ///
    /// - **`expect`:** the gateway has already satisfied the expectation. Hyper's
    ///   HTTP/1 *server* writes the interim `100 Continue` itself when the
    ///   request body is first polled, so the client was told to send the body
    ///   before the origin was consulted. Reqwest/hyper's *client* has no
    ///   `Expect` support, so forwarding the expectation cannot buy the
    ///   round-trip back — it only makes an origin `417 Expectation Failed`
    ///   (or a `401`/`413` the origin would have returned before the body) cost
    ///   a full upload the gateway already solicited, plus a full buffer
    ///   whenever retries force buffering. On H2/H3 frontends the header is
    ///   meaningless to forward at all (issue #4546).
    ///
    /// Matching folds the way CGI-style backends (Rack, WSGI, PHP-FPM) read a
    /// field name: ASCII case-insensitive, with `_` read as `-`
    /// ([`field_names_equivalent_for_backends`]). Such a backend maps
    /// `Transfer_Encoding` and `Transfer-Encoding` onto the same
    /// `HTTP_TRANSFER_ENCODING` variable, so a client underscore spelling of a
    /// stripped name (`Content_Length`, `Proxy_Authorization`,
    /// `X_Grpc_Web_Mode`) would otherwise reach the backend as the field the
    /// gateway removed or framed itself (issue #8053). Lowercase hyphenated
    /// names take the exact arms; see `define_header_name_set!` for the folded
    /// path's cost.
    pub fn is_backend_request_strip_header;
    backend_folded [
        "connection",
        "content-length",
        "expect",
        "keep-alive",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "x-ferrum-original-content-encoding",
        "x-grpc-web-mode",
    ]
}

define_header_name_set! {
    // Public inventory is consumed by library tests, not the binary target.
    #[allow(dead_code)]
    /// Closed set of lowercase names stripped from a backend WebSocket
    /// handshake on top of [`BACKEND_REQUEST_STRIP_HEADER_NAMES`] and the
    /// consumer-assertion namespace. Both WebSocket frontends (H1/H2 and H3)
    /// apply it through [`is_websocket_backend_request_strip_header`].
    pub const WEBSOCKET_HANDSHAKE_STRIP_HEADER_NAMES;
    /// Returns `true` for the WebSocket-handshake-only names a backend
    /// WebSocket handshake must not carry:
    ///
    /// - **`host`:** the backend WebSocket client sets its own from the backend
    ///   URL.
    /// - **`proxy-authenticate`:** hop-by-hop.
    /// - **`sec-websocket-key` / `-version` / `-accept`:** the client side of
    ///   the gateway's backend handshake synthesises its own (RFC 6455 §4.1).
    /// - **`sec-websocket-extensions`:** the gateway's WebSocket bridge
    ///   (tungstenite) cannot encode or decode permessage-deflate, so the
    ///   client's extension OFFER must not reach the backend: a deflate-capable
    ///   backend would accept it, set rsv1 on data frames, and the bridge would
    ///   tear the session down with a protocol error. A
    ///   `websocket_permessage_deflate: passthrough` proxy re-adds only the
    ///   permessage-deflate elements (issue #5769).
    /// - **`x-geo-country`:** reserved gateway assertion header.
    ///
    /// Folded like [`is_backend_request_strip_header`] (ASCII
    /// case-insensitive, `_` read as `-`), so `Sec_WebSocket_Key` or
    /// `x_geo_country` cannot reach a folding backend beside the handshake
    /// fields the gateway's own client writes.
    pub fn is_websocket_handshake_strip_header;
    backend_folded [
        "host",
        "proxy-authenticate",
        "sec-websocket-key",
        "sec-websocket-version",
        "sec-websocket-accept",
        "sec-websocket-extensions",
        "x-geo-country",
    ]
}

/// Returns `true` for headers that must NOT be forwarded on a backend WebSocket
/// handshake request: the canonical backend request strip set
/// ([`is_backend_request_strip_header`]), the WebSocket handshake set
/// ([`is_websocket_handshake_strip_header`]) and the consumer-assertion
/// namespace ([`is_consumer_assertion_header`]).
///
/// Frontend-specific arms stay with each collector: H1/H2 also drops
/// `Connection`-nominated names; H3 also drops pseudo-headers and replaces a
/// client `early-data` with its own 0-RTT value.
///
/// `name` is expected to be lowercase.
#[inline]
pub fn is_websocket_backend_request_strip_header(name: &str) -> bool {
    is_backend_request_strip_header(name)
        || is_websocket_handshake_strip_header(name)
        || is_consumer_assertion_header(name)
}

/// Returns `true` for the gateway-owned consumer assertion namespace
/// (`x-consumer-*`, ASCII case-insensitive, `_` equivalent to `-`) and for
/// `x-authenticated-identity`.
///
/// This is the single source of truth for the namespace. Every name under the
/// prefix is gateway-owned: a client-supplied `X-Consumer-Role` or
/// `X-Consumer-Groups` is as much a forged identity assertion to a backend as a
/// client-supplied `X-Consumer-Username`, so ingress materialization, the raw
/// gRPC / mesh merge base, the post-plugin assertion refresh, WebSocket
/// handshakes, request trailers, third-party AI provider boundaries, and
/// plugin config admission all reject the whole namespace. Only the gateway
/// re-adds names beneath it afterwards (today `x-consumer-username` and
/// `x-consumer-custom-id`, from the authenticated principal).
///
/// `_` and `-` are equivalent in the prefix: `X_Consumer_Role` and
/// `x_consumer-groups` are in the namespace too. `_` is a legal token byte, and
/// CGI-style backends (Rack, WSGI, PHP-FPM) fold both spellings to the same
/// `HTTP_X_CONSUMER_*` variable, so an underscore spelling would otherwise
/// reach the backend as the gateway's assertion.
///
/// Allocation-free: one bounded compare that folds ASCII case and normalises
/// `_` to `-`, so it is safe to call per header on the hot path with lowercase
/// or mixed-case names.
#[inline]
pub fn is_consumer_assertion_header(name: &str) -> bool {
    field_names_equivalent_for_backends(name, "x-authenticated-identity")
        || has_backend_folded_prefix(name, b"x-consumer-")
}

/// Returns `true` for the gateway's route path-param captures
/// (`x-path-param-*`), ASCII case-insensitive with `_` equivalent to `-`, so a
/// client `X_Path_Param_Id` cannot reach a CGI-style backend beside the
/// gateway's `x-path-param-id`. Allocation-free.
#[inline]
pub fn is_path_param_assertion_header(name: &str) -> bool {
    has_backend_folded_prefix(name, b"x-path-param-")
}

/// Whether `name` starts with the lowercase, dash-spelled `prefix` under the
/// folding backends apply ([`field_names_equivalent_for_backends`]).
#[inline]
fn has_backend_folded_prefix(name: &str, prefix: &[u8]) -> bool {
    let Some(head) = name.as_bytes().get(..prefix.len()) else {
        return false;
    };
    head.iter()
        .zip(prefix)
        .all(|(&byte, &expected)| fold_field_name_byte(byte) == expected)
}

/// Field-name equality under the folding backends apply: ASCII
/// case-insensitive, with `_` and `-` treated as the same byte.
///
/// CGI-style backends (Rack, WSGI, PHP-FPM) map `X-Tenant-Id` and `X_Tenant_Id`
/// onto the same `HTTP_X_TENANT_ID` variable, so a gateway-owned destination
/// must be scrubbed of client values under this equivalence, not just case.
/// Allocation-free.
#[inline]
pub fn field_names_equivalent_for_backends(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes()
        .zip(b.bytes())
        .all(|(x, y)| fold_field_name_byte(x) == fold_field_name_byte(y))
}

/// Remove every entry of an outbound request map a backend would read as
/// `name` ([`field_names_equivalent_for_backends`]).
///
/// For a field the gateway withholds from the backend (a credential location
/// under `hide_credentials`) or writes itself: removing only the exact name
/// would leave a client's `X_Api_Key` in place of the removed `X-API-Key`.
/// One pass that compares name lengths first; allocates nothing.
#[inline]
pub fn remove_backend_equivalent_request_headers(
    headers: &mut std::collections::HashMap<String, String>,
    name: &str,
) {
    headers.retain(|header, _| !field_names_equivalent_for_backends(header, name));
}

#[inline]
fn fold_field_name_byte(byte: u8) -> u8 {
    match byte {
        b'_' => b'-',
        other => other.to_ascii_lowercase(),
    }
}

/// Returns `true` for any client spelling of the RFC 8470 `Early-Data`
/// request field that a backend would read as it: ASCII case-insensitive,
/// with `_` read as `-` ([`field_names_equivalent_for_backends`]).
///
/// On the HTTP/3 paths `Early-Data` is gateway-owned: the builders drop every
/// client copy and write `Early-Data: 1` themselves only for a request that
/// arrived in 0-RTT. A client `early_data` left beside it would reach a
/// CGI-style backend as the same `HTTP_EARLY_DATA` variable, letting the client
/// assert a replay-safety signal the gateway did not send (issue #8053).
/// Allocation-free: a length compare, then one folded byte compare.
#[inline]
pub fn is_early_data_request_header(name: &str) -> bool {
    field_names_equivalent_for_backends(name, "early-data")
}

/// Makes the HTTP/3 frontend the owner of `Early-Data` in a captured request
/// block: every client spelling ([`is_early_data_request_header`]) is removed,
/// and `early-data: 1` is written once when the request arrived in 0-RTT.
///
/// Runs at HTTP/3 ingress, before the block is stored on the request context,
/// so every later consumer reads the gateway's value: the native, bridge and
/// WebSocket builders (which also drop and re-write it themselves), the mesh
/// and rotated-retry dispatches that go through the HTTP/1.1 / HTTP/2 backend
/// boundary (which forwards `Early-Data` because there it is an upstream CDN's
/// statement), and secondary requests such as `request_mirror` (issue #8053).
/// Call it after `confine_connection_nominated_request_headers`, so a client
/// `Connection: early-data` nomination cannot remove the gateway's value.
/// Scans the field names once; collects only when a client copy is present.
pub fn own_h3_early_data_request_header(headers: &mut http::HeaderMap, is_early_data: bool) {
    remove_early_data_request_headers(headers);
    if is_early_data {
        insert_early_data_request_header(headers);
    }
}

/// Classifies an HTTP/1.1 or HTTP/2 request as 0-RTT early data from the
/// `Early-Data` field an upstream proxy relayed, and normalizes the field to
/// exactly one `early-data: 1`. Returns whether the request is early data.
///
/// The field has one valid value, `1`, and RFC 8470 section 5.1 requires a
/// server to treat several instances, or an invalid one, as a single instance
/// with that value. So the presence of any spelling
/// ([`is_early_data_request_header`]) decides, never the value: `0`, an empty
/// value, `1, 0`, repeated lines and `early_data` all mean early data. The
/// field says the request may have been replayed, and only its absence says
/// otherwise.
///
/// Runs at ingress, only while `FERRUM_TLS_EARLY_DATA_METHODS` is set, before
/// the block is stored on the request context: the method gate, plugins, the
/// passthrough lane, retries and secondary requests then all read the one
/// normalized field. Call it after
/// [`confine_connection_nominated_request_headers`]. A request without the
/// field pays one scan of the name lengths and is not changed.
pub fn own_upstream_early_data_request_header(headers: &mut http::HeaderMap) -> bool {
    let is_early_data = remove_early_data_request_headers(headers);
    if is_early_data {
        insert_early_data_request_header(headers);
    }
    is_early_data
}

/// Removes every spelling and every value of `Early-Data`, and returns whether
/// there was one. Allocates only when there was.
fn remove_early_data_request_headers(headers: &mut http::HeaderMap) -> bool {
    let copies: Vec<http::header::HeaderName> = headers
        .keys()
        .filter(|name| is_early_data_request_header(name.as_str()))
        .cloned()
        .collect();
    let found = !copies.is_empty();
    for name in copies {
        headers.remove(name);
    }
    found
}

fn insert_early_data_request_header(headers: &mut http::HeaderMap) {
    headers.insert(
        http::header::HeaderName::from_static("early-data"),
        http::HeaderValue::from_static("1"),
    );
}

/// Re-asserts the RFC 8470 marker on an outbound request map after plugins
/// ran: for a request the gateway classified as early data, every spelling
/// of `Early-Data` collapses to exactly one `early-data: 1`, so a plugin that
/// removed the marker or added `early_data: 0` beside it cannot make a
/// backend read a replayable request as safe. A request that is not early
/// data is left alone (issue #8053).
///
/// Called from every gateway-assertion refresh and from the HTTP/3 ladder at
/// its hop-limit re-assertion point. The common already-canonical map pays one
/// scan of the key lengths and allocates nothing.
pub fn reassert_early_data_request_header_in_map(
    is_early_data: bool,
    headers: &mut std::collections::HashMap<String, String>,
) {
    if !is_early_data {
        return;
    }
    let mut spellings = 0usize;
    let mut canonical = false;
    for (name, value) in headers.iter() {
        if is_early_data_request_header(name) {
            spellings += 1;
            canonical = name == "early-data" && value == "1";
        }
    }
    if spellings == 1 && canonical {
        return;
    }
    if spellings > 0 {
        headers.retain(|name, _| !is_early_data_request_header(name));
    }
    headers.insert("early-data".to_string(), "1".to_string());
}

define_header_name_set! {
    /// Closed set of lowercase request fields that say how the request body is
    /// typed and encoded. Every body plugin, the shared decode gate and the
    /// gRPC classification read them by these exact names.
    pub const REQUEST_REPRESENTATION_HEADER_NAMES;
    /// Returns `true` for any spelling of a request representation field that a
    /// backend can read as it: ASCII case-insensitive, with `_` read as `-`
    /// ([`field_names_equivalent_for_backends`]).
    pub fn is_request_representation_header;
    backend_folded ["content-encoding", "content-type"]
}

/// Returns `true` for an alternate spelling of a request representation field,
/// such as `content_type`: a backend may read it as the field, the gateway does
/// not. The canonical name itself, in any case, is not an alias.
/// Allocation-free.
#[inline]
pub fn is_request_representation_header_alias(name: &str) -> bool {
    is_request_representation_header(name)
        && !REQUEST_REPRESENTATION_HEADER_NAMES
            .iter()
            .any(|canonical| name.eq_ignore_ascii_case(canonical))
}

/// Removes the alternate spellings of `Content-Type` and `Content-Encoding`
/// ([`is_request_representation_header_alias`]) from a client request block, so
/// the gateway and the backend describe the request body by the same fields.
///
/// Runs at ingress on every frontend, after
/// [`confine_connection_nominated_request_headers`] and before the block is
/// stored on the request context, so plugins, route matching, the passthrough
/// lane, WebSocket handshakes, retries and secondary requests never see an
/// alternate spelling. The canonical fields stay exactly as the client sent
/// them, repeated `Content-Encoding` lines included, and every other field with
/// an underscore in its name is forwarded unchanged.
///
/// A request without one, the ordinary case, pays a length test per field name
/// and allocates nothing.
pub fn drop_request_representation_header_aliases(headers: &mut http::HeaderMap) {
    // Collecting no names allocates nothing.
    let aliases: Vec<http::header::HeaderName> = headers
        .keys()
        .filter(|name| is_request_representation_header_alias(name.as_str()))
        .cloned()
        .collect();
    for name in aliases {
        tracing::debug!(
            header = name.as_str(),
            "Dropped an alternate spelling of a request representation header"
        );
        headers.remove(name);
    }
}

/// Returns `true` for a request header name a plugin-owned gateway assertion
/// (`claim_headers`, `output_claim_headers`, OPA `decision_request_headers`,
/// mesh `outputClaimToHeaders`) may never use as its destination.
///
/// The rule: an owned assertion destination must be an application-specific
/// header that nothing but its owner ever writes. The final gateway-assertion
/// pass (`proxy::enforce_route_owned_request_assertions`) removes every copy an
/// owner did not install, but some request fields are written again AFTER it,
/// by the gateway or by a client library: reqwest adds `Accept: */*`,
/// `User-Agent` and `Proxy-Authorization`, hyper and the request builders add
/// `Host` and framing (`Content-Length`, `Transfer-Encoding`, `TE`),
/// tungstenite synthesizes the WebSocket handshake (`Connection`, `Upgrade`,
/// `Sec-WebSocket-*`), the gateway writes per-attempt `traceparent`, the
/// remaining `grpc-timeout`, `early-data` and forwarding headers, and it
/// re-injects its own assertions on the WebSocket handshake. On such a name
/// an absent claim would not stay absent on the wire, or the owner's final
/// pass would strip a value the transport needs. So every standard HTTP
/// request field (and every family a client, proxy or browser may
/// synthesize or interpret) is refused, not just the names known to be
/// written today. Names are folded the way CGI-style backends read them
/// (ASCII case-insensitive, `_` read as `-`). Configuration-time only.
pub fn is_reserved_assertion_destination(name: &str) -> bool {
    let folded = name.to_ascii_lowercase().replace('_', "-");
    is_gateway_assertion_header(&folded)
        || is_path_param_assertion_header(&folded)
        || folded.starts_with("accept-")
        || folded.starts_with("access-control-")
        || folded.starts_with("content-")
        || folded.starts_with("grpc-")
        || folded.starts_with("if-")
        || folded.starts_with("proxy-")
        || folded.starts_with("sec-")
        || folded.starts_with("x-b3-")
        || folded.starts_with("x-ferrum-")
        || folded.starts_with("x-forwarded-")
        || matches!(
            folded.as_str(),
            "a-im"
                | "accept"
                | "authorization"
                | "b3"
                | "baggage"
                | "cache-control"
                | "cdn-loop"
                | "connection"
                | "cookie"
                | "date"
                | "dnt"
                | "early-data"
                | "expect"
                | "forwarded"
                | "from"
                | "host"
                | "http2-settings"
                | "keep-alive"
                | "max-forwards"
                | "origin"
                | "pragma"
                | "prefer"
                | "priority"
                | "range"
                | "referer"
                | "te"
                | "traceparent"
                | "tracestate"
                | "trailer"
                | "transfer-encoding"
                | "upgrade"
                | "upgrade-insecure-requests"
                | "user-agent"
                | "via"
                | "x-real-ip"
        )
}

/// Returns `true` for every backend-visible gateway assertion: the
/// [`is_consumer_assertion_header`] namespace plus the private GeoIP result
/// (`x-geo-country`). ASCII case-insensitive with `_` equivalent to `-`
/// ([`field_names_equivalent_for_backends`]), and allocation-free.
///
/// Outbound maps that plugins may have mutated are scrubbed of these names and
/// then receive only the gateway's authoritative values
/// (`crate::proxy::refresh_backend_gateway_assertion_headers`).
#[inline]
pub fn is_gateway_assertion_header(name: &str) -> bool {
    is_consumer_assertion_header(name) || field_names_equivalent_for_backends(name, "x-geo-country")
}

define_header_name_set! {
    /// Closed set of lowercase proxy-owned forwarding identity headers stripped
    /// before Ferrum regenerates them on primary dispatch (and before secondary
    /// request builders copy the materialised map).
    pub const PROXY_GENERATED_FORWARDING_HEADER_NAMES;
    /// Returns true for request metadata headers that Ferrum regenerates before
    /// sending to HTTP backends.
    ///
    /// These are not hop-by-hop headers, but copying the client-supplied field and
    /// then adding Ferrum's canonical value creates duplicate metadata. In
    /// particular, duplicated `X-Forwarded-For` can make a backend observe the
    /// untrusted client value twice after normal comma folding.
    ///
    /// RFC 7239 `Forwarded` is gated by [`is_proxy_owned_forwarding_header`] —
    /// Ferrum regenerates it only when `FERRUM_ADD_FORWARDED_HEADER` is enabled,
    /// so the always-on inventory stays limited to the `X-Forwarded-*` family.
    pub fn is_proxy_generated_forwarding_header;
    ["x-forwarded-for", "x-forwarded-proto", "x-forwarded-host"]
}

/// Returns true when an inbound forwarding-identity header must be omitted from
/// the outbound backend request because Ferrum will regenerate it.
///
/// Always covers the `X-Forwarded-*` family ([`is_proxy_generated_forwarding_header`]).
/// When `add_forwarded_header` is true, also covers RFC 7239 `forwarded` so a
/// client-supplied value cannot precede or coexist with the gateway-owned
/// element — reqwest `RequestBuilder::header` appends, and H3 builders push into
/// a `Vec`, so failing to strip first makes backend-visible shape flip across
/// capability-path changes.
///
/// Primary dispatch maps normally carry lowercase names (hyper/`HeaderName`),
/// but plugin-synthesised mixed-case keys can appear in the string `HashMap`.
/// Ownership matching is ASCII case-insensitive and allocation-free so a
/// hostile `Forwarded` / `X-Forwarded-For` / `FORWARDED` key cannot bypass the
/// strip and precede the gateway-owned element on append/`Vec`-push transports.
///
/// The `X-Forwarded-*` family is matched under the backend folding
/// ([`field_names_equivalent_for_backends`]): a client `X_Forwarded_For` is
/// the same `HTTP_X_FORWARDED_FOR` variable to a CGI-style backend, so it
/// would otherwise arrive beside the gateway's regenerated value and let the
/// client choose which one the backend reads.
///
/// Hot path: lowercase hyphenated names hit the exact `matches!` inventory (or
/// the lowercase `forwarded` compare) with no scan. The folded XFF sweep runs
/// only when the name carries an uppercase ASCII byte or an underscore.
#[inline]
pub fn is_proxy_owned_forwarding_header(name: &str, add_forwarded_header: bool) -> bool {
    if is_proxy_generated_forwarding_header(name) {
        return true;
    }
    if add_forwarded_header && name.eq_ignore_ascii_case("forwarded") {
        return true;
    }
    // Mixed-case plugin keys and underscore spellings bypass the
    // lowercase-only XFF inventory above. Only names matching one of the
    // three exact lengths (15, 16, or 17 bytes) can match, so gate on length
    // first to avoid a per-header byte scan on ordinary headers.
    matches!(name.len(), 15..=17)
        && name.bytes().any(|b| b.is_ascii_uppercase() || b == b'_')
        && (field_names_equivalent_for_backends(name, "x-forwarded-for")
            || field_names_equivalent_for_backends(name, "x-forwarded-proto")
            || field_names_equivalent_for_backends(name, "x-forwarded-host"))
}

/// True when an inbound `X-Real-IP` field must not reach a backend.
///
/// Ferrum never regenerates `X-Real-IP`; it only consumes a configured
/// real-IP header for inbound identity when the peer is trusted. Copying the
/// inbound value from an untrusted socket would let a client assert an
/// arbitrary address to any backend that treats `X-Real-IP` as authoritative.
/// Trusted peers keep the exact `X-Real-IP` name so an overwrite-only proxy
/// assertion still reaches the origin, except when the header was rejected as
/// the configured `FERRUM_REAL_IP_HEADER` or carried a non-UTF-8 field line
/// (see [`is_non_utf8_fail_closed_forwarding_header`]).
///
/// Matching uses the backend folding ([`field_names_equivalent_for_backends`]):
/// every non-exact spelling a CGI-style backend reads as the same variable
/// (`X_Real_IP`, `x-real_ip`) is stripped from every peer, trusted or not,
/// because an overwrite-only proxy asserts only the exact name and an alias
/// beside it is a client value the backend could read instead.
///
/// # Forwarded-client consistency contract (issue #7547)
///
/// Ferrum's client-IP resolver reads only `FERRUM_REAL_IP_HEADER` (when
/// configured) and `X-Forwarded-For`; it does not parse RFC 7239 `Forwarded`,
/// and it does not parse `X-Real-IP` unless `FERRUM_REAL_IP_HEADER=X-Real-IP`.
/// Across every outbound protocol path (HTTP/1.1, HTTP/2, HTTP/3, HBONE, gRPC,
/// and WebSocket upgrade):
///
/// - **`X-Forwarded-For` (`crate::proxy::build_xff_value`):** whenever the
///   gateway resolved the direct peer (`client_ip == peer_ip` — untrusted peer,
///   non-UTF-8 field line dropped during materialization, ASCII malformed
///   boundary, all-trusted chain, or rejected `FERRUM_REAL_IP_HEADER`), the
///   inbound chain is **replaced** with `peer_ip` alone so outbound XFF never
///   preserves malformed or discarded untrusted entries (and contains only
///   trusted hops whenever the ingress peer is trusted). When the direct peer
///   is trusted and `client_ip != peer_ip`, the gateway checks what a
///   right-to-left trusted-proxy walk of the materialized chain resolves to: if
///   it matches `client_ip`, `peer_ip` is appended; otherwise `client_ip,
///   peer_ip` is seeded (or replaces the inbound chain if `client_ip` itself is
///   inside `FERRUM_TRUSTED_PROXIES` or the inbound value is blank/not
///   wire-forwardable). A downstream proxy that trusts Ferrum's egress address
///   and shares `FERRUM_TRUSTED_PROXIES` therefore resolves `client_ip`
///   verbatim whenever `client_ip` is outside `FERRUM_TRUSTED_PROXIES`, and
///   sees only trusted hops (failing closed to its own immediate peer, by
///   definition of right-to-left XFF walking) when `client_ip` itself is
///   trusted. A downstream trusting only Ferrum's egress address resolves
///   `peer_ip` verbatim; enable `FERRUM_ADD_FORWARDED_HEADER=true` when a
///   downstream sharing `FERRUM_TRUSTED_PROXIES` needs the exact trusted-hop
///   `client_ip` verbatim in `for=`.
/// - **`FERRUM_REAL_IP_HEADER`:** whenever `FERRUM_REAL_IP_HEADER` is
///   configured, non-exact backend-equivalent spellings (such as underscore
///   aliases) are always stripped at ingress and sealed across primary and
///   secondary (`request_mirror`, `load_testing`) egress. Whenever the peer is
///   untrusted or the configured header is rejected (empty trust list,
///   duplicate field lines, non-UTF-8 bytes, comma list, or unparseable value),
///   the exact header name and its aliases are stripped at ingress (covering
///   passthrough, materialized, and secondary boundaries) and sealed through
///   final backend egress. Any configured `FERRUM_REAL_IP_HEADER` is stripped
///   from native H1/H2/H3/gRPC request trailers; in translated gRPC-Web request
///   trailer blocks, otherwise permitted configured names are stripped while
///   `X-Real-IP` is rejected during trailer-frame parsing
///   (`ERR_TRAILER_NAME_FORBIDDEN`).
/// - **Backend-equivalent spellings:** the regenerated `X-Forwarded-For` /
///   `-Proto` / `-Host` family is stripped in every spelling a CGI-style
///   backend folds onto the same variable (`X_Forwarded_For`), and every
///   non-exact `X-Real-IP` spelling (`X_Real_IP`) is stripped from every peer,
///   trusted or not, on primary and secondary requests and in request trailers.
/// - **`X-Real-IP` and `Forwarded`:** `X-Real-IP` is stripped from untrusted
///   peers on primary and secondary requests, stripped from native request
///   trailers, and rejected (`ERR_TRAILER_NAME_FORBIDDEN`, matching
///   `X-Forwarded-*` and `Forwarded`) in translated gRPC-Web request trailer
///   blocks. From trusted peers, valid UTF-8 `X-Real-IP` passes through when
///   not rejected as `FERRUM_REAL_IP_HEADER`. When
///   `FERRUM_ADD_FORWARDED_HEADER` is enabled, all inbound `Forwarded` lines
///   are discarded and replaced with the gateway-owned `for=<client_ip>`
///   element on every path; when disabled, valid UTF-8 `Forwarded` passes
///   through on H1/H2/native-H3 and H3 WebSocket, and is stripped on H3-to-H1/H2
///   and H3-to-gRPC bridges. On both `X-Real-IP` and `Forwarded`, if any raw
///   field line is not valid UTF-8, header materialization omits every field
///   line for that header rather than silently dropping only the non-UTF-8 line
///   and forwarding surviving UTF-8 siblings.
#[inline]
pub fn is_untrusted_real_ip_header(name: &str, peer_trusted: bool) -> bool {
    field_names_equivalent_for_backends(name, "x-real-ip")
        && (!peer_trusted || !name.eq_ignore_ascii_case("x-real-ip"))
}

/// True for forwarded-client headers whose entire field set must be omitted
/// during materialization if any raw field line is not valid UTF-8.
///
/// Silently dropping only a non-UTF-8 sibling line of `X-Real-IP` or
/// `Forwarded` would turn a multi-line or malformed header into a clean single
/// UTF-8 line that contradicts the gateway's own resolution. `X-Forwarded-For`
/// is reconciled by `crate::proxy::build_xff_value` against the resolved
/// client IP instead, so valid prefix/suffix handling stays exact.
#[inline]
pub fn is_non_utf8_fail_closed_forwarding_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("x-real-ip") || name.eq_ignore_ascii_case("forwarded")
}

/// True when `value` is non-blank and every byte is accepted by
/// `header_value_from_text` (HTAB, SP..=`~`, or obs-text `0x80..=0xFF`,
/// with no CTLs or DEL `0x7F`).
#[inline]
pub fn is_wire_forwardable_header_value(value: &str) -> bool {
    !value.trim().is_empty()
        && value
            .bytes()
            .all(|byte| byte == b'\t' || (byte >= 0x20 && byte != 0x7f))
}

/// Whether client `Host` / authority should survive secondary-request filtering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecondaryRequestHostPolicy {
    /// Drop client `Host` so the outbound HTTP client derives authority from
    /// the target URL (shadow / mirror destinations).
    Strip,
    /// Keep `Host` for host-based routing when the synthetic request re-enters
    /// the gateway (load-testing loopback and peer fan-out).
    Preserve,
}

/// Returns `true` when a materialised request header must not be copied onto a
/// Ferrum-generated secondary request (mirror, load-test synthetic/fan-out).
///
/// Applies the primary backend-request strip set, every proxy forwarding
/// identity header (the `X-Forwarded-*` family and RFC 7239 `Forwarded`),
/// an untrusted peer's `X-Real-IP` ([`is_untrusted_real_ip_header`]),
/// RFC 9110 `Connection`-listed names (snapshot must be taken via
/// [`parse_connection_listed_from_str_map`] before filtering), and the
/// caller-selected [`SecondaryRequestHostPolicy`].
///
/// Secondary requests do not regenerate Ferrum's forwarding identity. Strip
/// `Forwarded` unconditionally, just as the secondary boundary already strips
/// `X-Forwarded-*`, so a client-supplied identity cannot reach a mirror or
/// synthetic/fan-out target even when primary RFC 7239 generation is disabled.
///
/// `peer_trusted` is the request's immediate-socket-peer trust verdict — the
/// SAME value the four primary backend builders compute from
/// `crate::proxy::forwarding_peer_is_trusted`, carried to plugin phases on
/// [`crate::plugins::RequestContext::forwarding_peer_trusted`]. It exists so
/// `X-Real-IP` cannot reach a mirror / synthetic target from an untrusted
/// socket after the primary request already refused it: the secondary boundary
/// enforces the same client-identity trust rule the primary boundary does. A
/// trusted peer keeps the header, matching the primary path's deliberate
/// overwrite-only-proxy support.
///
/// Comparison is ASCII case-insensitive so plugin-synthesised mixed-case keys
/// cannot bypass the boundary.
#[inline]
pub fn is_secondary_request_strip_header(
    name: &str,
    connection_listed: &[String],
    host_policy: SecondaryRequestHostPolicy,
    peer_trusted: bool,
) -> bool {
    let name_lower = name.to_ascii_lowercase();
    if host_policy == SecondaryRequestHostPolicy::Strip && name_lower == "host" {
        return true;
    }
    if connection_listed.iter().any(|listed| listed == &name_lower) {
        return true;
    }
    is_backend_request_strip_header(&name_lower)
        || is_proxy_owned_forwarding_header(&name_lower, true)
        || is_untrusted_real_ip_header(&name_lower, peer_trusted)
}

/// Filter a materialised request header map for a Ferrum-generated secondary
/// request, honoring the same outbound protocol boundary as primary backend
/// dispatch.
///
/// `extra_exclude` removes additional plugin-control names (for example
/// load-testing trigger/fan-out headers) after the canonical strip. `Host`
/// handling is selected via [`SecondaryRequestHostPolicy`], and `peer_trusted`
/// gates the untrusted-`X-Real-IP` strip exactly as on primary dispatch (see
/// [`is_secondary_request_strip_header`]). Callers must pass the request's real
/// trust verdict — [`crate::plugins::RequestContext::forwarding_peer_trusted`]
/// — never a hard-coded `true`.
///
/// Connection-listed names are snapshotted first so dynamic hop-by-hop tokens
/// are removed even though `connection` itself is stripped by the static set.
pub fn filter_secondary_request_headers(
    headers: &std::collections::HashMap<String, String>,
    host_policy: SecondaryRequestHostPolicy,
    peer_trusted: bool,
    extra_exclude: &[&str],
) -> Vec<(String, String)> {
    let canonical = canonical_request_header_map(headers);
    let headers = canonical.as_ref();
    let connection_listed = parse_connection_listed_from_str_map(headers);
    headers
        .iter()
        .filter(|(name, _)| {
            if extra_exclude
                .iter()
                .any(|excluded| name.eq_ignore_ascii_case(excluded))
            {
                return false;
            }
            !is_secondary_request_strip_header(name, &connection_listed, host_policy, peer_trusted)
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// After generic secondary-request stripping, re-synthesise gRPC's mandatory
/// `te: trailers` when the outbound request is native gRPC.
///
/// Uses the same delimiter-aware classifier as primary dispatch
/// ([`crate::proxy::backend_dispatch::is_native_grpc_content_type`]): exact
/// `application/grpc`, `application/grpc+…`, or parameters / trailing OWS —
/// not a bare prefix match that would treat `application/grpcfoo` or
/// `application/grpc-web` as gRPC.
///
/// Mirrors [`strip_backend_request_headers_for_grpc`] for builders that work
/// from a materialised `Vec<(String, String)>` rather than `http::HeaderMap`.
/// Callers must use an HTTP/2-capable target for native gRPC; HTTP/1.1 is not a
/// supported native-gRPC mirror transport.
pub fn synthesize_grpc_te_trailers_if_needed(headers: &mut Vec<(String, String)>) {
    let is_grpc = headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("content-type") && content_type_is_grpc(value)
    });
    if !is_grpc {
        return;
    }
    headers.retain(|(name, _)| !name.eq_ignore_ascii_case("te"));
    headers.push(("te".to_string(), "trailers".to_string()));
}

/// Allocation-free native-gRPC media-type check for secondary-request builders.
#[inline]
fn content_type_is_grpc(value: &str) -> bool {
    crate::proxy::backend_dispatch::is_native_grpc_content_type(value.as_bytes())
}

/// Parse the lowercased header names listed in any `Connection` header(s),
/// per RFC 9110 §7.6.1. Walks every value of `Connection`, splits each value
/// by `,`, trims OWS, lowercases, parses to `HeaderName`, deduplicates.
///
/// Returns an empty `Vec` when `Connection` is absent or every list element
/// is malformed / unparseable as a header name. Unparseable elements are
/// silently skipped (no panic, no error) so a single bad token cannot
/// blow up the strip pass — RFC 9110 mandates strip on a best-effort basis.
///
/// Hyper rejects `Connection` headers in HTTP/2 and HTTP/3 (RFC 9113 §8.2.2,
/// RFC 9114 §4.2), so this helper is only meaningful on the HTTP/1.1 path.
/// Calling it on H2/H3 maps is a no-op (no `Connection` value to walk).
///
/// This is called BEFORE the canonical hop-by-hop strip so the listed names
/// are captured before `connection` itself is removed by the static
/// allowlist.
pub fn parse_connection_listed_headers(headers: &http::HeaderMap) -> Vec<http::HeaderName> {
    // Typical: 0 listed names (Connection just carries `close` or `keep-alive`,
    // which the static strip handles via `keep-alive`/Connection itself).
    // Reserve a small upper bound to avoid rehashing on the rare case of a
    // multi-value list.
    let mut out: Vec<http::HeaderName> = Vec::new();
    for value in headers.get_all(http::header::CONNECTION).iter() {
        let Ok(s) = value.to_str() else {
            // Non-ASCII / non-visible bytes — RFC 9110 §5.5 says field values
            // are printable ASCII / OWS, so anything else is malformed and we
            // skip the value entirely (matching the spec's best-effort tone).
            continue;
        };
        for token in s.split(',') {
            let trimmed = token.trim();
            if trimmed.is_empty() {
                continue;
            }
            // The static strip already handles `connection`, `keep-alive`,
            // `close`, and the rest of the canonical hop-by-hop set, so we
            // could skip them here as a micro-optimisation. We don't —
            // `HeaderMap::remove` of a name that isn't present is O(1) and
            // the dedup pass below means any name only appears once. Skipping
            // would just add a branch.
            //
            // Note: `close` is NOT a valid `HeaderName` (it's a *connection
            // option*, not a header), so `HeaderName::from_bytes` will reject
            // it and we move on.
            //
            // We lowercase via `HeaderName`'s case-insensitive parse: the
            // `HeaderName` API normalises ASCII case on construction, so the
            // returned name is suitable for comparison against lowercase
            // string keys elsewhere in the proxy.
            let Ok(name) = http::HeaderName::from_bytes(trimmed.as_bytes()) else {
                continue;
            };
            if !out.contains(&name) {
                out.push(name);
            }
        }
    }
    out
}

/// In-place strip of every header named in the `Connection` field, per
/// RFC 9110 §7.6.1. Companion to [`strip_backend_request_headers`] — call
/// this BEFORE the canonical strip so the listed names are captured before
/// `connection` itself is removed.
///
/// For convenience [`strip_backend_request_headers`] already calls this
/// helper as its first step; direct callers only need to invoke it
/// when working with a `HeaderMap` outside the request-build pipeline.
pub fn strip_connection_listed_headers(headers: &mut http::HeaderMap) {
    // Snapshot first — we cannot iterate `Connection` while mutating the
    // map. The Vec is empty when no `Connection` header is present, making
    // this a near-zero-cost no-op for the common case (most clients omit
    // `Connection` entirely on H1.1).
    let listed = parse_connection_listed_headers(headers);
    for name in listed {
        headers.remove(&name);
    }
}

/// `Connection` options a client may keep nominating after ingress: the
/// RFC 9110 §7.6.1 request-direction hop-by-hop fields, which every backend
/// boundary strips anyway, plus the `close` connection option.
#[inline]
fn is_retained_connection_option(token: &str) -> bool {
    const RETAINED: [&str; 9] = [
        "close",
        "connection",
        "keep-alive",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ];
    RETAINED
        .iter()
        .any(|retained| token.eq_ignore_ascii_case(retained))
}

/// Client fields that a `Connection` nomination must not remove at ingress
/// because the gateway's own routing, framing, or client-address resolution
/// reads them. `Host` is routing input the client controls in any case, and
/// `Content-Length` / `Expect` are stripped at the backend boundary
/// ([`is_backend_request_strip_header`]).
///
/// The forwarding fields (`X-Forwarded-*`, `Forwarded`, `X-Real-IP`, and the
/// configured `FERRUM_REAL_IP_HEADER`, already lowercase) feed trusted-proxy
/// client-IP and scheme resolution. Removing a nominated one would let a
/// client whose `Connection` header an upstream proxy relays drop the proxy's
/// assertion and fall back to that proxy's socket address, evading per-IP
/// deny lists and limits. The backend boundary regenerates or strips these
/// fields regardless, and the rewritten `Connection` no longer lists them.
///
/// `x-ferrum-hops` is the gateway's own loop-guard count
/// ([`crate::proxy::hop_limit`]): the frontend has already replaced the
/// client's value with the forwarded count, and a nomination that removed it
/// would reset the count the next gateway hop reads.
///
/// `Early-Data`, in any spelling, is an upstream proxy's statement that the
/// request may be a replay. RFC 8470 section 5.1 forbids listing it in
/// `Connection` and forbids an intermediary to remove it, so a relayed client
/// nomination cannot take it away before the 0-RTT method gate reads it.
#[inline]
fn is_ingress_protected_nominated_field(name: &str, real_ip_header: Option<&str>) -> bool {
    matches!(
        name,
        "host"
            | "content-length"
            | "expect"
            | "forwarded"
            | "x-forwarded-for"
            | "x-forwarded-host"
            | "x-forwarded-port"
            | "x-forwarded-proto"
            | "x-real-ip"
            | crate::proxy::hop_limit::PROXY_HOPS_HEADER
    ) || is_early_data_request_header(name)
        || real_ip_header == Some(name)
}

/// Resolve a client request's RFC 9110 §7.6.1 `Connection` nominations at
/// ingress, before any plugin runs.
///
/// Every field the client nominates is removed from the client's own header
/// set here, and `Connection` is rewritten to keep only `close` and the
/// request hop-by-hop names. The backend builders still apply the
/// Connection-listed strip to the FINAL outbound map; confining the nomination
/// at ingress means that strip can no longer remove a field the gateway or a
/// plugin asserted after admission — consumer identity, verified claim and
/// path-param headers, GeoIP results, or transformer-added headers. Gateway
/// assertions are therefore applied after the client's hop-by-hop fields are
/// gone, not before.
///
/// `host`, `content-length`, and `expect` keep their client values for the
/// gateway's routing and framing, and the forwarding fields (including
/// `real_ip_header`, the configured `FERRUM_REAL_IP_HEADER`) keep theirs for
/// trusted-proxy client-IP resolution; retained hop-by-hop names keep theirs
/// for protocol handling such as the WebSocket upgrade, and `Early-Data` keeps
/// its value for the 0-RTT method gate. A nominated `Authorization` is removed
/// like any other client field, so an auth plugin then sees no credential and
/// refuses the request.
///
/// Hot path: returns after one lookup when `Connection` is absent (always on
/// HTTP/2, where the field is malformed) and after an allocation-free scan
/// when every token is already a retained option (`keep-alive`, `close`,
/// `Upgrade`). Only a request that nominates some other field allocates.
pub fn confine_connection_nominated_request_headers(
    headers: &mut http::HeaderMap,
    real_ip_header: Option<&str>,
) {
    let connection = headers.get_all(http::header::CONNECTION);
    let needs_rewrite = connection.iter().any(|value| {
        let Ok(value) = value.to_str() else {
            return true;
        };
        value.split(',').any(|token| {
            let token = token.trim();
            !token.is_empty() && !is_retained_connection_option(token)
        })
    });
    if !needs_rewrite {
        return;
    }

    let mut retained = String::new();
    let mut nominated: Vec<http::HeaderName> = Vec::new();
    for value in connection.iter() {
        // A non-visible-ASCII value carries no usable option; drop it whole.
        let Ok(value) = value.to_str() else {
            continue;
        };
        for token in value.split(',') {
            let token = token.trim();
            if token.is_empty() {
                continue;
            }
            if is_retained_connection_option(token) {
                if !retained.is_empty() {
                    retained.push_str(", ");
                }
                retained.push_str(token);
                continue;
            }
            let Ok(name) = http::HeaderName::from_bytes(token.as_bytes()) else {
                continue;
            };
            if !is_ingress_protected_nominated_field(name.as_str(), real_ip_header)
                && !nominated.contains(&name)
            {
                nominated.push(name);
            }
        }
    }
    for name in nominated {
        headers.remove(&name);
    }
    headers.remove(http::header::CONNECTION);
    if !retained.is_empty()
        && let Ok(value) = crate::util::http_headers::header_value_from_text(&retained)
    {
        headers.insert(http::header::CONNECTION, value);
    }
}

/// String-flavored counterpart to [`parse_connection_listed_headers`] for
/// dispatch sites that iterate a materialised `&HashMap<String, String>`
/// (e.g. `proxy::proxy_to_backend_retry`, the H3 client builders, the
/// H3 server cross-protocol bridge). Returns the listed header names in
/// lowercase ASCII.
///
/// Ferrum normally stores lowercase keys after admission, but this helper also
/// accepts mixed-case `Connection` map entries because plugins can synthesize
/// headers outside the original HTTP parser.
///
/// Unparseable list elements are skipped (no panic). Empty / absent
/// `Connection` returns an empty `Vec`.
pub fn parse_connection_listed_from_str_map(
    headers: &std::collections::HashMap<String, String>,
) -> Vec<String> {
    // The materialised request map folds repeated non-cookie headers with
    // `, ` (see the request handler). Walk every case variant defensively
    // so a plugin-added `Connection` does not bypass listed-header stripping.
    parse_connection_listed_from_str_values(headers.iter().filter_map(|(name, value)| {
        name.eq_ignore_ascii_case("connection")
            .then_some(value.as_str())
    }))
}

/// [`parse_connection_listed_from_str_map`] over already-selected
/// `Connection` field values.
pub fn parse_connection_listed_from_str_values<'a>(
    values: impl IntoIterator<Item = &'a str>,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for value in values {
        for token in value.split(',') {
            let trimmed = token.trim();
            if trimmed.is_empty() {
                continue;
            }
            // Validate as a header name to reject garbage tokens (e.g. `close`,
            // `keep-alive` strip themselves; arbitrary smuggling attempts like
            // `\r\nX-Foo:` get rejected here). Lowercase the result for the
            // caller's convenience — it matches the plugin pipeline's lowercase
            // key invariant.
            let Ok(name) = http::HeaderName::from_bytes(trimmed.as_bytes()) else {
                continue;
            };
            let lower = name.as_str().to_owned();
            if !out.contains(&lower) {
                out.push(lower);
            }
        }
    }
    out
}

/// In-place strip of every backend-request hop-by-hop header from a
/// `http::HeaderMap`, including any header NAMED in the request's
/// `Connection` field (RFC 9110 §7.6.1).
///
/// The Connection-listed strip runs FIRST — we must snapshot the listed
/// names before `connection` itself is removed by the static allowlist. The
/// Vec collected for the static strip covers the typical 0-2 names per
/// request (`connection` and maybe `te` / `proxy-connection` from
/// misbehaving clients). `http::HeaderMap` does not expose `retain`, so we
/// collect the matching keys with the small-vec optimisation in mind.
pub fn strip_backend_request_headers(headers: &mut http::HeaderMap) {
    // RFC 9110 §7.6.1 Connection-listed strip MUST run before the canonical
    // strip so the `Connection` header value is still present and we can
    // walk it. This protects against `Connection: X-Sensitive` smuggling
    // where the client (or an upstream intermediary) names a header that
    // would otherwise pass through the static allowlist.
    strip_connection_listed_headers(headers);

    let to_remove: Vec<http::HeaderName> = headers
        .keys()
        .filter(|name| is_backend_request_strip_header(name.as_str()))
        .cloned()
        .collect();
    for name in to_remove {
        headers.remove(&name);
    }
}

/// In-place strip of every backend-request hop-by-hop header from a
/// `http::HeaderMap`, then synthesise the gRPC-required `te: trailers`
/// directive.
///
/// gRPC over HTTP/2 ([gRPC HTTP/2 spec][grpc-http2]) defines `te:
/// trailers` as a mandatory request header. Many gRPC servers (notably
/// `grpc-go`) reject requests missing it as evidence of a non-gRPC-aware
/// proxy in the path, so the proxy MUST forward it on every gRPC backend
/// request. The generic [`strip_backend_request_headers`] removes `te`
/// alongside the rest of the RFC 9110 §7.6.1 hop-by-hop set (correct for
/// HTTP/2 generally, where only `te: trailers` is even legal per RFC
/// 9113 §8.2.2), so the gRPC paths must re-establish the header after
/// stripping. We synthesise it unconditionally rather than preserving
/// the client's value because:
///
/// - Per RFC 9113 §8.2.2 the only TE value an HTTP/2 client may send is
///   `trailers`, so any preserved value would be `trailers` anyway.
/// - Some clients (or earlier proxies) silently drop `te` despite gRPC
///   requiring it; synthesising guarantees the gRPC backend's strict
///   check passes.
/// - Anything other than `trailers` would itself be a protocol
///   violation.
///
/// Mirrors the pre-PR-511 effective behaviour for valid gRPC clients
/// (their `te: trailers` previously survived the partial 2-header strip)
/// and now works correctly even when the client omitted it.
///
/// [grpc-http2]: https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-HTTP2.md
pub fn strip_backend_request_headers_for_grpc(headers: &mut http::HeaderMap) {
    strip_backend_request_headers(headers);
    headers.insert(http::header::TE, http::HeaderValue::from_static("trailers"));
}

define_header_name_set! {
    /// Closed set of lowercase names refused in a request trailer section on
    /// top of the names the initial header block already strips. Applied by
    /// `is_forbidden_backend_request_trailer_name`; the const is the shared
    /// inventory for docs/tests.
    pub const REQUEST_TRAILER_ONLY_STRIP_HEADER_NAMES;
    /// Returns `true` for the fixed fields that are legitimate only in the
    /// initial header block: client credentials the gateway authenticated
    /// there, routing and representation metadata, and the `via` chain.
    ///
    /// Folded like [`is_backend_request_strip_header`] (ASCII
    /// case-insensitive, `_` read as `-`): a CGI-style backend reads an
    /// `x_api_key` trailer as the same variable as `x-api-key`.
    fn is_initial_section_only_request_field;
    backend_folded [
        "authorization",
        "content-encoding",
        "content-type",
        "cookie",
        "host",
        "proxy-authenticate",
        "user-agent",
        "via",
        "x-api-key",
        "x-grpc-web",
    ]
}

/// Returns `true` for request-trailer names that may not cross a backend trust
/// boundary.
///
/// Request trailers arrive after authentication, routing, forwarding-identity
/// regeneration, and request-header plugins have already consumed the initial
/// header block. They therefore must not restate credentials, gateway-owned
/// assertions, forwarding identity, framing controls, or initial-only gRPC
/// call parameters. `Forwarded` is rejected unconditionally because this late
/// boundary has no route-level `add_forwarded_header` context and failing
/// closed prevents protocol-path-dependent identity shape. The whole
/// `x-forwarded-*` namespace is rejected, not only the three names the gateway
/// regenerates: a backend reads the other members (`x-forwarded-port`,
/// `x-forwarded-prefix`) as forwarding identity too, and that identity belongs
/// to the initial header block.
///
/// Every arm matches the way a CGI-style backend reads a field name (ASCII
/// case-insensitive, `_` read as `-`, [`field_names_equivalent_for_backends`]),
/// the same folding the initial header block uses, so no underscore spelling
/// of a refused name (`x_geo_country`, `x_consumer_username`, `x_api_key`,
/// `grpc_timeout`) rides a trailer block past the scrub the header path
/// applies. A lowercase hyphenated application trailer costs the length and
/// prefix compares only; nothing allocates.
#[inline]
pub(crate) fn is_forbidden_backend_request_trailer_name(name: &str) -> bool {
    is_backend_request_strip_header(name)
        || is_proxy_owned_forwarding_header(name, true)
        || has_backend_folded_prefix(name, b"x-forwarded-")
        || field_names_equivalent_for_backends(name, "x-real-ip")
        || has_backend_folded_prefix(name, b"grpc-")
        || is_gateway_assertion_header(name)
        // Covers `spiffe_identity` `forward_identity`'s
        // `x-ferrum-peer-spiffe-id` among the other gateway-owned names.
        || has_backend_folded_prefix(name, b"x-ferrum-")
        || is_path_param_assertion_header(name)
        // `via` and `early-data` are deliberately asymmetric with the header
        // boundary, and that asymmetry is the point:
        //
        // * `early-data` IS gateway-owned on the request path — the H3 bridge
        //   strips any client value and re-injects `Early-Data: 1` for a 0-RTT
        //   request (RFC 8470), so a trailer copy could only contradict it.
        // * `via` is NOT stripped from request headers, and must not be: RFC
        //   9110 §7.6.3 requires an intermediary to append to `Via` on a
        //   forwarded request, so a legitimate upstream proxy's value has to
        //   survive. But `Via` is defined for the header section only; arriving
        //   in trailers it is never legitimate and is only useful for forging
        //   an intermediary chain past the point where the gateway has already
        //   built its own.
        //
        // So this is not header/trailer parity — the header path deliberately
        // keeps `via`. Do not "fix" the inconsistency by adding `via` to
        // `is_backend_request_strip_header`.
        || is_early_data_request_header(name)
        || is_initial_section_only_request_field(name)
}

/// Sanitize client request trailers before forwarding them to a backend.
///
/// This helper is shared by the native H3 relay and the H3-to-H2 gRPC bridge
/// so their late trust boundary cannot drift.
pub(crate) fn sanitize_backend_request_trailers(trailers: &mut http::HeaderMap) {
    let strip: Vec<http::HeaderName> = trailers
        .keys()
        .filter(|name| is_forbidden_backend_request_trailer_name(name.as_str()))
        .cloned()
        .collect();
    for name in strip {
        trailers.remove(name);
    }
}

/// Remove request trailers that restate one of the route's configured
/// credential header locations (a `key_auth` `header:<name>`, a custom
/// `jwt_auth` / `jwks_auth` / `oauth2_introspection` token header, ...) or one
/// of the route's owned gateway-assertion headers (a `jwks_auth` /
/// `oauth2_introspection` / `oidc_relying_party` `claim_headers` or
/// `output_claim_headers` destination).
///
/// [`sanitize_backend_request_trailers`] knows only the fixed credential names
/// (`authorization`, `cookie`, `x-api-key`) and fixed gateway assertions. These
/// names are per-route configuration, so every late request-trailer boundary
/// applies this right after the static filter with the route's precomputed
/// list (`RequestContext::request_trailer_credential_header_names`, built once
/// with the plugin cache). Removal is unconditional, whatever any trigger
/// decided: trailers are never a legitimate credential location or claim
/// assertion, and `hide_credentials: false` governs only the initial header
/// block the plugin authenticated.
///
/// Names match the way a CGI-style backend reads them (ASCII case-insensitive,
/// `_` read as `-`, [`field_names_equivalent_for_backends`]), so a client
/// `x_user_email` trailer cannot fold onto a gateway-owned `x-user-email`.
/// Nothing allocates unless a trailer matches, and nothing runs at all when
/// the trailer block or the route list is empty.
#[inline]
pub(crate) fn strip_configured_credential_request_trailers(
    trailers: &mut http::HeaderMap,
    credential_header_names: &[String],
) {
    if trailers.is_empty() || credential_header_names.is_empty() {
        return;
    }
    let strip: Vec<http::HeaderName> = trailers
        .keys()
        .filter(|trailer| {
            credential_header_names
                .iter()
                .any(|name| field_names_equivalent_for_backends(trailer.as_str(), name))
        })
        .cloned()
        .collect();
    for name in strip {
        trailers.remove(name);
    }
}

/// Remove reserved gateway-asserted headers from a request `HeaderMap`.
///
/// The whole `x-consumer-*` namespace ([`is_consumer_assertion_header`]) is
/// gateway-owned: `x-consumer-username` / `x-consumer-custom-id` are injected
/// only after a principal is resolved, and no other name beneath the prefix is
/// ever trusted from a client. `x-geo-country` is likewise emitted only after a
/// successful GeoIP lookup. Both are matched with
/// [`is_gateway_assertion_header`], so every spelling a backend reads as the
/// gateway's assertion is dropped, and `HeaderMap::remove` clears every value
/// for a name.
///
/// Linear in the number of distinct names: matching names are collected in one
/// pass and then removed. The common no-assertion request does one prefix
/// compare and two length compares per distinct name and allocates nothing
/// (collecting an empty iterator does not allocate).
fn strip_reserved_gateway_assertion_headers(headers: &mut http::HeaderMap) {
    let forged: Vec<http::HeaderName> = headers
        .keys()
        .filter(|name| is_gateway_assertion_header(name.as_str()))
        .cloned()
        .collect();
    for name in forged {
        headers.remove(name);
    }
}

/// Whether the materialized single-value view still represents the exact raw
/// field-line sequence. Keeping the raw lines in that case preserves repeated
/// gRPC metadata (including `-bin` metadata) instead of collapsing it into one
/// comma-folded field. A plugin mutation no longer matches and therefore still
/// replaces the raw values below.
///
/// Field lines are compared as UTF-8, matching
/// [`crate::plugins::RequestContext::materialize_headers`]. Comparing with
/// `to_str()` would report every obs-text field line as changed and collapse an
/// untouched repeated sequence into one folded value.
fn raw_header_values_match_materialized(
    headers: &http::HeaderMap,
    name: &str,
    expected: &str,
) -> bool {
    // A `&str` lookup normalizes the name without allocating; an invalid name
    // finds nothing, so the caller's parse below still rejects it.
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return false;
    };
    let Ok(first) = std::str::from_utf8(first.as_bytes()) else {
        return false;
    };
    let Some(mut remaining) = expected.strip_prefix(first) else {
        return false;
    };
    let separator = crate::plugins::repeated_request_header_separator(name);
    for value in values {
        let Ok(value) = std::str::from_utf8(value.as_bytes()) else {
            return false;
        };
        let Some(after_separator) = remaining.strip_prefix(separator) else {
            return false;
        };
        let Some(after_value) = after_separator.strip_prefix(value) else {
            return false;
        };
        remaining = after_value;
    }
    remaining.is_empty()
}

/// Merge plugin/proxy headers on top of `headers` and then run the
/// gRPC-specific backend strip on the union. This is the canonical
/// order for gRPC dispatch — stripping BEFORE the merge would let any
/// client-supplied hop-by-hop header survive, because `proxy_headers`
/// is the full materialised request map (`ctx.headers`) and not just
/// plugin deltas. The merge step would re-insert `proxy-authorization`,
/// `proxy-connection`, `te`, `trailer`, `transfer-encoding`,
/// `content-length`, etc. straight back into the outbound map.
///
/// Reserved gateway-asserted headers (the whole `x-consumer-*` namespace and
/// `x-geo-country`) are stripped from the raw base
/// map FIRST, before the merge. The native gRPC path uses the raw inbound
/// `HeaderMap` as its merge base (unlike the reqwest / direct-H2 /
/// WebSocket paths, which build the outbound map from the sanitised
/// `ctx.headers`), so a forged client value would otherwise survive when
/// no principal or GeoIP assertion is resolved — `proxy_headers` then carries
/// no authoritative key to overwrite it. Removing these fields before the merge
/// closes the spoof while still letting a genuinely gateway-asserted
/// value (present in `proxy_headers` only after successful auth) layer
/// back on and reach the backend.
///
/// Encapsulating the merge-then-strip dance in one helper means both
/// gRPC entry points (`proxy_grpc_request_streaming` and
/// `proxy_grpc_request_core`) share a single tested implementation;
/// neither can call the steps in the wrong order.
pub fn merge_proxy_headers_and_strip_for_grpc(
    headers: &mut http::HeaderMap,
    proxy_headers: &std::collections::HashMap<String, String>,
) {
    merge_proxy_headers_preserving_repeated(headers, proxy_headers);
    strip_backend_request_headers_for_grpc(headers);
}

/// Merge the plugin-facing materialized header view over the pristine inbound
/// `HeaderMap` without collapsing unchanged repeated field lines.
///
/// Native gRPC and secured mesh replay both need this representation boundary:
/// the `HashMap<String, String>` is the authoritative plugin-mutated view, but
/// it cannot itself represent repeated metadata. When its folded value still
/// matches the pristine field-line sequence, retain the raw entries exactly;
/// when a plugin changed the value, replace every raw entry with that mutation.
/// Reserved gateway assertions are always removed from the untrusted raw base
/// before an authenticated value from `proxy_headers` may be layered back on.
///
/// **`proxy_headers` is the AUTHORITATIVE REMOVAL SET.** A raw field line whose
/// name is absent from `proxy_headers` is treated as a plugin removal and is
/// dropped. That is required for replay correctness — otherwise a plugin's
/// header removal is resurrected from the pristine map on every attempt — but it
/// means a caller that passes a PARTIAL map silently deletes every raw header
/// the map does not mention. Always pass the fully materialized
/// [`crate::plugins::RequestContext::headers`] view; a prebuilt or filtered map
/// needs its own merge helper (see `merge_proxy_headers_for_prebuilt_h3_grpc`).
///
/// One consequence: `materialize_headers` omits header values that are not
/// valid UTF-8, so a field line carrying legal HTTP obs-text that is not valid
/// UTF-8 is absent from `proxy_headers` and is therefore dropped here. Valid
/// UTF-8 obs-text IS materialized byte-exact and survives. For native gRPC this
/// is inert (metadata must be ASCII, or base64 via `-bin`), but any future
/// caller on a path that must forward arbitrary bytes byte-exact has to exempt
/// those entries from the removal pass rather than reuse this helper as-is.
pub fn merge_proxy_headers_preserving_repeated(
    headers: &mut http::HeaderMap,
    proxy_headers: &std::collections::HashMap<String, String>,
) {
    // Direct replay/dispatch callers can supply a plugin-written map without
    // passing through the dispatch-ladder refresh. Borrow the common case;
    // copy only a map that actually contains competing case variants.
    let canonical = canonical_request_header_map(proxy_headers);
    let proxy_headers = canonical.as_ref();
    // Drop client-supplied reserved assertion headers from the raw base BEFORE
    // the merge, so a verified gateway value carried in `proxy_headers`
    // (post-auth) is layered back on and preserved.
    strip_reserved_gateway_assertion_headers(headers);

    // The materialized map is the authoritative post-plugin view. A missing
    // key therefore represents a plugin removal, not permission to resurrect
    // the pristine inbound value from the replay snapshot.
    let removed: Vec<http::HeaderName> = headers
        .keys()
        .filter(|name| !proxy_headers.contains_key(name.as_str()))
        .cloned()
        .collect();
    for name in removed {
        headers.remove(name);
    }

    // Room for the gateway-added fields (`x-forwarded-*`, `te`) up front, so
    // the inserts below do not regrow the map one entry at a time. A hint
    // only: past `HeaderMap`'s size limit the inserts below decide as before.
    let _ = headers.try_reserve(proxy_headers.len().saturating_sub(headers.keys_len()));
    for (k, v) in proxy_headers {
        // Most fields are unchanged: compare first, and parse (and, for a
        // non-standard name, allocate) a `HeaderName` only to replace one.
        if raw_header_values_match_materialized(headers, k, v) {
            continue;
        }
        let Ok(name) = http::HeaderName::from_bytes(k.as_bytes()) else {
            continue;
        };
        // The materialized map remains authoritative even when a plugin has
        // produced a value that cannot be represented on the wire. Remove the
        // pristine field set before parsing the replacement so invalid output
        // is dropped instead of resurrecting the client's original value.
        headers.remove(&name);
        if let Ok(val) = crate::util::http_headers::header_value_from_text(v) {
            headers.insert(name, val);
        }
    }
}

/// Fold plugin-written case variants of a request field into one lowercase key.
///
/// List fields (including extension fields) join in byte-wise key order using
/// the same separator as wire-header materialization: `, `, or `; ` for Cookie.
/// Known singleton fields prefer the exact lowercase key, otherwise the
/// byte-wise smallest key. This rule is shared by authorization and egress;
/// neither may select a value by `HashMap` iteration order.
///
/// Maps without duplicate variants are left untouched and allocate nothing,
/// including maps containing a single operator-cased spelling. Wire-derived
/// maps have only lowercase names, so detection is linear in their name bytes.
pub fn canonicalize_request_header_map(headers: &mut std::collections::HashMap<String, String>) {
    if !request_header_map_has_case_duplicates(headers) {
        return;
    }
    let mixed_names: Vec<String> = headers
        .keys()
        .filter(|name| name.bytes().any(|byte| byte.is_ascii_uppercase()))
        .cloned()
        .collect();
    for name in mixed_names {
        // An earlier spelling in this group may already have folded it.
        if !headers.contains_key(&name) {
            continue;
        }
        let mut variants: Vec<_> = headers
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(&name))
            .collect();
        if variants.len() < 2 {
            continue;
        }
        variants.sort_unstable_by(|(left, _), (right, _)| left.as_bytes().cmp(right.as_bytes()));
        let lower = name.to_ascii_lowercase();
        let value = if is_singleton_request_header(&lower) {
            // `variants` has at least two entries. Use an iterator instead of
            // indexing so no request-path panic depends on that invariant.
            let Some(value) = headers
                .get(&lower)
                .map(String::as_str)
                .or_else(|| variants.first().map(|(_, value)| value.as_str()))
            else {
                continue;
            };
            value.to_owned()
        } else {
            let separator = crate::plugins::repeated_request_header_separator(&lower);
            let mut value = String::new();
            for (index, (_, part)) in variants.into_iter().enumerate() {
                if index != 0 {
                    value.push_str(separator);
                }
                value.push_str(part);
            }
            value
        };
        headers.retain(|key, _| !key.eq_ignore_ascii_case(&lower));
        headers.insert(lower, value);
    }
}

fn request_header_map_has_case_duplicates(
    headers: &std::collections::HashMap<String, String>,
) -> bool {
    headers.keys().any(|name| {
        name.bytes().any(|byte| byte.is_ascii_uppercase())
            && headers
                .keys()
                .any(|other| other != name && other.eq_ignore_ascii_case(name))
    })
}

fn canonical_request_header_map(
    headers: &std::collections::HashMap<String, String>,
) -> std::borrow::Cow<'_, std::collections::HashMap<String, String>> {
    if request_header_map_has_case_duplicates(headers) {
        let mut canonical = headers.clone();
        canonicalize_request_header_map(&mut canonical);
        std::borrow::Cow::Owned(canonical)
    } else {
        std::borrow::Cow::Borrowed(headers)
    }
}

fn is_singleton_request_header(lower: &str) -> bool {
    matches!(
        lower,
        "authorization"
            | "proxy-authorization"
            | "host"
            | "content-length"
            | "content-type"
            | "content-location"
            | "content-range"
            | "content-disposition"
            | "date"
            | "from"
            | "if-modified-since"
            | "if-unmodified-since"
            | "if-range"
            | "max-forwards"
            | "origin"
            | "range"
            | "referer"
            | "user-agent"
            | "grpc-timeout"
            | "grpc-encoding"
            | "traceparent"
            | "idempotency-key"
            | "sec-websocket-key"
            | "sec-websocket-version"
    )
}

/// Returns `true` for headers that must NOT cross the backend-response trust
/// boundary: the RFC 9110 §7.6.1 response-direction hop-by-hop set plus
/// Ferrum-owned internal response control fields.
///
/// Note that this set differs from the request-direction set:
/// `proxy-authenticate` is response-only, `proxy-authorization` is
/// request-only. `content-length` is preserved on responses because the
/// downstream client uses it for framing.
///
/// This boundary also strips Ferrum-owned response control fields. Those
/// fields are injected only after backend response collection and must never
/// be accepted from an untrusted backend: otherwise a backend could forge
/// internal provenance consumed by a later trusted plugin phase.
///
/// **Trailers**: this same predicate MUST be applied to backend response
/// **trailers** (RFC 9110 §6.5 distinct concept). gRPC encodes
/// `grpc-status` / `grpc-message` as trailers, and a misbehaving backend
/// can put hop-by-hop directives (`connection: close`,
/// `proxy-authenticate`, `keep-alive`, `transfer-encoding`, `upgrade`)
/// in the trailer map. Hyper's H2 trailer encoder rejects some hop-by-hop
/// names at the frame layer but `proxy-authenticate`, `proxy-connection`,
/// and `keep-alive` are not blocked, so the proxy must filter them
/// itself. Applied at:
///   - `grpc_proxy::proxy_grpc_request_core` buffered-path trailer
///     collection loop.
///   - `proxy::body::StripHopByHopTrailers` wrapper interposed before
///     `Coalescing<Incoming>` on the streaming path.
///
/// **Gateway-owned diagnostics**: the client-facing diagnostic fields in
/// `GATEWAY_OWNED_DIAGNOSTIC_RESPONSE_HEADERS` are stripped here too, so
/// every dispatch path (reqwest, direct hyper / H2 pool, native gRPC and
/// gRPC-Web, native H3, the H3 bridge, serverless functions) drops a
/// backend-supplied copy — header or trailer — before the gateway writes its
/// own. Unlike the hop-by-hop set they are NOT stripped at the final client
/// wire boundary ([`strip_client_response_hop_by_hop_headers`]), because the
/// gateway's own reject builders carry them in the same header map.
///
/// `name` is expected to be lowercase.
#[inline]
pub fn is_backend_response_strip_header(name: &str) -> bool {
    is_response_hop_by_hop_or_internal_control_header(name)
        || is_gateway_owned_diagnostic_response_header(name)
}

/// Response-direction hop-by-hop set plus Ferrum-owned internal control
/// fields: the part of [`is_backend_response_strip_header`] that is also
/// stripped at the final client wire boundary.
#[inline]
fn is_response_hop_by_hop_or_internal_control_header(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    ) || is_internal_response_control_header(name)
}

/// Wire name of the gateway-owned HTTP-family failure-class header
/// (`X-Gateway-Error`).
pub(crate) const X_GATEWAY_ERROR_HEADER: &str = "x-gateway-error";
/// Wire name of the gateway-owned degraded-routing header
/// (`X-Gateway-Upstream-Status`).
pub(crate) const X_GATEWAY_UPSTREAM_STATUS_HEADER: &str = "x-gateway-upstream-status";
/// Wire name of the gateway-owned opaque diagnostic reference
/// (`X-Ferrum-Diagnostic-Ref`, issue #5767). Only
/// [`crate::diagnostic_ref::stamp_response_headers`] writes it, as the last
/// step before the response head reaches the client.
pub(crate) const X_FERRUM_DIAGNOSTIC_REF_HEADER: &str =
    crate::diagnostic_ref::DIAGNOSTIC_REF_HEADER;

/// The single list of client-facing diagnostic response fields only the
/// gateway may author. A backend (or serverless function) copy is removed at
/// every backend response boundary through
/// [`is_backend_response_strip_header`], and each response builder removes any
/// leftover copy with [`strip_gateway_owned_diagnostic_response_headers`]
/// before writing its own value. Add a new gateway-authored diagnostic field
/// here, never at an individual dispatch path.
pub(crate) const GATEWAY_OWNED_DIAGNOSTIC_RESPONSE_HEADERS: [&str; 3] = [
    X_GATEWAY_ERROR_HEADER,
    X_GATEWAY_UPSTREAM_STATUS_HEADER,
    X_FERRUM_DIAGNOSTIC_REF_HEADER,
];

/// Whether `name` is one of [`GATEWAY_OWNED_DIAGNOSTIC_RESPONSE_HEADERS`],
/// compared ASCII-case-insensitively.
#[inline]
pub(crate) fn is_gateway_owned_diagnostic_response_header(name: &str) -> bool {
    GATEWAY_OWNED_DIAGNOSTIC_RESPONSE_HEADERS
        .iter()
        .any(|owned| name.eq_ignore_ascii_case(owned))
}

/// Remove every case variant of the gateway-owned diagnostic fields from a
/// response map, so the builder that runs next is their only author. No-op
/// (and no rehash) when none is present, the common case.
pub(crate) fn strip_gateway_owned_diagnostic_response_headers(
    headers: &mut std::collections::HashMap<String, String>,
) {
    if headers
        .keys()
        .any(|name| is_gateway_owned_diagnostic_response_header(name))
    {
        headers.retain(|name, _| !is_gateway_owned_diagnostic_response_header(name));
    }
}

/// Ferrum-owned response fields used only between trusted proxy phases.
///
/// Use an ASCII-insensitive comparison because backend decoders normalize
/// names but plugin-produced maps can still contain mixed-case keys before the
/// final client-boundary sanitation pass.
#[inline]
fn is_internal_response_control_header(name: &str) -> bool {
    crate::plugins::grpc_web::is_internal_grpc_web_bridge_header(name)
}

/// Case-insensitive final-wire counterpart for plugin-produced response maps.
///
/// Keep the common lowercase path on the canonical match above. Only names
/// containing uppercase ASCII need the slower defensive comparison because
/// backend decoding already normalizes names while plugins may not.
#[inline]
fn is_client_response_hop_by_hop_header(name: &str) -> bool {
    if is_response_hop_by_hop_or_internal_control_header(name) {
        return true;
    }
    if !name.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return false;
    }
    name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("proxy-authenticate")
        || name.eq_ignore_ascii_case("proxy-connection")
        || name.eq_ignore_ascii_case("te")
        || name.eq_ignore_ascii_case("trailer")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("upgrade")
}

/// Whether a plugin-produced response map needs a final hop-by-hop strip.
/// A dynamic Connection-nominated field necessarily arrives with Connection,
/// so detecting the static field is sufficient to trigger the full pass.
pub(crate) fn has_client_response_hop_by_hop_headers(
    headers: &std::collections::HashMap<String, String>,
) -> bool {
    headers
        .keys()
        .any(|name| is_client_response_hop_by_hop_header(name))
}

/// In-place RFC 9110 §7.6.1 response-direction hop-by-hop trailer strip.
///
/// Shared by the H2 streaming wrapper (`proxy::body::StripHopByHopTrailers`)
/// and the H3 cross-protocol gRPC streaming bridge so the two trailer-strip
/// sites cannot drift. Mirrors the buffered helper
/// `grpc_proxy::collect_buffered_grpc_trailers`, which applies the same static
/// predicate.
///
/// No `Connection`-listed strip is applied: these trailers come off an H2/H3
/// backend, where a `Connection` header cannot survive frame decoding
/// (RFC 9113 §8.2.2), so `parse_connection_listed_headers` would be a no-op —
/// and the buffered/streaming-wrapper paths likewise apply only the static
/// predicate, so omitting it keeps all three sites identical.
pub(crate) fn strip_response_hop_by_hop_trailers(trailers: &mut http::HeaderMap) {
    let to_remove: Vec<http::HeaderName> = trailers
        .keys()
        .filter(|name| is_backend_response_strip_header(name.as_str()))
        .cloned()
        .collect();
    for name in to_remove {
        trailers.remove(&name);
    }
}

/// Closed set of response header destinations that plugins must not configure
/// as write targets. Framing (`content-length`, `transfer-encoding`,
/// `trailer`) and connection control (`connection`, `upgrade`, …) are owned by
/// the gateway's final protocol boundary, not by `response_transformer` /
/// `response_mock` static rules.
///
/// `remove` of these names remains allowed (it is a no-op after origin strip).
/// Rename sources may still name them so a rule can move a value *away* from a
/// protocol-managed field; only the rename *destination* is rejected.
pub const PROTOCOL_MANAGED_PLUGIN_RESPONSE_DESTINATION_NAMES: &[&str] = &[
    "connection",
    "content-length",
    "keep-alive",
    "proxy-authenticate",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Case-insensitive membership in
/// [`PROTOCOL_MANAGED_PLUGIN_RESPONSE_DESTINATION_NAMES`].
#[inline]
pub fn is_protocol_managed_plugin_response_destination(name: &str) -> bool {
    let lower = if name.bytes().any(|b| b.is_ascii_uppercase()) {
        std::borrow::Cow::Owned(name.to_ascii_lowercase())
    } else {
        std::borrow::Cow::Borrowed(name)
    };
    PROTOCOL_MANAGED_PLUGIN_RESPONSE_DESTINATION_NAMES.contains(&lower.as_ref())
}

/// How the final client-wire boundary should derive `Content-Length`.
///
/// Hop-by-hop and Connection-listed fields are always stripped. Body framing
/// is then repaired from this hint so a plugin cannot leave a stale or hostile
/// length on the map after `after_proxy`.
#[derive(Debug, Clone, Copy)]
pub enum ClientResponseFraming {
    /// Buffered / synthetic body whose wire length is known. Sets
    /// `Content-Length` to `len` unless the status forbids a body (then
    /// strips it). Not for `HEAD` — use [`Self::Head`] so a backend
    /// representation length is preserved instead of inventing `0` from an
    /// empty wire body.
    ExactBody { status: u16, len: u64 },
    /// Ordinary streaming response whose final wire length is unknown at header
    /// time: `Content-Length` is removed outright.
    ///
    /// Nothing on this path can verify a length against the bytes that will
    /// actually be written, so a value surviving `after_proxy` is an unverified
    /// claim — and `security_headers.set`, `opa.deny_headers`, and any other
    /// operator-configured response writer can author a *syntactically valid*
    /// one. Preserving it would publish a framing lie: on an HTTP/1.1 chain a
    /// recipient that believes the length and one that reads to the connection
    /// close disagree about where the message ends, which is the request/response
    /// desync primitive this boundary exists to remove.
    ///
    /// Removing it is safe on every protocol Ferrum speaks: HTTP/1.1 falls back
    /// to chunked transfer-coding (or connection close), and HTTP/2 / HTTP/3
    /// frame the body with END_STREAM / FIN. Only the trusted [`Self::Head`]
    /// case may keep a representation length, and only because the gateway —
    /// not a plugin — established that the response carries no body at all.
    ///
    /// The header map is still the only thing this variant governs. A streamed
    /// body may separately report an exact size hint that hyper turns into the
    /// wire length, but only a length the gateway's own HTTP/1.x backend
    /// decoder frames the body with and hyper enforces on the way out
    /// (`proxy::passthrough_streaming_content_length`, issue #5588) — never a
    /// value from this map.
    Streaming,
    /// `HEAD`, or a gateway-selected status that forbids a message body: the
    /// wire body is empty *by protocol*, so a surviving `Content-Length`
    /// describes the representation a `GET` would have returned rather than the
    /// bytes on the wire and cannot desync framing.
    ///
    /// Preserves one valid decimal `Content-Length` when the status may carry a
    /// body, canonicalizes its key spelling, drops invalid values, and drops the
    /// field entirely (including every case variant) when the status forbids a
    /// body.
    ///
    /// This variant is chosen STRUCTURALLY — from the trusted request method and
    /// the gateway-selected status — never from a response header name or value,
    /// and never from a caller-supplied boolean that a future call site could
    /// forget to derive.
    Head { status: u16 },
    /// Native gRPC trailers-only error: HTTP 200 with terminal metadata in the
    /// header block and no DATA frames. gRPC never frames with
    /// `Content-Length`, and the body is empty by construction, so the field is
    /// removed outright — neither invented as `0` (which would break the
    /// trailers-only frame sequence clients expect) nor preserved from a
    /// plugin-authored value (which would be a framing lie on an empty body).
    ///
    /// The `Content-Length` outcome now coincides with [`Self::Streaming`], but
    /// the variant is kept distinct because the two assert different things:
    /// `Streaming` says "the length is not yet knowable", while `TrailersOnly`
    /// says "there are no DATA frames at all and gRPC never frames with
    /// `Content-Length`". Collapsing them would make a future length-bearing
    /// relaxation of one silently apply to the other.
    TrailersOnly,
}

/// Trusted body-omission signal for a final reject / synthetic response writer.
///
/// Derived only from the request method and the gateway-selected status through
/// the shared synthetic-response wire contract
/// ([`crate::plugins::utils::synthetic_response::synthetic_response_omits_body`]).
/// It must never be inferred from response header names or values: plugins and
/// backends control those, and that is exactly the input the protocol-framing
/// advisory covers.
///
/// The default is deliberately [`Self::WireBody`] — the fail-closed choice. A
/// caller that forgets to derive the signal publishes an authoritative exact
/// length instead of preserving an attacker-authored one; the worst outcome is
/// a `HEAD` reject losing its representation length, never a smuggling primitive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RejectBodyDisposition {
    /// Ordinary HTTP reject (including failed WebSocket handshakes): the final
    /// body slice *is* the wire representation, so its length is authoritative —
    /// including zero. Any plugin-authored `Content-Length` is replaced.
    #[default]
    WireBody,
    /// `HEAD`, or a status that forbids a message body. The shared contract
    /// ([`crate::plugins::utils::synthetic_response::prepare_synthetic_response_wire`])
    /// already emptied the body and established (or stripped) the representation
    /// `Content-Length`; only that length may survive. An empty wire body here
    /// must not be turned into `Content-Length: 0`.
    OmittedByProtocol,
}

impl RejectBodyDisposition {
    /// Derive the disposition from the trusted request method and the final
    /// gateway-selected status.
    #[inline]
    pub fn for_request(method: &str, status: u16) -> Self {
        use crate::plugins::utils::synthetic_response::synthetic_response_omits_body;
        if synthetic_response_omits_body(method, status) {
            Self::OmittedByProtocol
        } else {
            Self::WireBody
        }
    }
}

/// Which trailer-section semantics one reconciliation is applying.
///
/// This is the ONLY thing that can exempt a trailer field name, and it is chosen
/// STRUCTURALLY by each call site from the dispatch it already committed to —
/// never from the trailer's own name, and never from a request header a client
/// controls. A plain response therefore cannot buy protection for a field by
/// calling it `grpc-status`; that would hand any backend a one-word bypass of
/// the response-header policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TrailerSectionKind {
    /// Plain HTTP/HTTP-3 response trailers. Every field is ordinary
    /// backend-supplied response metadata and NO field name is exempt —
    /// `grpc-status` included.
    PlainResponse,
    /// A native gRPC TERMINAL trailer section, on a dispatch the gateway itself
    /// selected as native gRPC.
    ///
    /// Only the three reserved fields
    /// (`grpc-status` / `grpc-message` / `grpc-status-details-bin`) carry
    /// protocol-required RPC outcome; dropping or rewriting them would destroy
    /// the client's view of the call, so they survive governance unconditionally.
    /// EVERY other field in that section is gRPC application metadata — exactly
    /// what GHSA-r78v-rc86-6r86 reports as bypassing `response_transformer` —
    /// and is governed exactly like a plain trailer field, including the
    /// fail-closed `Unbounded` arm.
    NativeGrpcTerminal,
}

impl TrailerSectionKind {
    /// Whether this field is protocol-required terminal status that generic
    /// response-header governance must not touch.
    ///
    /// `http::HeaderName::as_str` is always lowercase, so the exact-match
    /// inventory shared with the buffered gRPC paths
    /// (`grpc_proxy::is_reserved_grpc_terminal_metadata`) is authoritative here.
    /// It is an EXACT three-name set, not a `grpc-` prefix: `grpc-encoding`,
    /// `grpc-accept-encoding`, and any other `grpc-`-named field are application
    /// metadata and stay governed.
    fn field_is_reserved(self, field: &str) -> bool {
        match self {
            Self::PlainResponse => false,
            Self::NativeGrpcTerminal => {
                crate::proxy::grpc_proxy::is_reserved_grpc_terminal_metadata(field)
            }
        }
    }
}

impl ClientResponseFraming {
    /// Framing for a final reject/synthetic writer whose body bytes are already
    /// final.
    ///
    /// An ordinary empty reject resolves to `ExactBody { len: 0 }` so the
    /// canonical `Content-Length: 0` replaces anything a mutable response hook
    /// left behind. Only a trusted [`RejectBodyDisposition::OmittedByProtocol`]
    /// selects [`Self::Head`], where a `HEAD` representation length must survive
    /// untouched.
    ///
    /// A non-empty `body_len` always wins: the caller is about to write those
    /// bytes, so claiming the protocol omitted the body would publish a length
    /// that does not match the wire. That keeps a caller which derived the
    /// disposition without running
    /// [`crate::plugins::utils::synthetic_response::prepare_synthetic_response_wire`]
    /// framed correctly instead of length-less.
    #[inline]
    pub fn for_final_reject(
        status: u16,
        body_len: usize,
        disposition: RejectBodyDisposition,
    ) -> Self {
        match disposition {
            RejectBodyDisposition::OmittedByProtocol if body_len == 0 => Self::Head { status },
            _ => Self::ExactBody {
                status,
                len: body_len as u64,
            },
        }
    }

    /// Framing for a fully buffered client response whose body bytes are final.
    ///
    /// Shared by the H1/H2 buffered writer, the native HTTP/3 buffered writer,
    /// and the HTTP/3 cross-protocol bridge so the three cannot drift: on a
    /// buffered path the gateway holds the exact wire body, so a stale or
    /// plugin-authored `Content-Length` is replaced rather than preserved.
    ///
    /// `HEAD` is the one exception — its wire body is empty by protocol while
    /// `Content-Length` still describes the representation a `GET` would return,
    /// so [`Self::Head`] keeps the backend value instead of overwriting it
    /// with `0`.
    #[inline]
    pub fn for_buffered_response(method: &str, status: u16, body_len: usize) -> Self {
        if request_method_omits_response_body(method) {
            Self::Head { status }
        } else {
            Self::ExactBody {
                status,
                len: body_len as u64,
            }
        }
    }

    /// Framing for a **streaming** plain-HTTP client response whose final wire
    /// length is not knowable at header-write time.
    ///
    /// Shared by every H1/H2/H3 streaming writer so the ordinary-vs-`HEAD`
    /// distinction is derived once, from the trusted request method, instead of
    /// being spelled out per call site. An ordinary response resolves to
    /// [`Self::Streaming`] and therefore loses any `Content-Length` that
    /// survived `after_proxy`; only `HEAD` resolves to [`Self::Head`], where the
    /// wire body is empty by protocol and a valid representation length may
    /// stand.
    ///
    /// Native gRPC (and gRPC-Web translation) must NOT use this: gRPC has no
    /// `HEAD` and never frames with `Content-Length`, so those writers pass
    /// [`Self::Streaming`] / [`Self::TrailersOnly`] directly.
    #[inline]
    pub fn for_streaming_response(method: &str, status: u16) -> Self {
        if request_method_omits_response_body(method) {
            Self::Head { status }
        } else {
            Self::Streaming
        }
    }

    /// Framing for a fully buffered **gRPC** response whose body bytes are final.
    ///
    /// An empty body means the response carries no DATA frames at all: either a
    /// genuine native Trailers-Only response, or a gRPC error a plugin reject
    /// produced in `after_proxy`, `on_response_body`, or `on_final_response_body`
    /// (all three normalize to `body: []` with the plugin's own header map).
    /// gRPC never frames with `Content-Length`, so the field is removed outright
    /// — never invented as `0`, never preserved from a plugin-authored map.
    ///
    /// Keying on the final body rather than on which hook produced it is what
    /// makes this total: the reject arms do not share a single flag, so any
    /// phase-based discriminator silently misses the ones it does not enumerate.
    ///
    /// A non-empty buffered body publishes its exact length. gRPC has no `HEAD`,
    /// so there is no representation-length case to preserve here.
    #[inline]
    pub fn for_buffered_grpc(status: u16, body_len: usize) -> Self {
        if body_len == 0 {
            Self::TrailersOnly
        } else {
            Self::ExactBody {
                status,
                len: body_len as u64,
            }
        }
    }
}

/// Whether a plugin-produced map needs the full wire sanitizer for `framing`.
///
/// Hot paths that can share an immutable header map use this to avoid cloning
/// when the map is already clean and framing requires no `Content-Length`
/// rewrite.
pub fn needs_client_response_wire_sanitization(
    headers: &std::collections::HashMap<String, String>,
    framing: ClientResponseFraming,
) -> bool {
    if has_client_response_hop_by_hop_headers(headers)
        || headers
            .keys()
            .any(|name| name.eq_ignore_ascii_case("content-length") && name != "content-length")
    {
        return true;
    }
    match framing {
        ClientResponseFraming::ExactBody { status, len } => {
            if status_forbids_response_body(status) {
                headers.contains_key("content-length")
            } else {
                !headers
                    .get("content-length")
                    .is_some_and(|value| canonical_content_length_matches(value, len))
            }
        }
        ClientResponseFraming::Head { status } => {
            if status_forbids_response_body(status) {
                headers
                    .keys()
                    .any(|name| name.eq_ignore_ascii_case("content-length"))
            } else {
                preserved_content_length_needs_repair(headers)
            }
        }
        ClientResponseFraming::Streaming | ClientResponseFraming::TrailersOnly => headers
            .keys()
            .any(|name| name.eq_ignore_ascii_case("content-length")),
    }
}

/// Whether an existing value is already the exact canonical spelling
/// [`set_content_length_header`] would write for `expected`.
///
/// Stricter than [`is_wire_valid_content_length`]: a leading zero is legal on
/// the wire but is not what `u64::to_string()` produces, so `041` is reported as
/// needing repair to keep the "already canonical" fast path honest.
#[inline]
fn canonical_content_length_matches(value: &str, expected: u64) -> bool {
    let bytes = value.as_bytes();
    is_wire_valid_content_length(value)
        && (bytes.len() == 1 || bytes[0] != b'0')
        && value.parse::<u64>() == Ok(expected)
}

/// Statuses that must not carry a message body (RFC 9110 §6.4.1 / §15.2).
///
/// Delegates to the shared synthetic-response wire contract rather than
/// re-listing the statuses. The two halves of the reject boundary must agree:
/// [`RejectBodyDisposition::for_request`] derives its omission signal from
/// [`crate::plugins::utils::synthetic_response::synthetic_response_omits_body`]
/// (which is built on the same predicate), and
/// [`ClientResponseFraming::for_final_reject`] hands the result here for the
/// actual `Content-Length` decision. A second copy of the status list would let
/// those two disagree the moment either side gains a status — and a disposition
/// that says "omitted" paired with a framing repair that says "body allowed"
/// preserves exactly the plugin-authored length this boundary exists to remove.
#[inline]
pub(crate) fn status_forbids_response_body(status: u16) -> bool {
    crate::plugins::utils::synthetic_response::status_forbids_response_body(status)
}

/// Methods whose response never carries content bytes (`HEAD`).
///
/// Delegates to the same shared contract as [`status_forbids_response_body`] so
/// the framing constructors and [`RejectBodyDisposition::for_request`] cannot
/// disagree about which requests are allowed to keep a representation length.
#[inline]
fn request_method_omits_response_body(method: &str) -> bool {
    crate::plugins::utils::synthetic_response::request_method_omits_response_body(method)
}

/// Whether a value is a legal `Content-Length` field value for the wire.
///
/// RFC 9110 §8.6 defines `Content-Length = 1*DIGIT`, so acceptance must be an
/// explicit ASCII-digit check — **not** `parse::<u64>()` alone. Rust's integer
/// `FromStr` accepts a leading `+`, so a plugin-authored `Content-Length: +42`
/// parses successfully while being malformed on the wire: a recipient may read
/// it as `42`, as `0`, or reject the message, and disagreeing intermediaries on
/// an H1 chain is exactly the framing-desync primitive this boundary exists to
/// remove. Overflowing values (more digits than `u64` holds) are likewise
/// refused because the gateway cannot represent, compare, or repair them.
///
/// Leading zeroes remain accepted: `1*DIGIT` permits them and the value is
/// unambiguous, so a valid backend spelling is preserved rather than rewritten.
#[inline]
fn is_wire_valid_content_length(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && value.parse::<u64>().is_ok()
}

fn preserved_content_length_needs_repair(
    headers: &std::collections::HashMap<String, String>,
) -> bool {
    let mut count = 0usize;
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("content-length") {
            continue;
        }
        count += 1;
        // `is_wire_valid_content_length` subsumes the old trim comparison:
        // a digits-only value cannot carry leading or trailing whitespace.
        if count > 1 || name != "content-length" || !is_wire_valid_content_length(value) {
            return true;
        }
    }
    false
}

/// Preserve already-safe `content-length` key/value storage — including
/// parseable leading-zero values — and repair only invalid or ambiguous
/// storage. Multiple case variants are duplicate `Content-Length` fields
/// once converted to an HTTP HeaderMap, so fail closed by removing all of them.
///
/// Already-safe common path: exactly one lowercase `content-length` whose value
/// is a bare `1*DIGIT` string under the same acceptance policy as
/// [`is_wire_valid_content_length`] is left untouched — no remove or reinsert
/// allocation. Leading zeroes remain accepted (and preserved) because
/// `1*DIGIT` permits them.
///
/// Repair only rehomes a value that is still an unambiguous decimal length once
/// surrounding whitespace is removed. A spelling that is not `1*DIGIT` after
/// trimming (a signed `+42`, a non-numeric string, an overflowing run of
/// digits) is dropped outright rather than reinterpreted: the gateway has no way
/// to verify the claim, and omitting the field leaves the response correctly
/// framed by the protocol's own end-of-body signal.
///
/// Reached only from [`ClientResponseFraming::Head`] — the sole arm that
/// preserves a caller-supplied length at all.
fn canonicalize_preserved_content_length(headers: &mut std::collections::HashMap<String, String>) {
    // Hot path: nothing to repair — keep existing key/value storage.
    if !preserved_content_length_needs_repair(headers) {
        return;
    }
    let mut parsed = None;
    let mut count = 0usize;
    for (name, value) in headers.iter() {
        if !name.eq_ignore_ascii_case("content-length") {
            continue;
        }
        count += 1;
        let trimmed = value.trim();
        let value = is_wire_valid_content_length(trimmed)
            .then(|| trimmed.parse::<u64>().ok())
            .flatten();
        if count == 1 {
            parsed = value;
        } else {
            parsed = None;
        }
    }
    if count == 0 {
        return;
    }
    remove_content_length_header(headers);
    if count == 1
        && let Some(len) = parsed
    {
        headers.insert("content-length".to_string(), len.to_string());
    }
}

/// Remove every `Content-Length` case variant from a plugin/backend string map.
///
/// [`ClientResponseFraming::Streaming`] now removes the field itself, so callers
/// on paths that replace or retranslate the body (native H3 gRPC streaming,
/// gRPC-Web translation, stream inspectors, deadline replacement) use this only
/// to drop a length that internal accounting must not read either — the
/// gateway's own `preserved_response_content_length` captures happen *after* those
/// omissions, and a stale backend length there would misclassify a truncated or
/// retranslated body. It remains mandatory before
/// [`ClientResponseFraming::Head`], which still preserves a valid value.
#[inline]
pub fn remove_content_length_header(headers: &mut std::collections::HashMap<String, String>) {
    headers.retain(|name, _| !name.eq_ignore_ascii_case("content-length"));
}

/// The declared `Content-Length` the final wire boundary considers unambiguous,
/// captured for the gateway's own accounting *before*
/// [`ClientResponseFraming::Streaming`] removes the field.
///
/// Streaming writers still need a post-hook declared length internally — H3
/// graceful-close completeness classification of the client-facing
/// representation, and HEAD wire advertisement. Size-limit adapter selection
/// and the direct-H2 large-response passthrough must **not** read this value:
/// those decisions use the backend-observed canonical length captured before
/// `after_proxy`. Those completeness reads used to happen against the
/// post-sanitization map, so this reproduces exactly what that map would have
/// held: `None` unless there is exactly one `Content-Length` case variant whose
/// trimmed value is a `1*DIGIT` decimal that fits `u64`, and `None` for any
/// status that forbids a message body.
///
/// It deliberately does not return the first `parse()`-able variant: that would
/// accept a signed `+42` and silently pick one of several conflicting
/// duplicates, neither of which may inform gateway truncation decisions.
pub fn preserved_response_content_length(
    headers: &std::collections::HashMap<String, String>,
    status: u16,
) -> Option<u64> {
    if status_forbids_response_body(status) {
        return None;
    }
    let mut found = None;
    let mut count = 0usize;
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("content-length") {
            continue;
        }
        count += 1;
        if count > 1 {
            // Duplicate field once converted to a HeaderMap — fail closed.
            return None;
        }
        let trimmed = value.trim();
        if !is_wire_valid_content_length(trimmed) {
            return None;
        }
        found = trimmed.parse::<u64>().ok();
    }
    found
}

/// `http::HeaderMap` counterpart to [`preserved_response_content_length`] for
/// the deferred streaming response-header lane. Applies the exact same
/// single-header, `is_wire_valid_content_length` predicate so comma-folded
/// values (`"42, 42"`), signed values, or duplicates return `None` identically.
pub(crate) fn preserved_response_content_length_from_header_map(
    headers: &http::HeaderMap,
    status: u16,
) -> Option<u64> {
    if status_forbids_response_body(status) {
        return None;
    }
    let mut iter = headers.get_all(http::header::CONTENT_LENGTH).iter();
    let first = iter.next()?;
    if iter.next().is_some() {
        return None;
    }
    let trimmed = first.to_str().ok()?.trim();
    if !is_wire_valid_content_length(trimmed) {
        return None;
    }
    trimmed.parse::<u64>().ok()
}

fn set_content_length_header(headers: &mut std::collections::HashMap<String, String>, len: u64) {
    // Hot path: exactly one lowercase canonical Content-Length whose untrimmed
    // decimal value already matches the trusted length — preserve existing
    // key/value storage instead of remove+reinsert allocation.
    if headers
        .get("content-length")
        .is_some_and(|value| canonical_content_length_matches(value, len))
        && !headers
            .keys()
            .any(|name| name.eq_ignore_ascii_case("content-length") && name != "content-length")
    {
        return;
    }
    remove_content_length_header(headers);
    headers.insert("content-length".to_string(), len.to_string());
}

/// Outcome of a case-insensitive lookup into a plugin-facing header map.
///
/// Plugins may synthesize several case variants of one field name (`x-name`
/// alongside `X-Name`), and a `HashMap` yields them in arbitrary order.
/// Collapsing that to "whichever variant iteration reached first" would let the
/// trailer reconciliation compare against a copy the policy never touched and
/// miss the changed or added duplicate, so ambiguity is a distinct outcome
/// rather than a value — and every ambiguous transition is treated as governed.
#[derive(Debug, PartialEq, Eq)]
enum CaseInsensitiveHeader<'a> {
    /// No key in the map matches the field name.
    Absent,
    /// Exactly one key matches; this is its value.
    Unique(&'a str),
    /// Two or more case variants match, so no single value represents the field.
    Ambiguous,
}

/// Case-insensitive lookup into a plugin-facing header map. Plugins may
/// synthesize mixed-case keys, so the trailer reconciliation cannot rely on the
/// map being normalized — and must not silently pick one of several variants.
fn find_header_value_ci<'a>(
    headers: &'a std::collections::HashMap<String, String>,
    name: &str,
) -> CaseInsensitiveHeader<'a> {
    let mut found: Option<&'a str> = None;
    for (key, value) in headers {
        if !key.eq_ignore_ascii_case(name) {
            continue;
        }
        if found.is_some() {
            return CaseInsensitiveHeader::Ambiguous;
        }
        found = Some(value.as_str());
    }
    match found {
        Some(value) => CaseInsensitiveHeader::Unique(value),
        None => CaseInsensitiveHeader::Absent,
    }
}

/// Owned pre-policy form of [`CaseInsensitiveHeader`]. Carried inside the
/// `pub(crate)` witness, so it shares that visibility.
#[derive(Debug)]
pub(crate) enum PrePolicyHeaderValue {
    Absent,
    Unique(String),
    Ambiguous,
}

impl PrePolicyHeaderValue {
    fn capture(lookup: CaseInsensitiveHeader<'_>) -> Self {
        match lookup {
            CaseInsensitiveHeader::Absent => Self::Absent,
            CaseInsensitiveHeader::Unique(value) => Self::Unique(value.to_string()),
            CaseInsensitiveHeader::Ambiguous => Self::Ambiguous,
        }
    }

    /// Whether the field is PROVABLY unchanged between capture and the client
    /// boundary. Only two transitions qualify: absent stayed absent, and a
    /// single value stayed the same single value. Anything else — an appearing
    /// or disappearing field, a changed value, or duplicate case variants on
    /// either side — is unproven and therefore governed.
    fn is_unchanged(&self, now: &CaseInsensitiveHeader<'_>) -> bool {
        match (self, now) {
            (Self::Absent, CaseInsensitiveHeader::Absent) => true,
            (Self::Unique(before), CaseInsensitiveHeader::Unique(after)) => before == after,
            _ => false,
        }
    }
}

/// Backend values, captured before any response-header phase ran, for exactly
/// the field names a backend trailer section also carries.
///
/// The captured form is bounded by the TRAILER count rather than the header
/// count: the reconciliation only has to answer "did the response-header phases
/// change THIS name?", so a response without trailers allocates nothing at all.
pub(crate) enum ResponseTrailerPolicyWitness {
    /// Nothing was captured, so the reconciliation cannot prove the
    /// response-header phases left any field alone. Every trailer name is
    /// treated as mutated: callers without a witness fail closed instead of
    /// forwarding an unreconciled trailer section.
    Unproven,
    /// No response-header phase could run for this response, so no field can
    /// have changed. Preserves the issue #2941 pass-through for chains that
    /// cannot touch the response headers at all.
    NoHeaderPolicyPhase,
    /// `(trailer field name, pre-policy backend header value)`.
    PrePolicyValues(Vec<(http::HeaderName, PrePolicyHeaderValue)>),
}

impl ResponseTrailerPolicyWitness {
    /// Capture the pre-policy backend header value for every field name the
    /// backend also sent as a trailer. Call this before the first response-header
    /// phase (`after_proxy`) runs.
    pub(crate) fn capture(
        trailers: &http::HeaderMap,
        response_headers: &std::collections::HashMap<String, String>,
    ) -> Self {
        let mut observed = Vec::with_capacity(trailers.keys_len());
        for name in trailers.keys() {
            let lookup = find_header_value_ci(response_headers, name.as_str());
            observed.push((name.clone(), PrePolicyHeaderValue::capture(lookup)));
        }
        Self::PrePolicyValues(observed)
    }

    /// Whether the response-header phases changed this field between capture
    /// and the client boundary.
    ///
    /// A name absent from the witness fails closed: the only way that happens is
    /// a trailer field the capture never saw, which means the reconciliation
    /// cannot prove the chain left it alone.
    fn was_mutated(
        &self,
        name: &http::HeaderName,
        response_headers: &std::collections::HashMap<String, String>,
    ) -> bool {
        match self {
            Self::Unproven => true,
            Self::NoHeaderPolicyPhase => false,
            Self::PrePolicyValues(observed) => {
                let Some((_, before)) = observed.iter().find(|(known, _)| known == name) else {
                    // A trailer field the capture never saw. Unprovable, so
                    // governed.
                    return true;
                };
                let now = find_header_value_ci(response_headers, name.as_str());
                !before.is_unchanged(&now)
            }
        }
    }
}

/// Response-trailer governance for one request: config-time name/prefix unions
/// read once from the plugin cache, plus the request-resolved fail-closed arm,
/// threaded down the HTTP/3 relay helpers.
#[derive(Clone, Copy)]
pub(crate) struct ResponseTrailerGovernance<'a> {
    /// Union of `Plugin::response_trailer_policy()` exact names for this proxy
    /// and protocol, precomputed per reload.
    pub(crate) policy_names: &'a [String],
    /// Union of `Plugin::response_trailer_policy()` case-insensitive ASCII
    /// prefixes for this proxy and protocol, precomputed per reload.
    pub(crate) policy_prefixes: &'a [String],
    /// At least one plugin declared `ResponseTrailerPolicy::Unbounded`, or a
    /// plugin that declared `ResponseTrailerPolicy::RequestConditionalUnbounded`
    /// applies it to THIS request
    /// (`PluginCacheRequestView::unbounded_response_trailer_policy_applies`).
    pub(crate) unbounded: bool,
}

/// Allocation-free per-response ownership for the small, fixed set of
/// end-to-end fields written directly onto the plain streaming-HTTP/2 response
/// builder.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct GatewayOwnedResponseHeaders(u8);

#[derive(Clone, Copy, Debug)]
pub(crate) enum GatewayOwnedResponseHeader {
    Via = 1 << 0,
    AltSvc = 1 << 1,
    GatewayError = 1 << 2,
    GatewayUpstreamStatus = 1 << 3,
}

impl GatewayOwnedResponseHeaders {
    pub(crate) fn insert(&mut self, header: GatewayOwnedResponseHeader) {
        self.0 |= header as u8;
    }

    pub(crate) fn owns(self, field: &str) -> bool {
        let bit = match field {
            "via" => GatewayOwnedResponseHeader::Via as u8,
            "alt-svc" => GatewayOwnedResponseHeader::AltSvc as u8,
            X_GATEWAY_ERROR_HEADER => GatewayOwnedResponseHeader::GatewayError as u8,
            X_GATEWAY_UPSTREAM_STATUS_HEADER => {
                GatewayOwnedResponseHeader::GatewayUpstreamStatus as u8
            }
            _ => return false,
        };
        self.0 & bit != 0
    }

    /// Build the bitset from field names. Production callers use
    /// [`Self::insert`] at the point of each builder write; this name-driven
    /// form exists so external tests can reach the real name-to-variant mapping
    /// through [`crate::_test_support`] rather than restating it.
    pub(crate) fn from_names(names: &[String]) -> Self {
        let mut owned = Self::default();
        for name in names {
            let header = if name.eq_ignore_ascii_case("via") {
                Some(GatewayOwnedResponseHeader::Via)
            } else if name.eq_ignore_ascii_case("alt-svc") {
                Some(GatewayOwnedResponseHeader::AltSvc)
            } else if name.eq_ignore_ascii_case(X_GATEWAY_ERROR_HEADER) {
                Some(GatewayOwnedResponseHeader::GatewayError)
            } else if name.eq_ignore_ascii_case(X_GATEWAY_UPSTREAM_STATUS_HEADER) {
                Some(GatewayOwnedResponseHeader::GatewayUpstreamStatus)
            } else {
                None
            };
            if let Some(header) = header {
                owned.insert(header);
            }
        }
        owned
    }
}

/// The backend's response headers as a STREAMING relay saw them before its
/// response-header phases ran.
///
/// A streaming relay cannot use the buffered capture: the initial HEADERS frame
/// is on the wire long before the backend's trailer section exists, so the set
/// of trailer field names is unknown at capture time. Retaining the pre-policy
/// map instead keeps the evidence bounded by the response's own header count —
/// one clone per streaming RESPONSE, never per frame — and defers the
/// per-trailer-name comparison to the trailer boundary, where it is bounded by
/// the trailer count exactly as on the buffered path.
pub(crate) enum PrePolicyResponseHeaders {
    /// No evidence retained; the witness fails closed.
    Unproven,
    /// No response-header phase can run for this response.
    NoHeaderPolicyPhase,
    /// Pre-policy backend header map.
    Snapshot(std::collections::HashMap<String, String>),
}

impl PrePolicyResponseHeaders {
    /// Decide what evidence a streaming relay needs, and capture only that.
    ///
    /// * An `Unbounded` chain drops the whole reconcilable trailer section no
    ///   matter what the headers did, so no evidence could change the outcome
    ///   and none is retained.
    /// * A chain with no response-header phase (`header_phases_can_mutate` is
    ///   false) cannot have changed anything, so the snapshot would be a clone
    ///   compared against itself. Callers must fold their own CORE response-header
    ///   mutations into that flag, not just the plugin chain — the HTTP/3 relays
    ///   pass `true` when they will synthesize a default `content-type`, because
    ///   that field goes on the wire exactly like a plugin write.
    /// * Otherwise the snapshot is the only way to tell a policy mutation from
    ///   an untouched backend field once the trailers arrive.
    pub(crate) fn capture_for_streaming(
        response_headers: &std::collections::HashMap<String, String>,
        governance: ResponseTrailerGovernance<'_>,
        header_phases_can_mutate: bool,
    ) -> Self {
        if governance.unbounded {
            Self::Unproven
        } else if header_phases_can_mutate {
            Self::Snapshot(response_headers.clone())
        } else {
            Self::NoHeaderPolicyPhase
        }
    }

    fn witness(&self, trailers: &http::HeaderMap) -> ResponseTrailerPolicyWitness {
        match self {
            Self::Unproven => ResponseTrailerPolicyWitness::Unproven,
            Self::NoHeaderPolicyPhase => ResponseTrailerPolicyWitness::NoHeaderPolicyPhase,
            Self::Snapshot(pre_policy) => {
                ResponseTrailerPolicyWitness::capture(trailers, pre_policy)
            }
        }
    }
}

/// Owned, self-contained form of the streaming trailer-policy boundary, for
/// relays whose trailer frame is produced by a BODY that outlives the request
/// handler.
///
/// The native-HTTP/3 relays reconcile inline, so they can borrow the handler's
/// final header map and pre-policy snapshot ([`ResponseTrailerGovernance`] +
/// [`PrePolicyResponseHeaders`]). A streaming HTTP/2 response instead hands its
/// body to hyper and returns: the backend TRAILERS frame is read minutes later,
/// on a different task, long after `handle_proxy_request_inner`'s locals are
/// gone. This struct is what the body carries instead — the same three inputs,
/// owned.
///
/// Construction is once per governed streaming RESPONSE (one header-map clone
/// for `final_headers`, one for the pre-policy snapshot, one `Arc` bump each for
/// the precomputed policy names and prefixes, plus an allocation-free bitset of
/// builder fields this response actually wrote). Never per body frame: the body
/// wrapper only touches this on the single TRAILERS frame, and the
/// reconciliation itself is bounded by the trailer count exactly as on the
/// buffered path.
pub(crate) struct StreamingResponseTrailerGovernor {
    /// The response headers exactly as they went on the wire, after every
    /// response-header phase AND the gateway's own builder-only writes.
    final_headers: std::collections::HashMap<String, String>,
    /// Evidence captured before the first response-header phase ran.
    pre_policy: PrePolicyResponseHeaders,
    /// Config-time union of `Plugin::response_trailer_policy()` names, shared
    /// from the plugin cache generation (no per-request allocation).
    policy_names: std::sync::Arc<Vec<String>>,
    /// Config-time union of `Plugin::response_trailer_policy()` prefixes,
    /// shared from the plugin cache generation.
    policy_prefixes: std::sync::Arc<Vec<String>>,
    /// End-to-end gateway builder fields this response actually wrote
    /// (`via`, `alt-svc`, `x-gateway-error`, `x-gateway-upstream-status`).
    /// Owned and per-response so an exact-value pre-seeded backend header
    /// cannot hide the write from the mutation witness, and so a field the
    /// gateway did not write on this response stays ungoverned. Empty when
    /// none of those builder writes fired. Never includes hop-by-hop
    /// `connection`.
    gateway_owned_headers: GatewayOwnedResponseHeaders,
    /// Plain response trailers, or a native gRPC terminal section whose three
    /// reserved status fields survive governance. Fixed at construction from the
    /// dispatch the handler already chose — never from a trailer name.
    section: TrailerSectionKind,
    /// Request-resolved unbounded arm: an unconditional declaration or at
    /// least one request-conditional contributor that applies to this response.
    unbounded: bool,
}

impl StreamingResponseTrailerGovernor {
    pub(crate) fn new(
        final_headers: std::collections::HashMap<String, String>,
        pre_policy: PrePolicyResponseHeaders,
        policy_names: std::sync::Arc<Vec<String>>,
        policy_prefixes: std::sync::Arc<Vec<String>>,
        gateway_owned_headers: GatewayOwnedResponseHeaders,
        section: TrailerSectionKind,
        unbounded: bool,
    ) -> Self {
        Self {
            final_headers,
            pre_policy,
            policy_names,
            policy_prefixes,
            gateway_owned_headers,
            section,
            unbounded,
        }
    }

    /// Reconcile one backend trailer block against the retained boundary and
    /// report how many fields were dropped. Call AFTER hop-by-hop stripping so
    /// removed-field telemetry counts only policy-governed drops.
    pub(crate) fn reconcile(&self, trailers: &mut http::HeaderMap) -> usize {
        reconcile_streaming_backend_trailers(
            trailers,
            &self.final_headers,
            &self.pre_policy,
            ResponseTrailerGovernance {
                policy_names: self.policy_names.as_slice(),
                policy_prefixes: self.policy_prefixes.as_slice(),
                unbounded: self.unbounded,
            },
            self.gateway_owned_headers,
            self.section,
        )
    }
}

/// Streaming-relay entry point for
/// [`reconcile_backend_trailers_with_response_policy`].
///
/// Builds the per-trailer witness from the retained pre-policy snapshot and
/// applies the same governance rules the buffered path applies. Call it after
/// every response-header mutation for the path and immediately before
/// `send_trailers`.
///
/// `gateway_owned_headers` is the plain streaming-HTTP/2 builder-ownership bitset
/// (empty on the native-H3 relays, which fold gateway writes into the shared
/// header map before reconciling).
///
/// `section` selects reserved-field handling structurally — see
/// [`TrailerSectionKind`].
pub(crate) fn reconcile_streaming_backend_trailers(
    trailers: &mut http::HeaderMap,
    response_headers: &std::collections::HashMap<String, String>,
    pre_policy: &PrePolicyResponseHeaders,
    governance: ResponseTrailerGovernance<'_>,
    gateway_owned_headers: GatewayOwnedResponseHeaders,
    section: TrailerSectionKind,
) -> usize {
    let witness = pre_policy.witness(trailers);
    reconcile_backend_trailers_with_response_policy(
        trailers,
        response_headers,
        &witness,
        governance.policy_names,
        governance.policy_prefixes,
        gateway_owned_headers,
        section,
        governance.unbounded,
    )
}

/// Drop backend trailer fields that would re-open the response-header policy a
/// protocol path already applied, and report how many were dropped.
///
/// `after_proxy` and every later response-header phase see only the INITIAL
/// header map. A backend trailer carrying a governed field name arrives after
/// that boundary, so without this reconciliation it reintroduces exactly what
/// the policy removed — or contradicts what the policy set — on the wire. The
/// paths that cross it are the buffered native-HTTP/3 send path, the plain
/// native/refined HTTP/3 STREAMING relays, the plain direct-HTTP/2 streaming
/// relay, the reqwest streaming relay and the buffered H1/H2 response builder
/// (issue #5760, both through the same owned governor), and — via
/// [`TrailerSectionKind::NativeGrpcTerminal`] — every native
/// STREAMING gRPC relay (the direct-H2 gRPC pool path, the mesh-mTLS
/// `StreamingH2` relay, the H3-to-H2 cross-protocol gRPC bridge, and
/// `dispatch_grpc_native_h3`). The streaming families reach this function
/// through [`reconcile_streaming_backend_trailers`] — the H3 relays inline, the
/// H2 relays through the owned [`StreamingResponseTrailerGovernor`] their
/// response body carries.
///
/// Independent signals decide "governed", because none alone is sufficient:
///
/// * `policy_names` — the config-time union of `Plugin::response_trailer_policy()`
///   exact-name declarations. This is the only signal that can catch a policy
///   REMOVAL which was a NO-OP on the initial header map because the backend
///   sent the field only as a trailer, and an idempotent plugin write the
///   mutation witness cannot see.
/// * `policy_prefixes` — the config-time union of open-ended ASCII prefixes
///   (CORS `access-control-`). Catches trailer-only extension names a finite
///   write list never enumerates.
/// * `gateway_owned_headers` — per-response end-to-end fields the plain streaming
///   HTTP/2 builder actually wrote. Same idempotent-write shape as a plugin
///   declaration: folding the value into `final_headers` alone misses an
///   exact-value pre-seed.
/// * `witness` — the observed per-request mutation. This catches every realized
///   header change, including plugins that declare nothing (custom plugins, and
///   transforms published at request time).
///
/// `unbounded_policy` is the fail-closed arm for a chain containing a plugin
/// whose governed field set is not enumerable at config time: every field is
/// treated as governed.
///
/// The ONLY exemption is `section` — see [`TrailerSectionKind`]. On a
/// [`TrailerSectionKind::PlainResponse`] section there is no field-name
/// exemption of any kind, `grpc-*` names included: exempting a name there would
/// hand any backend a one-word bypass of the response-header policy. On a
/// [`TrailerSectionKind::NativeGrpcTerminal`] section — reachable only because
/// the gateway itself dispatched native gRPC — the three reserved terminal
/// fields survive so generic rules cannot corrupt protocol status, and
/// everything else in that section stays fully governed.
///
/// Removal is loop-until-absent so a trailer name repeated across several field
/// lines cannot leave a surviving duplicate behind.
#[allow(clippy::too_many_arguments)]
pub(crate) fn reconcile_backend_trailers_with_response_policy(
    trailers: &mut http::HeaderMap,
    response_headers: &std::collections::HashMap<String, String>,
    witness: &ResponseTrailerPolicyWitness,
    policy_names: &[String],
    policy_prefixes: &[String],
    gateway_owned_headers: GatewayOwnedResponseHeaders,
    section: TrailerSectionKind,
    unbounded_policy: bool,
) -> usize {
    let mut to_remove: Vec<http::HeaderName> = Vec::new();
    for name in trailers.keys() {
        let field = name.as_str();
        if section.field_is_reserved(field) {
            // Protocol-required native gRPC terminal status. Never governed:
            // dropping it would ship a truncated RPC with no outcome, and
            // rewriting it would report an outcome the backend never produced.
            continue;
        }
        let explicitly_named = policy_names
            .iter()
            .any(|policy| policy.eq_ignore_ascii_case(field));
        let prefix_owned = policy_prefixes.iter().any(|prefix| {
            field.len() >= prefix.len()
                && field.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
        });
        let gateway_owned = gateway_owned_headers.owns(field);
        let governed = explicitly_named
            || prefix_owned
            || gateway_owned
            || unbounded_policy
            || witness.was_mutated(name, response_headers);
        if governed {
            to_remove.push(name.clone());
        }
    }
    for name in &to_remove {
        while trailers.remove(name).is_some() {}
    }
    to_remove.len()
}

/// Strip response-direction hop-by-hop names from a plugin header map.
///
/// Used as the hop-by-hop half of the final client-wire boundary after
/// `after_proxy` hooks (which may reintroduce connection-specific fields such
/// as `Connection: keep-alive`) and before every H1/H2/H3 response builder.
/// Gateway-owned connection options (`Connection: close` during drain, WebSocket
/// `Upgrade`/`Connection`) are applied only after this strip returns.
/// Prefer [`sanitize_client_response_headers_for_wire`] when body framing is known.
pub fn strip_client_response_hop_by_hop_headers(
    headers: &mut std::collections::HashMap<String, String>,
) {
    // Snapshot Connection-nominated names before removing Connection itself.
    // Plugins can synthesize mixed-case keys, so both the static and dynamic
    // comparisons are case-insensitive at this final wire boundary.
    let connection_listed = parse_connection_listed_from_str_map(headers);
    headers.retain(|name, _| {
        !is_client_response_hop_by_hop_header(name)
            && !connection_listed
                .iter()
                .any(|listed| name.eq_ignore_ascii_case(listed))
    });
}

/// Authoritative final protocol-aware response-header sanitizer.
///
/// Runs after every mutable response hook and before every H1/H2/H3 builder:
/// strips hop-by-hop / Connection-listed fields, then derives or repairs
/// `Content-Length` from [`ClientResponseFraming`]. Does not touch trailer
/// frames (gRPC metadata); only the `Trailer` *header* is removed with the
/// hop-by-hop set.
pub fn sanitize_client_response_headers_for_wire(
    headers: &mut std::collections::HashMap<String, String>,
    framing: ClientResponseFraming,
) {
    strip_client_response_hop_by_hop_headers(headers);
    match framing {
        ClientResponseFraming::ExactBody { status, len } => {
            if status_forbids_response_body(status) {
                remove_content_length_header(headers);
            } else {
                set_content_length_header(headers, len);
            }
        }
        ClientResponseFraming::Head { status } => {
            if status_forbids_response_body(status) {
                remove_content_length_header(headers);
            } else {
                // HEAD: the wire body is empty by protocol, so a valid value is
                // a representation length that cannot desync framing. Preserve
                // one, canonicalizing the key/value and removing duplicate case
                // variants before HeaderMap construction.
                canonicalize_preserved_content_length(headers);
            }
        }
        // Ordinary streaming and trailers-only gRPC: nothing here can verify a
        // length against the bytes still to be written, so every case variant
        // goes — including a syntactically valid lowercase value a response hook
        // authored. See `ClientResponseFraming::Streaming`.
        ClientResponseFraming::Streaming | ClientResponseFraming::TrailersOnly => {
            remove_content_length_header(headers)
        }
    }
}

/// Sanitize then apply headers onto a response builder.
pub fn apply_sanitized_response_headers(
    builder: http::response::Builder,
    headers: &mut std::collections::HashMap<String, String>,
    framing: ClientResponseFraming,
) -> http::response::Builder {
    sanitize_client_response_headers_for_wire(headers, framing);
    apply_response_headers(builder, headers)
}

/// Whether a backend `http::HeaderMap` can bypass the `HashMap<String, String>`
/// round-trip on the streaming response-header passthrough path with 1:1 wire
/// parity: every header name occurs once (or is `set-cookie`) and every value
/// is visible ASCII/HTAB that `header_value_from_text` accepts unchanged.
#[inline]
pub(crate) fn response_headers_passthrough_eligible(headers: &http::HeaderMap) -> bool {
    if headers.contains_key(http::header::CONNECTION) {
        // Any Connection nomination beyond `keep-alive` / `close` can strip
        // fields (`content-length`, `content-type`, custom headers) during
        // collection before the rest of the response pipeline inspects them;
        // materialize so header lookups stay 1:1 with the standard path.
        for value in headers.get_all(http::header::CONNECTION) {
            let Ok(text) = value.to_str() else {
                return false;
            };
            for token in text.split(',') {
                let trimmed = token.trim();
                if !trimmed.is_empty()
                    && !trimmed.eq_ignore_ascii_case("keep-alive")
                    && !trimmed.eq_ignore_ascii_case("close")
                {
                    return false;
                }
            }
        }
    }
    let unique_or_set_cookie = headers.len() == headers.keys_len()
        || headers.keys().all(|name| {
            name == http::header::SET_COOKIE || headers.get_all(name).iter().nth(1).is_none()
        });
    unique_or_set_cookie
        && headers.values().all(|value| {
            value
                .as_bytes()
                .iter()
                .all(|&b| b == b'\t' || (0x20..0x7f).contains(&b))
        })
}

/// In-place `http::HeaderMap` counterpart to
/// `strip_gateway_owned_diagnostic_response_headers` +
/// `sanitize_client_response_headers_for_wire` for the streaming
/// response-header passthrough path.
///
/// `http::HeaderMap` already normalizes header names to lowercase ASCII, so
/// removing each closed-set name is O(1) with zero heap allocations on the
/// common path.
pub(crate) fn sanitize_client_response_header_map_for_wire(
    headers: &mut http::HeaderMap,
    framing: ClientResponseFraming,
) {
    if headers.contains_key(http::header::CONNECTION) {
        let listed = parse_connection_listed_headers(headers);
        for name in listed {
            headers.remove(name);
        }
    }
    const STATIC_STRIP_NAMES: [http::HeaderName; 11] = [
        http::header::CONNECTION,
        http::HeaderName::from_static("keep-alive"),
        http::header::PROXY_AUTHENTICATE,
        http::HeaderName::from_static("proxy-connection"),
        http::header::TE,
        http::header::TRAILER,
        http::header::TRANSFER_ENCODING,
        http::header::UPGRADE,
        http::HeaderName::from_static("x-gateway-error"),
        http::HeaderName::from_static("x-gateway-upstream-status"),
        http::HeaderName::from_static("x-ferrum-diagnostic-ref"),
    ];
    for name in &STATIC_STRIP_NAMES {
        headers.remove(name);
    }
    if headers
        .keys()
        .any(|name| is_internal_response_control_header(name.as_str()))
    {
        let internal: Vec<http::HeaderName> = headers
            .keys()
            .filter(|name| is_internal_response_control_header(name.as_str()))
            .cloned()
            .collect();
        for name in internal {
            headers.remove(name);
        }
    }
    match framing {
        ClientResponseFraming::ExactBody { status, len } => {
            if status_forbids_response_body(status) {
                headers.remove(http::header::CONTENT_LENGTH);
            } else if let Ok(val) =
                crate::util::http_headers::header_value_from_text(&len.to_string())
            {
                headers.insert(http::header::CONTENT_LENGTH, val);
            }
        }
        ClientResponseFraming::Head { status } => {
            if status_forbids_response_body(status) {
                headers.remove(http::header::CONTENT_LENGTH);
            }
        }
        ClientResponseFraming::Streaming | ClientResponseFraming::TrailersOnly => {
            headers.remove(http::header::CONTENT_LENGTH);
        }
    }
}

/// Append a cookie to the proxy's newline-separated multi-value representation.
/// [`apply_response_headers`] emits each line as a distinct `Set-Cookie` field.
pub fn append_set_cookie_header(
    headers: &mut std::collections::HashMap<String, String>,
    cookie: String,
) {
    if let Some(existing) = headers.get_mut("set-cookie") {
        if !existing.is_empty() {
            existing.push('\n');
        }
        existing.push_str(&cookie);
    } else {
        headers.insert("set-cookie".to_string(), cookie);
    }
}

/// Apply a response-header map onto a response builder, emitting each
/// newline-separated `set-cookie` value as its own header line.
///
/// `Set-Cookie` must not be folded into one value (RFC 6265), so the proxy keeps
/// multiple cookies newline-joined in the response-header map (see
/// `collect_response_headers_generic` and the sticky-session / OIDC
/// rolling-session appends). `header_value_from_text` rejects the embedded
/// newline, so a joined value would otherwise drop the entire `set-cookie`
/// header. Every protocol response builder (H1, H2/gRPC, H3) routes through this
/// so they split cookies identically.
pub fn apply_response_headers(
    mut builder: http::response::Builder,
    headers: &std::collections::HashMap<String, String>,
) -> http::response::Builder {
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("set-cookie") {
            for cookie_val in v.split('\n') {
                if let Ok(val) = crate::util::http_headers::header_value_from_text(cookie_val) {
                    builder = builder.header(http::header::SET_COOKIE, val);
                }
            }
        } else if let (Ok(name), Ok(val)) = (
            http::HeaderName::from_bytes(k.as_bytes()),
            crate::util::http_headers::header_value_from_text(v),
        ) {
            builder = builder.header(name, val);
        }
    }
    builder
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_strip_covers_rfc_9110_hop_by_hop_request_set() {
        for name in [
            "connection",
            "keep-alive",
            "proxy-authorization",
            "proxy-connection",
            "te",
            "trailer",
            "transfer-encoding",
            "upgrade",
        ] {
            assert!(
                is_backend_request_strip_header(name),
                "RFC 9110 §7.6.1 request hop-by-hop header `{}` must be stripped",
                name
            );
        }
    }

    #[test]
    fn request_strip_covers_transport_managed_and_internal_markers() {
        assert!(is_backend_request_strip_header("content-length"));
        assert!(is_backend_request_strip_header(
            "x-ferrum-original-content-encoding"
        ));
        assert!(is_backend_request_strip_header("x-grpc-web-mode"));
    }

    #[test]
    fn backend_request_strip_inventory_is_single_source() {
        // The const and predicate are expanded from one macro inventory; this
        // only pins the documented closed-set size so accidental inventory
        // edits remain visible in review. Secondary builders call the
        // predicates directly and do not re-list these names.
        assert_eq!(BACKEND_REQUEST_STRIP_HEADER_NAMES.len(), 12);
        assert_eq!(PROXY_GENERATED_FORWARDING_HEADER_NAMES.len(), 3);
    }

    #[test]
    fn request_strip_does_not_strip_proxy_authenticate() {
        // proxy-authenticate is response-only per RFC 9110 §7.6.1; on the
        // request path it is a custom header and must pass through.
        assert!(!is_backend_request_strip_header("proxy-authenticate"));
    }

    #[test]
    fn request_strip_passes_normal_headers() {
        for name in [
            "host",
            "accept",
            "user-agent",
            "x-forwarded-for",
            "authorization",
            "cookie",
            "content-type",
        ] {
            assert!(
                !is_backend_request_strip_header(name),
                "non-hop-by-hop header `{}` must pass through",
                name
            );
        }
    }

    #[test]
    fn proxy_generated_forwarding_header_filter_covers_x_forwarded_family() {
        assert!(is_proxy_generated_forwarding_header("x-forwarded-for"));
        assert!(is_proxy_generated_forwarding_header("x-forwarded-proto"));
        assert!(is_proxy_generated_forwarding_header("x-forwarded-host"));
        assert!(!is_proxy_generated_forwarding_header("forwarded"));
        assert!(!is_proxy_generated_forwarding_header("via"));
    }

    #[test]
    fn proxy_owned_forwarding_header_fail_closes_forwarded_when_regenerating() {
        // Fail-closed ownership: when Ferrum regenerates Forwarded, the client
        // value must be stripped on every transport before the gateway element
        // is written. When regeneration is off, client Forwarded may pass.
        assert!(is_proxy_owned_forwarding_header("forwarded", true));
        assert!(is_proxy_owned_forwarding_header("Forwarded", true));
        assert!(is_proxy_owned_forwarding_header("FORWARDED", true));
        assert!(!is_proxy_owned_forwarding_header("forwarded", false));
        assert!(!is_proxy_owned_forwarding_header("Forwarded", false));
        assert!(is_proxy_owned_forwarding_header("x-forwarded-for", false));
        assert!(is_proxy_owned_forwarding_header("x-forwarded-for", true));
        // Always-owned XFF family must also strip mixed-case plugin keys —
        // reqwest appends, so a bypassed `X-Forwarded-For` precedes Ferrum's.
        for name in [
            "X-Forwarded-For",
            "X-FORWARDED-FOR",
            "X-Forwarded-Proto",
            "X-Forwarded-Host",
        ] {
            assert!(
                is_proxy_owned_forwarding_header(name, false),
                "{name} must be owned regardless of regeneration flag"
            );
            assert!(is_proxy_owned_forwarding_header(name, true));
        }
        assert!(!is_proxy_owned_forwarding_header("via", true));
        assert!(!is_proxy_owned_forwarding_header("authorization", true));
        assert!(!is_proxy_owned_forwarding_header("X-Forwarded", true));
    }

    #[test]
    fn backend_request_trailer_boundary_strips_late_identity_and_credentials() {
        for name in [
            "x-forwarded-for",
            "x-forwarded-proto",
            "x-forwarded-host",
            "x-forwarded-port",
            "x-forwarded-prefix",
            "x-forwarded-client-cert",
            "X_Forwarded_Port",
            "forwarded",
            "x-real-ip",
            "via",
            "early-data",
            "authorization",
            "cookie",
            "x-api-key",
            "x-consumer-username",
            "x-consumer-custom-id",
            "x-geo-country",
            "x-ferrum-internal",
            "x-path-param-account",
            "grpc-timeout",
            "content-type",
            "connection",
        ] {
            assert!(
                is_forbidden_backend_request_trailer_name(name),
                "late request trailer `{name}` must not cross the backend boundary"
            );
        }
        for name in ["x-request-checksum", "x-forwarded", "x-forward-hint"] {
            assert!(
                !is_forbidden_backend_request_trailer_name(name),
                "application trailer `{name}` must still reach the backend"
            );
        }
    }

    #[test]
    fn sanitize_backend_request_trailers_strips_reserved_assertions_and_keeps_app_metadata() {
        let mut trailers = http::HeaderMap::new();
        trailers.append(
            "x-request-checksum",
            http::HeaderValue::from_static("sha256:first"),
        );
        trailers.append(
            "x-request-checksum",
            http::HeaderValue::from_static("sha256:second"),
        );
        trailers.append(
            "x-geo-country",
            http::HeaderValue::from_static("attacker-first"),
        );
        trailers.append(
            "x-geo-country",
            http::HeaderValue::from_static("attacker-second"),
        );
        trailers.insert(
            "x-consumer-username",
            http::HeaderValue::from_static("forged"),
        );
        trailers.insert(
            "authorization",
            http::HeaderValue::from_static("Bearer forged"),
        );
        trailers.insert("via", http::HeaderValue::from_static("attacker-proxy"));
        trailers.insert("early-data", http::HeaderValue::from_static("1"));
        trailers.insert("connection", http::HeaderValue::from_static("close"));
        trailers.insert(
            "x-path-param-account",
            http::HeaderValue::from_static("acct-1"),
        );
        // Malformed values must still be evaluated by name and stripped; a
        // non-UTF8 reserved assertion cannot bypass the late trust boundary.
        trailers.append(
            "x-geo-country",
            http::HeaderValue::from_bytes(&[0xff, 0xfe]).expect("raw header value"),
        );

        sanitize_backend_request_trailers(&mut trailers);

        let checksums: Vec<_> = trailers
            .get_all("x-request-checksum")
            .iter()
            .map(|value| value.to_str().unwrap())
            .collect();
        assert_eq!(checksums, ["sha256:first", "sha256:second"]);
        assert!(!trailers.contains_key("x-geo-country"));
        assert!(!trailers.contains_key("x-consumer-username"));
        assert!(!trailers.contains_key("authorization"));
        assert!(!trailers.contains_key("via"));
        assert!(!trailers.contains_key("early-data"));
        assert!(!trailers.contains_key("connection"));
        assert!(!trailers.contains_key("x-path-param-account"));
        assert_eq!(trailers.len(), 2);
    }

    #[test]
    fn response_strip_covers_rfc_9110_hop_by_hop_response_set() {
        for name in [
            "connection",
            "keep-alive",
            "proxy-authenticate",
            "proxy-connection",
            "te",
            "trailer",
            "transfer-encoding",
            "upgrade",
        ] {
            assert!(
                is_backend_response_strip_header(name),
                "RFC 9110 §7.6.1 response hop-by-hop header `{}` must be stripped",
                name
            );
        }
    }

    #[test]
    fn response_strip_rejects_backend_forged_grpc_web_bridge_fields() {
        for name in [
            crate::plugins::grpc_web::HEADER_GRPC_WEB_TRAILER_NAMES,
            crate::plugins::grpc_web::HEADER_GRPC_WEB_SHADOWED_TRAILERS,
            "X-Ferrum-Grpc-Web-Trailer-Names",
            "X-Ferrum-Grpc-Web-Shadowed-Trailers",
        ] {
            assert!(
                is_backend_response_strip_header(name),
                "Ferrum-owned response control field `{name}` must be stripped"
            );
        }
    }

    #[test]
    fn response_strip_does_not_strip_proxy_authorization() {
        // proxy-authorization is request-only; on responses it would be a
        // custom header and must pass through.
        assert!(!is_backend_response_strip_header("proxy-authorization"));
    }

    #[test]
    fn response_strip_does_not_strip_content_length() {
        // Responses preserve content-length so the downstream client can
        // frame the body. Only the request side strips it (transport
        // recomputes there).
        assert!(!is_backend_response_strip_header("content-length"));
    }

    #[test]
    fn response_strip_passes_normal_headers() {
        for name in [
            "content-type",
            "content-length",
            "set-cookie",
            "cache-control",
            "etag",
            "location",
        ] {
            assert!(
                !is_backend_response_strip_header(name),
                "non-hop-by-hop response header `{}` must pass through",
                name
            );
        }
    }

    #[test]
    fn grpc_request_strip_synthesises_te_trailers_when_client_omitted_it() {
        // Some clients / earlier proxies drop `te` despite gRPC requiring
        // `te: trailers`. The gRPC-specific strip must always end with the
        // header set so the backend's strict check passes.
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/grpc"),
        );
        strip_backend_request_headers_for_grpc(&mut headers);
        assert_eq!(
            headers.get(http::header::TE),
            Some(&http::HeaderValue::from_static("trailers")),
            "gRPC strip must synthesise te: trailers even when missing",
        );
    }

    #[test]
    fn grpc_request_strip_replaces_invalid_te_with_trailers() {
        // A client sending `te: gzip` (invalid in HTTP/2 per RFC 9113
        // §8.2.2) would normally reach the backend if we only stripped
        // `connection` and `transfer-encoding` (the pre-PR-511 behaviour).
        // After this PR, the canonical strip removes any `te` value, then
        // the gRPC helper re-inserts the spec-compliant `trailers`.
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::TE, http::HeaderValue::from_static("gzip"));
        strip_backend_request_headers_for_grpc(&mut headers);
        assert_eq!(
            headers.get(http::header::TE),
            Some(&http::HeaderValue::from_static("trailers")),
            "gRPC strip must overwrite a non-`trailers` TE value",
        );
    }

    #[test]
    fn grpc_request_strip_preserves_te_trailers_for_valid_clients() {
        // The valid-client case: an H2 gRPC client sent `te: trailers`.
        // After strip + synthesise, the same value remains. This is the
        // pre-PR-511 effective behaviour, now restored.
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::TE, http::HeaderValue::from_static("trailers"));
        strip_backend_request_headers_for_grpc(&mut headers);
        assert_eq!(
            headers.get(http::header::TE),
            Some(&http::HeaderValue::from_static("trailers")),
            "gRPC strip must preserve te: trailers from valid clients",
        );
    }

    #[test]
    fn grpc_merge_then_strip_blocks_hop_by_hop_from_plugin_headers() {
        // Regression: previously the gRPC paths stripped `parts.headers`
        // and THEN merged `proxy_headers` on top, letting any
        // client-supplied (or plugin-set) hop-by-hop header survive the
        // strip. `proxy_headers` is the full materialised request map
        // (`ctx.headers`) — not just plugin deltas — so a client that
        // sent `proxy-authorization: Bearer leak` would have it forwarded
        // to the gRPC backend. The helper must merge first and strip
        // second, applying the predicate to the union.
        let mut headers = http::HeaderMap::new();
        // Original request headers (e.g. from `parts.headers`) — these
        // would have been stripped under the old order. Include a
        // benign header to confirm normal headers pass through.
        headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/grpc"),
        );

        // Materialised request headers (what `proxy_headers` carries
        // through the dispatch pipeline). Includes a hop-by-hop set the
        // client supplied — the bug was these survived the strip.
        let mut proxy_headers = std::collections::HashMap::new();
        proxy_headers.insert("content-type".to_string(), "application/grpc".to_string());
        proxy_headers.insert("proxy-authorization".to_string(), "Bearer leak".to_string());
        proxy_headers.insert("proxy-connection".to_string(), "close".to_string());
        proxy_headers.insert("connection".to_string(), "keep-alive".to_string());
        proxy_headers.insert("transfer-encoding".to_string(), "chunked".to_string());
        proxy_headers.insert("content-length".to_string(), "999".to_string());
        proxy_headers.insert("te".to_string(), "gzip".to_string()); // bogus client TE
        proxy_headers.insert("authorization".to_string(), "Bearer keep".to_string());

        merge_proxy_headers_and_strip_for_grpc(&mut headers, &proxy_headers);

        // Hop-by-hop and transport-managed headers must be gone even
        // though they came in via proxy_headers.
        assert!(
            headers.get("proxy-authorization").is_none(),
            "proxy-authorization from proxy_headers must be stripped post-merge"
        );
        assert!(headers.get("proxy-connection").is_none());
        assert!(headers.get(http::header::CONNECTION).is_none());
        assert!(headers.get(http::header::TRANSFER_ENCODING).is_none());
        assert!(headers.get(http::header::CONTENT_LENGTH).is_none());

        // `te` was set to a bogus value by the client; strip removes it,
        // gRPC synthesise restores `trailers`.
        assert_eq!(
            headers.get(http::header::TE),
            Some(&http::HeaderValue::from_static("trailers")),
            "gRPC strip must overwrite the proxy_headers TE value with `trailers`"
        );

        // Non-hop-by-hop headers from proxy_headers are forwarded.
        assert_eq!(
            headers.get(http::header::AUTHORIZATION),
            Some(&http::HeaderValue::from_static("Bearer keep"))
        );
        assert_eq!(
            headers.get(http::header::CONTENT_TYPE),
            Some(&http::HeaderValue::from_static("application/grpc"))
        );
    }

    #[test]
    fn grpc_merge_then_strip_synthesises_te_when_no_one_sent_it() {
        // Neither the original headers nor proxy_headers carry `te`;
        // the helper must still synthesise `te: trailers` after the
        // merge+strip dance.
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/grpc"),
        );
        let proxy_headers = std::collections::HashMap::from([(
            "content-type".to_string(),
            "application/grpc".to_string(),
        )]);

        merge_proxy_headers_and_strip_for_grpc(&mut headers, &proxy_headers);

        assert_eq!(
            headers.get(http::header::TE),
            Some(&http::HeaderValue::from_static("trailers"))
        );
    }

    #[test]
    fn grpc_merge_drops_client_consumer_identity_when_no_principal() {
        // Security regression (consumer-identity spoofing): the native gRPC
        // path uses the RAW inbound HeaderMap as its merge base. A client can
        // forge `x-consumer-username` / `x-consumer-custom-id`; when no
        // principal is resolved, `proxy_headers` carries no such key, so
        // without a pre-merge strip the forged value would reach the gRPC
        // backend verbatim and be treated as a gateway-asserted principal.
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/grpc"),
        );
        headers.insert(
            http::HeaderName::from_static("x-consumer-username"),
            http::HeaderValue::from_static("admin"),
        );
        headers.insert(
            http::HeaderName::from_static("x-consumer-custom-id"),
            http::HeaderValue::from_static("0001"),
        );

        // No principal resolved -> proxy_headers has no identity keys.
        let proxy_headers: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();

        merge_proxy_headers_and_strip_for_grpc(&mut headers, &proxy_headers);

        assert!(
            headers.get("x-consumer-username").is_none(),
            "client-supplied x-consumer-username must not reach the gRPC backend"
        );
        assert!(
            headers.get("x-consumer-custom-id").is_none(),
            "client-supplied x-consumer-custom-id must not reach the gRPC backend"
        );
    }

    #[test]
    fn grpc_merge_replaces_client_consumer_identity_with_gateway_value() {
        // When a principal IS resolved, the gateway-asserted identity is
        // carried in `proxy_headers` and must layer on top of (replace) any
        // client-supplied value — never the forged one.
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::HeaderName::from_static("x-consumer-username"),
            http::HeaderValue::from_static("spoofed"),
        );
        headers.insert(
            http::HeaderName::from_static("x-consumer-custom-id"),
            http::HeaderValue::from_static("spoofed-id"),
        );

        let mut proxy_headers = std::collections::HashMap::new();
        proxy_headers.insert("x-consumer-username".to_string(), "real-user".to_string());
        proxy_headers.insert("x-consumer-custom-id".to_string(), "real-id".to_string());

        merge_proxy_headers_and_strip_for_grpc(&mut headers, &proxy_headers);

        assert_eq!(
            headers.get("x-consumer-username"),
            Some(&http::HeaderValue::from_static("real-user")),
            "gateway-asserted identity must replace the client value"
        );
        assert_eq!(
            headers.get("x-consumer-custom-id"),
            Some(&http::HeaderValue::from_static("real-id"))
        );
    }

    #[test]
    fn repeated_preserving_merge_honors_plugin_removal_and_replacement() {
        let mut headers = http::HeaderMap::new();
        headers.append("x-remove", http::HeaderValue::from_static("one"));
        headers.append("x-remove", http::HeaderValue::from_static("two"));
        headers.append("x-keep", http::HeaderValue::from_static("alpha"));
        headers.append("x-keep", http::HeaderValue::from_static("beta"));
        headers.append("x-rewrite", http::HeaderValue::from_static("old-one"));
        headers.append("x-rewrite", http::HeaderValue::from_static("old-two"));
        headers.append("x-invalid", http::HeaderValue::from_static("client-one"));
        headers.append("x-invalid", http::HeaderValue::from_static("client-two"));
        let proxy_headers = std::collections::HashMap::from([
            ("x-keep".to_string(), "alpha, beta".to_string()),
            ("x-rewrite".to_string(), "plugin-value".to_string()),
            ("x-invalid".to_string(), "plugin\ninvalid".to_string()),
        ]);

        merge_proxy_headers_preserving_repeated(&mut headers, &proxy_headers);

        assert!(headers.get("x-remove").is_none());
        assert_eq!(
            headers
                .get_all("x-keep")
                .iter()
                .map(|value| value.as_bytes())
                .collect::<Vec<_>>(),
            vec![b"alpha".as_slice(), b"beta".as_slice()]
        );
        assert_eq!(
            headers
                .get_all("x-rewrite")
                .iter()
                .map(|value| value.as_bytes())
                .collect::<Vec<_>>(),
            vec![b"plugin-value".as_slice()],
            "a plugin rewrite must replace the pristine repeated field set"
        );
        assert!(
            headers.get("x-invalid").is_none(),
            "an invalid plugin rewrite must drop the pristine client field set"
        );
    }

    // -----------------------------------------------------------------
    // RFC 9110 §7.6.1 Connection-listed hop-by-hop strip — request and
    // response directions. The Connection header lets either party name
    // ADDITIONAL hop-by-hop headers; the proxy must remove every one of
    // them before forwarding.
    // -----------------------------------------------------------------

    #[test]
    fn connection_listed_strip_removes_single_named_header() {
        // `Connection: x-foo` — the simplest case. `x-foo` must be
        // stripped from the request; the static allowlist alone would not
        // know to remove it.
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::CONNECTION,
            http::HeaderValue::from_static("x-foo"),
        );
        headers.insert("x-foo", http::HeaderValue::from_static("secret"));
        headers.insert("x-keep", http::HeaderValue::from_static("ok"));

        strip_backend_request_headers(&mut headers);

        assert!(
            headers.get("x-foo").is_none(),
            "Connection-listed header `x-foo` must be stripped per RFC 9110 §7.6.1"
        );
        assert_eq!(
            headers.get("x-keep"),
            Some(&http::HeaderValue::from_static("ok")),
            "non-listed headers must pass through"
        );
        // `connection` itself is removed by the canonical static strip.
        assert!(headers.get(http::header::CONNECTION).is_none());
    }

    #[test]
    fn connection_listed_strip_removes_multiple_named_headers() {
        // `Connection: x-foo, x-bar` — comma-separated list semantics.
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::CONNECTION,
            http::HeaderValue::from_static("x-foo, x-bar"),
        );
        headers.insert("x-foo", http::HeaderValue::from_static("secret-a"));
        headers.insert("x-bar", http::HeaderValue::from_static("secret-b"));
        headers.insert("x-keep", http::HeaderValue::from_static("ok"));

        strip_backend_request_headers(&mut headers);

        assert!(headers.get("x-foo").is_none());
        assert!(headers.get("x-bar").is_none());
        assert_eq!(
            headers.get("x-keep"),
            Some(&http::HeaderValue::from_static("ok"))
        );
    }

    #[test]
    fn connection_listed_strip_is_case_insensitive() {
        // `Connection: X-Foo, KEEP-ALIVE` — mixed case must still strip.
        // HeaderName normalises ASCII case on construction so the
        // comparison is naturally case-insensitive.
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::CONNECTION,
            http::HeaderValue::from_static("X-Foo, KEEP-ALIVE"),
        );
        headers.insert("x-foo", http::HeaderValue::from_static("secret"));
        headers.insert("keep-alive", http::HeaderValue::from_static("timeout=30"));

        strip_backend_request_headers(&mut headers);

        assert!(
            headers.get("x-foo").is_none(),
            "case-insensitive Connection-listed strip must remove `x-foo`"
        );
        // `keep-alive` is doubly stripped (canonical + Connection-listed);
        // either path removes it.
        assert!(headers.get("keep-alive").is_none());
    }

    #[test]
    fn connection_listed_strip_handles_garbage_tokens_without_panic() {
        // Malformed list elements (empty, whitespace-only, illegal name
        // characters) must not panic. Parseable elements are still stripped.
        // `HeaderValue::from_static` rejects raw control bytes, so we use
        // visible-ASCII garbage tokens that `HeaderName::from_bytes` will
        // refuse: `:` is not a valid token char per RFC 9110 §5.6.2, and
        // a leading `\r\n` would be illegal — we exercise the simpler
        // "syntactically invalid" path here.
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::CONNECTION,
            // Leading/trailing comma + whitespace + a token containing
            // colon (forbidden in header names).
            http::HeaderValue::from_static(", , x-foo, bad:token, x-bar,"),
        );
        headers.insert("x-foo", http::HeaderValue::from_static("a"));
        headers.insert("x-bar", http::HeaderValue::from_static("b"));
        headers.insert("x-keep", http::HeaderValue::from_static("c"));

        strip_backend_request_headers(&mut headers);

        // Parseable tokens are stripped.
        assert!(headers.get("x-foo").is_none());
        assert!(headers.get("x-bar").is_none());
        // Unrelated header survives.
        assert_eq!(
            headers.get("x-keep"),
            Some(&http::HeaderValue::from_static("c"))
        );
    }

    #[test]
    fn connection_listed_strip_handles_empty_value() {
        // `Connection:` with an empty value is a no-op — nothing to
        // strip beyond the canonical predicate.
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::CONNECTION, http::HeaderValue::from_static(""));
        headers.insert("x-keep", http::HeaderValue::from_static("ok"));

        strip_backend_request_headers(&mut headers);

        // `connection` is removed by the canonical strip; `x-keep` stays.
        assert!(headers.get(http::header::CONNECTION).is_none());
        assert_eq!(
            headers.get("x-keep"),
            Some(&http::HeaderValue::from_static("ok"))
        );
    }

    #[test]
    fn connection_listed_strip_walks_multiple_connection_headers() {
        // Per RFC 9110 §5.3, multiple field lines for the same header name
        // are equivalent to a single comma-folded value. `HeaderMap::append`
        // preserves both values; `parse_connection_listed_headers` walks
        // them all.
        let mut headers = http::HeaderMap::new();
        headers.append(
            http::header::CONNECTION,
            http::HeaderValue::from_static("x-foo"),
        );
        headers.append(
            http::header::CONNECTION,
            http::HeaderValue::from_static("x-bar, x-baz"),
        );
        headers.insert("x-foo", http::HeaderValue::from_static("a"));
        headers.insert("x-bar", http::HeaderValue::from_static("b"));
        headers.insert("x-baz", http::HeaderValue::from_static("c"));
        headers.insert("x-keep", http::HeaderValue::from_static("d"));

        strip_backend_request_headers(&mut headers);

        assert!(headers.get("x-foo").is_none(), "x-foo from value 1");
        assert!(headers.get("x-bar").is_none(), "x-bar from value 2");
        assert!(headers.get("x-baz").is_none(), "x-baz from value 2");
        assert_eq!(
            headers.get("x-keep"),
            Some(&http::HeaderValue::from_static("d"))
        );
    }

    #[test]
    fn parse_connection_listed_headers_returns_empty_when_absent() {
        let headers = http::HeaderMap::new();
        assert!(parse_connection_listed_headers(&headers).is_empty());
    }

    #[test]
    fn parse_connection_listed_headers_dedups() {
        let mut headers = http::HeaderMap::new();
        headers.append(
            http::header::CONNECTION,
            http::HeaderValue::from_static("x-foo, x-foo"),
        );
        headers.append(
            http::header::CONNECTION,
            http::HeaderValue::from_static("X-FOO"),
        );
        let listed = parse_connection_listed_headers(&headers);
        assert_eq!(
            listed.len(),
            1,
            "dedup must collapse case-variant duplicates"
        );
        assert_eq!(listed[0].as_str(), "x-foo");
    }

    #[test]
    fn parse_connection_listed_from_str_map_returns_empty_when_absent() {
        let headers: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        assert!(parse_connection_listed_from_str_map(&headers).is_empty());
    }

    #[test]
    fn parse_connection_listed_from_str_map_handles_comma_folded_values() {
        // The HTTP request handler folds multi-valued headers into a single
        // comma-separated string. This helper must walk that single value.
        let mut headers = std::collections::HashMap::new();
        headers.insert(
            "connection".to_string(),
            "x-foo, X-Bar, , x-foo".to_string(),
        );
        let listed = parse_connection_listed_from_str_map(&headers);
        // x-foo dedup + x-bar → 2 names, both lowercase, in iteration order.
        assert_eq!(listed.len(), 2);
        assert!(listed.contains(&"x-foo".to_string()));
        assert!(listed.contains(&"x-bar".to_string()));
    }

    #[test]
    fn parse_connection_listed_from_str_map_accepts_mixed_case_connection_keys() {
        let mut headers = std::collections::HashMap::new();
        headers.insert("Connection".to_string(), "x-foo".to_string());
        headers.insert("CONNECTION".to_string(), "X-Bar, x-foo".to_string());

        let listed = parse_connection_listed_from_str_map(&headers);

        assert_eq!(listed.len(), 2);
        assert!(listed.contains(&"x-foo".to_string()));
        assert!(listed.contains(&"x-bar".to_string()));
    }

    #[test]
    fn parse_connection_listed_from_str_map_skips_garbage_tokens() {
        let mut headers = std::collections::HashMap::new();
        headers.insert("connection".to_string(), "x-foo, \x01, , x-bar".to_string());
        let listed = parse_connection_listed_from_str_map(&headers);
        assert_eq!(listed.len(), 2);
        assert!(listed.contains(&"x-foo".to_string()));
        assert!(listed.contains(&"x-bar".to_string()));
    }

    #[test]
    fn response_strip_pipeline_removes_connection_listed_names() {
        // Backend smuggling defence: a backend that names a header in
        // `Connection` cannot route it past the proxy. This test exercises
        // the pattern that every response-direction dispatch site uses —
        // `parse_connection_listed_headers` to snapshot, plus the
        // canonical `is_backend_response_strip_header` predicate.
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::CONNECTION,
            http::HeaderValue::from_static("x-internal-token, close"),
        );
        headers.insert("x-internal-token", http::HeaderValue::from_static("leak"));
        headers.insert("x-public", http::HeaderValue::from_static("ok"));

        // Snapshot the listed names (the dispatch sites do this before the
        // collect-and-strip loop).
        let listed = parse_connection_listed_headers(&headers);
        assert!(
            listed.iter().any(|n| n.as_str() == "x-internal-token"),
            "Connection-listed parse must surface the smuggled name"
        );
        for name in &listed {
            headers.remove(name);
        }
        // Then run the canonical response strip — mirrors the dispatch
        // sites that compose the two passes.
        let to_remove: Vec<http::HeaderName> = headers
            .keys()
            .filter(|n| is_backend_response_strip_header(n.as_str()))
            .cloned()
            .collect();
        for name in to_remove {
            headers.remove(&name);
        }

        assert!(headers.get("x-internal-token").is_none());
        assert!(headers.get(http::header::CONNECTION).is_none());
        assert_eq!(
            headers.get("x-public"),
            Some(&http::HeaderValue::from_static("ok"))
        );
    }

    #[test]
    fn grpc_merge_then_strip_honors_connection_listed() {
        // Composability check: the gRPC pipeline runs through
        // `merge_proxy_headers_and_strip_for_grpc`, which delegates to
        // `strip_backend_request_headers`. Anything named in the merged
        // `Connection` header — whether it came from the original request
        // or from `proxy_headers` — must be stripped.
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/grpc"),
        );

        let mut proxy_headers = std::collections::HashMap::new();
        proxy_headers.insert("connection".to_string(), "x-internal-token".to_string());
        proxy_headers.insert("x-internal-token".to_string(), "leak".to_string());
        proxy_headers.insert("x-keep".to_string(), "ok".to_string());

        merge_proxy_headers_and_strip_for_grpc(&mut headers, &proxy_headers);

        assert!(
            headers.get("x-internal-token").is_none(),
            "Connection-listed header must be stripped from gRPC requests"
        );
        assert_eq!(
            headers.get("x-keep"),
            Some(&http::HeaderValue::from_static("ok")),
            "unrelated proxy_headers entries must still be forwarded"
        );
        // gRPC pipeline always synthesises te: trailers afterwards.
        assert_eq!(
            headers.get(http::header::TE),
            Some(&http::HeaderValue::from_static("trailers"))
        );
    }

    #[test]
    fn grpc_request_strip_still_removes_other_hop_by_hop_headers() {
        // Smoke check: the gRPC helper must NOT regress the rest of the
        // RFC 9110 §7.6.1 strip — only `te` is special-cased.
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::CONNECTION,
            http::HeaderValue::from_static("keep-alive"),
        );
        headers.insert(
            "proxy-authorization",
            http::HeaderValue::from_static("Bearer xyz"),
        );
        headers.insert("proxy-connection", http::HeaderValue::from_static("close"));
        headers.insert(
            http::header::CONTENT_LENGTH,
            http::HeaderValue::from_static("42"),
        );
        strip_backend_request_headers_for_grpc(&mut headers);
        assert!(headers.get(http::header::CONNECTION).is_none());
        assert!(headers.get("proxy-authorization").is_none());
        assert!(headers.get("proxy-connection").is_none());
        assert!(headers.get(http::header::CONTENT_LENGTH).is_none());
    }

    #[test]
    fn strip_response_hop_by_hop_trailers_removes_hop_by_hop_names() {
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
        let hop_by_hop = [
            "connection",
            "keep-alive",
            "proxy-authenticate",
            "proxy-connection",
            "te",
            "trailer",
            "transfer-encoding",
            "upgrade",
        ];
        for name in hop_by_hop {
            trailers.insert(name, http::HeaderValue::from_static("x"));
        }
        strip_response_hop_by_hop_trailers(&mut trailers);
        for name in hop_by_hop {
            assert!(
                trailers.get(name).is_none(),
                "hop-by-hop trailer `{name}` must be stripped"
            );
        }
        assert_eq!(
            trailers.get("grpc-status").and_then(|v| v.to_str().ok()),
            Some("0"),
            "grpc-status must be preserved"
        );
    }

    #[test]
    fn strip_response_hop_by_hop_trailers_preserves_grpc_and_custom_trailers() {
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
        trailers.insert("grpc-message", http::HeaderValue::from_static("ok"));
        trailers.insert("x-custom-trailer", http::HeaderValue::from_static("v"));
        strip_response_hop_by_hop_trailers(&mut trailers);
        assert_eq!(trailers.len(), 3, "no legitimate trailers may be removed");
        assert!(trailers.get("grpc-status").is_some());
        assert!(trailers.get("grpc-message").is_some());
        assert!(trailers.get("x-custom-trailer").is_some());
    }

    #[test]
    fn strip_response_hop_by_hop_trailers_can_empty_an_all_hop_by_hop_map() {
        // The Finding-A scenario: a backend trailer frame of ONLY hop-by-hop
        // names strips down to empty, which is what drives the H3 bridge to
        // finalize the QUIC stream with finish() instead of leaking it open.
        let mut trailers = http::HeaderMap::new();
        trailers.insert(
            "proxy-authenticate",
            http::HeaderValue::from_static("Basic"),
        );
        trailers.insert("proxy-connection", http::HeaderValue::from_static("close"));
        strip_response_hop_by_hop_trailers(&mut trailers);
        assert!(
            trailers.is_empty(),
            "an all-hop-by-hop trailer frame must strip to empty"
        );
    }

    #[test]
    fn apply_response_headers_splits_newline_joined_set_cookie() {
        // Multiple Set-Cookie values are stored newline-joined; each must be
        // emitted as its own header line, otherwise `from_str` rejects the
        // embedded newline and the whole header (incl. the OIDC rolling cookie)
        // is dropped.
        let headers = std::collections::HashMap::from([
            (
                "set-cookie".to_string(),
                "backend=1; Path=/\nferrum_session=abc; HttpOnly".to_string(),
            ),
            ("x-other".to_string(), "v".to_string()),
        ]);
        let resp = apply_response_headers(http::Response::builder(), &headers)
            .body(())
            .expect("response builds");
        let cookies: Vec<&str> = resp
            .headers()
            .get_all(http::header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(cookies.len(), 2, "each cookie must be its own header line");
        assert!(cookies.contains(&"backend=1; Path=/"));
        assert!(cookies.contains(&"ferrum_session=abc; HttpOnly"));
        assert_eq!(
            resp.headers().get("x-other").and_then(|v| v.to_str().ok()),
            Some("v")
        );
    }

    #[test]
    fn protocol_managed_plugin_destinations_cover_framing_and_connection_control() {
        for name in [
            "Connection",
            "CONTENT-LENGTH",
            "keep-alive",
            "Proxy-Authenticate",
            "proxy-connection",
            "TE",
            "Trailer",
            "Transfer-Encoding",
            "Upgrade",
        ] {
            assert!(
                is_protocol_managed_plugin_response_destination(name),
                "{name} must be protocol-managed"
            );
        }
        assert!(!is_protocol_managed_plugin_response_destination("x-custom"));
        assert!(!is_protocol_managed_plugin_response_destination(
            "content-type"
        ));
    }

    #[test]
    fn sanitize_client_response_strips_hop_by_hop_connection_listed_and_repairs_length() {
        let mut headers = std::collections::HashMap::from([
            ("connection".to_string(), "close, x-internal".to_string()),
            ("x-internal".to_string(), "leak".to_string()),
            ("transfer-encoding".to_string(), "chunked".to_string()),
            ("content-length".to_string(), "999".to_string()),
            ("x-ok".to_string(), "1".to_string()),
        ]);
        sanitize_client_response_headers_for_wire(
            &mut headers,
            ClientResponseFraming::ExactBody {
                status: 200,
                len: 4,
            },
        );
        assert!(!headers.contains_key("connection"));
        assert!(!headers.contains_key("x-internal"));
        assert!(!headers.contains_key("transfer-encoding"));
        assert_eq!(headers.get("content-length").map(String::as_str), Some("4"));
        assert_eq!(headers.get("x-ok").map(String::as_str), Some("1"));
    }

    #[test]
    fn sanitize_client_response_strips_content_length_for_no_body_status() {
        let mut headers = std::collections::HashMap::from([
            ("content-length".to_string(), "12".to_string()),
            ("x-ok".to_string(), "1".to_string()),
        ]);
        sanitize_client_response_headers_for_wire(
            &mut headers,
            ClientResponseFraming::ExactBody {
                status: 204,
                len: 12,
            },
        );
        assert!(!headers.contains_key("content-length"));
        assert_eq!(headers.get("x-ok").map(String::as_str), Some("1"));
    }

    #[test]
    fn sanitize_head_strips_invalid_content_length_and_preserves_valid() {
        let mut bad = std::collections::HashMap::from([(
            "content-length".to_string(),
            "not-a-number".to_string(),
        )]);
        sanitize_client_response_headers_for_wire(
            &mut bad,
            ClientResponseFraming::Head { status: 200 },
        );
        assert!(!bad.contains_key("content-length"));

        let mut good =
            std::collections::HashMap::from([("content-length".to_string(), "42".to_string())]);
        sanitize_client_response_headers_for_wire(
            &mut good,
            ClientResponseFraming::Head { status: 200 },
        );
        assert_eq!(good.get("content-length").map(String::as_str), Some("42"));
    }

    #[test]
    fn sanitize_head_canonicalizes_one_mixed_case_length_and_drops_duplicates() {
        let mut mixed =
            std::collections::HashMap::from([("Content-Length".to_string(), " 42 ".to_string())]);
        sanitize_client_response_headers_for_wire(
            &mut mixed,
            ClientResponseFraming::Head { status: 200 },
        );
        assert_eq!(mixed.get("content-length").map(String::as_str), Some("42"));
        assert!(!mixed.contains_key("Content-Length"));

        let mut duplicates = std::collections::HashMap::from([
            ("content-length".to_string(), "42".to_string()),
            ("Content-Length".to_string(), "42".to_string()),
        ]);
        sanitize_client_response_headers_for_wire(
            &mut duplicates,
            ClientResponseFraming::Head { status: 200 },
        );
        assert!(
            !duplicates
                .keys()
                .any(|name| name.eq_ignore_ascii_case("content-length"))
        );
    }

    #[test]
    fn intentional_content_length_omit_before_streaming_sanitize_drops_mixed_case() {
        // Paths that must omit length (H3 gRPC streaming, gRPC-Web translation,
        // inspectors, deadline replacement) strip first so the gateway's own
        // `preserved_response_content_length` capture cannot read a stale backend
        // length; Streaming sanitization then drops any remaining variant.
        let mut headers = std::collections::HashMap::from([
            ("Content-Length".to_string(), "999".to_string()),
            ("x-ok".to_string(), "1".to_string()),
        ]);
        assert_eq!(preserved_response_content_length(&headers, 200), Some(999));
        remove_content_length_header(&mut headers);
        sanitize_client_response_headers_for_wire(&mut headers, ClientResponseFraming::Streaming);
        assert!(
            !headers
                .keys()
                .any(|name| name.eq_ignore_ascii_case("content-length")),
            "mixed-case Content-Length must not survive omit-then-Streaming sanitize"
        );
        assert_eq!(headers.get("x-ok").map(String::as_str), Some("1"));
        assert_eq!(preserved_response_content_length(&headers, 200), None);
    }

    #[test]
    fn sanitize_trailers_only_removes_every_content_length_variant() {
        let mut headers = std::collections::HashMap::from([
            ("Content-Length".to_string(), "999".to_string()),
            ("content-length".to_string(), "0".to_string()),
            ("grpc-status".to_string(), "7".to_string()),
        ]);
        assert!(needs_client_response_wire_sanitization(
            &headers,
            ClientResponseFraming::TrailersOnly
        ));
        sanitize_client_response_headers_for_wire(
            &mut headers,
            ClientResponseFraming::TrailersOnly,
        );
        assert!(
            !headers
                .keys()
                .any(|name| name.eq_ignore_ascii_case("content-length"))
        );
        assert_eq!(headers.get("grpc-status").map(String::as_str), Some("7"));

        let mut clean = std::collections::HashMap::new();
        clean.insert("grpc-status".to_string(), "7".to_string());
        assert!(!needs_client_response_wire_sanitization(
            &clean,
            ClientResponseFraming::TrailersOnly
        ));
    }

    #[test]
    fn exact_body_sanitization_predicate_accepts_only_canonical_matching_length() {
        let framing = ClientResponseFraming::ExactBody {
            status: 200,
            len: 42,
        };
        let canonical =
            std::collections::HashMap::from([("content-length".to_string(), "42".to_string())]);
        assert!(!needs_client_response_wire_sanitization(
            &canonical, framing
        ));

        for value in ["041", "042", "42 ", "+42", "41"] {
            let headers = std::collections::HashMap::from([(
                "content-length".to_string(),
                value.to_string(),
            )]);
            assert!(
                needs_client_response_wire_sanitization(&headers, framing),
                "{value:?} must be repaired"
            );
        }
    }
}
