//! Underscore and mixed-case spellings of the backend request strip set
//! (issue #8053).
//!
//! CGI-style backends (Rack, WSGI, PHP-FPM) map `Transfer-Encoding` and
//! `Transfer_Encoding` onto the same `HTTP_TRANSFER_ENCODING` variable. The
//! hop-by-hop / framing / internal-marker strip used to match the exact
//! lowercase hyphenated names only, so `Content_Length`, `Transfer_Encoding`,
//! `Proxy_Authorization` and friends reached backends while their hyphenated
//! spellings were removed. The HTTP/3 `early-data` strip had the same gap: a
//! client `early_data` travelled next to the gateway's own `Early-Data: 1`.

use std::collections::HashMap;

use ferrum_edge::_test_support::{
    collect_forwardable_h3_websocket_headers_for_test,
    collect_forwardable_websocket_headers_for_test, h3_grpc_bridge_backend_headers_for_test,
    h3_native_backend_headers_for_test, h3_plain_bridge_backend_request_with_early_data_for_test,
    sanitized_backend_request_trailers_for_route,
};
use ferrum_edge::config::env_config::EnvConfig;
use ferrum_edge::config::types::{GatewayConfig, Proxy};
use ferrum_edge::dns::{DnsCache, DnsConfig};
use ferrum_edge::plugins::RequestContext;
use ferrum_edge::proxy::ProxyState;
use ferrum_edge::proxy::headers::{
    BACKEND_REQUEST_STRIP_HEADER_NAMES, REQUEST_TRAILER_ONLY_STRIP_HEADER_NAMES,
    SecondaryRequestHostPolicy, WEBSOCKET_HANDSHAKE_STRIP_HEADER_NAMES,
    filter_secondary_request_headers, is_backend_request_strip_header,
    is_early_data_request_header, is_websocket_backend_request_strip_header,
    is_websocket_handshake_strip_header, merge_proxy_headers_and_strip_for_grpc,
    own_h3_early_data_request_header, reassert_early_data_request_header_in_map,
    remove_backend_equivalent_request_headers, strip_backend_request_headers,
};

/// Every non-exact spelling a folding backend reads as `name`: all `-` as `_`,
/// the same in title case and upper case, and the first `-` alone as `_`.
fn folded_spellings(name: &str) -> Vec<String> {
    let underscored = name.replace('-', "_");
    let title: String = underscored
        .split('_')
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join("_");
    let mut out = vec![
        underscored.clone(),
        title,
        underscored.to_ascii_uppercase(),
        name.to_ascii_uppercase(),
    ];
    if name.contains('-') {
        out.push(name.replacen('-', "_", 1));
    }
    out.retain(|spelling| spelling != name);
    out.dedup();
    out
}

/// The request fields a client could send to reach a backend under a folded
/// spelling: every strip-set member except the ones without a `-`, which have
/// no underscore alias (`te`, `expect`, ...) and are covered by case alone.
fn hostile_request_headers() -> HashMap<String, String> {
    let mut headers = HashMap::from([
        ("host".to_string(), "api.example".to_string()),
        ("content-type".to_string(), "application/json".to_string()),
        ("x_request_id".to_string(), "keep-me".to_string()),
    ]);
    for name in BACKEND_REQUEST_STRIP_HEADER_NAMES {
        headers.insert(name.replace('-', "_"), "client".to_string());
    }
    headers.insert("early_data".to_string(), "1".to_string());
    headers
}

fn assert_no_strip_alias(names: &[String], path: &str) {
    for name in names {
        assert!(
            !is_backend_request_strip_header(name),
            "{path} forwarded `{name}`, a spelling a folding backend reads as a stripped field"
        );
    }
    assert!(
        names.iter().any(|name| name == "x_request_id"),
        "{path} must keep an ordinary underscore field: {names:?}"
    );
}

fn early_data_values(headers: &[(String, String)]) -> Vec<&str> {
    headers
        .iter()
        .filter(|(name, _)| is_early_data_request_header(name))
        .map(|(_, value)| value.as_str())
        .collect()
}

fn proxy_state() -> ProxyState {
    let (state, _) = ProxyState::new(
        GatewayConfig::default(),
        DnsCache::new(DnsConfig::default()),
        EnvConfig::default(),
        None,
        None,
    )
    .expect("test proxy state should build");
    state
}

fn https_proxy() -> Proxy {
    let mut proxy: Proxy = serde_json::from_value(serde_json::json!({
        "backend_scheme": "https",
        "backend_host": "backend.example",
        "backend_port": 443
    }))
    .expect("proxy fixture");
    proxy.normalize_fields();
    proxy
}

#[test]
fn backend_request_strip_matches_every_folded_spelling_of_every_member() {
    for &name in BACKEND_REQUEST_STRIP_HEADER_NAMES {
        assert!(is_backend_request_strip_header(name), "{name}");
        for spelling in folded_spellings(name) {
            assert!(
                is_backend_request_strip_header(&spelling),
                "`{spelling}` is `{name}` to a folding backend and must be stripped"
            );
        }
    }
    // The exact examples from the issue.
    for name in [
        "Content_Length",
        "Transfer_Encoding",
        "Proxy_Authorization",
        "Keep_Alive",
        "Proxy_Connection",
        "x_ferrum_original_content_encoding",
        "x_grpc_web_mode",
        "TE",
        "Expect",
    ] {
        assert!(is_backend_request_strip_header(name), "{name}");
    }
}

#[test]
fn backend_request_strip_folding_does_not_widen_past_the_inventory() {
    for name in [
        "content_type",
        "content_lengths",
        "x_content_length",
        "transfer_encodings",
        "proxy_authenticate",
        "x_request_id",
        "Content-Type",
        "X-Grpc-Web",
        "x_grpc_web",
        "connection_id",
        "upgrade_insecure_requests",
        "",
        "a_very_long_header_name_that_is_longer_than_sixty_four_bytes_in_total_x",
    ] {
        assert!(
            !is_backend_request_strip_header(name),
            "`{name}` is not a strip-set spelling and must pass through"
        );
    }
}

#[test]
fn websocket_handshake_strip_matches_folded_spellings() {
    for &name in WEBSOCKET_HANDSHAKE_STRIP_HEADER_NAMES {
        for spelling in folded_spellings(name) {
            assert!(
                is_websocket_handshake_strip_header(&spelling),
                "`{spelling}` must be stripped from a backend WebSocket handshake"
            );
            assert!(is_websocket_backend_request_strip_header(&spelling));
        }
    }
    assert!(!is_websocket_handshake_strip_header(
        "sec_websocket_protocol"
    ));
    assert!(!is_websocket_handshake_strip_header("x_geo_city"));
}

#[test]
fn early_data_predicate_folds_case_and_underscore_only() {
    for name in [
        "early-data",
        "early_data",
        "Early-Data",
        "EARLY_DATA",
        "Early_data",
    ] {
        assert!(is_early_data_request_header(name), "{name}");
    }
    for name in ["early-datum", "x-early-data", "early_data_", "earlydata"] {
        assert!(!is_early_data_request_header(name), "{name}");
    }
}

#[test]
fn h1_h2_header_map_strip_removes_underscore_spellings() {
    let mut headers = http::HeaderMap::new();
    for (name, value) in [
        ("content_length", "0"),
        ("transfer_encoding", "chunked"),
        ("proxy_authorization", "Basic Zm9vOmJhcg=="),
        ("keep_alive", "timeout=5"),
        ("proxy_connection", "keep-alive"),
        ("x_ferrum_original_content_encoding", "gzip"),
        ("x_grpc_web_mode", "text"),
        ("x_request_id", "keep-me"),
    ] {
        headers.insert(
            http::header::HeaderName::from_static(name),
            http::HeaderValue::from_static(value),
        );
    }
    strip_backend_request_headers(&mut headers);
    let names: Vec<String> = headers.keys().map(|name| name.to_string()).collect();
    assert_eq!(names, vec!["x_request_id".to_string()]);
}

#[test]
fn native_grpc_merge_removes_underscore_spellings() {
    let proxy_headers = hostile_request_headers();
    let mut raw = http::HeaderMap::new();
    for (name, value) in &proxy_headers {
        raw.insert(
            http::header::HeaderName::from_bytes(name.as_bytes()).expect("valid name"),
            http::HeaderValue::from_str(value).expect("valid value"),
        );
    }
    merge_proxy_headers_and_strip_for_grpc(&mut raw, &proxy_headers);
    let names: Vec<String> = raw.keys().map(|name| name.to_string()).collect();
    // `te: trailers` is the gateway's own synthesis, not the client's `te`.
    let names: Vec<String> = names.into_iter().filter(|name| name != "te").collect();
    assert_no_strip_alias(&names, "native gRPC merge");
    assert_eq!(
        raw.get("te").and_then(|value| value.to_str().ok()),
        Some("trailers")
    );
}

#[test]
fn h1_h2_websocket_collector_removes_underscore_spellings() {
    let mut proxy_headers = hostile_request_headers();
    proxy_headers.insert("sec_websocket_key".to_string(), "client".to_string());
    let mut raw = http::HeaderMap::new();
    for (name, value) in &proxy_headers {
        raw.insert(
            http::header::HeaderName::from_bytes(name.as_bytes()).expect("valid name"),
            http::HeaderValue::from_str(value).expect("valid value"),
        );
    }
    let out = collect_forwardable_websocket_headers_for_test(&raw, &proxy_headers);
    let names: Vec<String> = out.into_iter().map(|(name, _)| name).collect();
    assert_no_strip_alias(&names, "H1/H2 WebSocket collector");
    assert!(!names.iter().any(|name| name == "sec_websocket_key"));
}

#[test]
fn secondary_request_filter_removes_underscore_spellings() {
    let headers = hostile_request_headers();
    let out =
        filter_secondary_request_headers(&headers, SecondaryRequestHostPolicy::Strip, false, &[]);
    // `Early-Data` is not hop-by-hop on the shared secondary boundary: on
    // HTTP/1.1 and HTTP/2 it is an upstream CDN's statement and is forwarded.
    // An HTTP/3 request reaches this filter only after
    // `own_h3_early_data_request_header` replaced every client spelling at
    // ingress (see the tests below).
    assert_eq!(early_data_values(&out), vec!["1"], "{out:?}");
    let names: Vec<String> = out.into_iter().map(|(name, _)| name).collect();
    assert_no_strip_alias(&names, "secondary request filter");
}

/// The HTTP/3 ingress owner removes every client spelling and writes the
/// gateway's value once, so the mesh dispatch, the rotated-retry reqwest
/// fallback and `request_mirror` (which reach the HTTP/1.1 / HTTP/2 and
/// secondary boundaries, where `Early-Data` is forwarded) never carry a client
/// copy.
#[test]
fn h3_ingress_owns_every_early_data_spelling() {
    for is_early_data in [false, true] {
        let mut headers = http::HeaderMap::new();
        for name in ["early-data", "early_data", "Early_Data", "EARLY-DATA"] {
            headers.append(
                http::header::HeaderName::from_bytes(name.as_bytes()).expect("valid name"),
                http::HeaderValue::from_static("1"),
            );
        }
        headers.insert("x_request_id", http::HeaderValue::from_static("keep-me"));
        own_h3_early_data_request_header(&mut headers, is_early_data);
        let early: Vec<(String, String)> = headers
            .iter()
            .filter(|(name, _)| is_early_data_request_header(name.as_str()))
            .map(|(name, value)| {
                (
                    name.as_str().to_string(),
                    value.to_str().expect("ascii").to_string(),
                )
            })
            .collect();
        let expected: Vec<(String, String)> = if is_early_data {
            vec![("early-data".to_string(), "1".to_string())]
        } else {
            Vec::new()
        };
        assert_eq!(early, expected, "0-RTT={is_early_data}");
        assert_eq!(
            headers.get("x_request_id").map(|v| v.as_bytes()),
            Some(&b"keep-me"[..])
        );
    }
}

/// A client-free block is left alone on 1-RTT and gains exactly one value on
/// 0-RTT.
#[test]
fn h3_ingress_early_data_owner_is_a_no_op_without_client_copies() {
    let mut headers = http::HeaderMap::new();
    headers.insert("accept", http::HeaderValue::from_static("*/*"));
    own_h3_early_data_request_header(&mut headers, false);
    assert_eq!(headers.len(), 1);
    own_h3_early_data_request_header(&mut headers, true);
    assert_eq!(headers.get_all("early-data").iter().count(), 1);
}

/// The ingress owner is applied to the stored HTTP/3 block before it reaches
/// the request context, so no later dispatch path can read a client copy.
#[test]
fn h3_frontend_applies_the_early_data_owner_before_storing_raw_headers() {
    let source = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/http3/server.rs"),
    )
    .expect("read src/http3/server.rs");
    let owner = source
        .find("own_h3_early_data_request_header(&mut raw_headers, is_early_data);")
        .expect("HTTP/3 ingress must own Early-Data in the captured block");
    let store = source[owner..]
        .find("ctx.set_raw_headers(raw_headers);")
        .expect("the owned block must be the one stored on the context");
    assert!(
        !source[owner..owner + store].contains("raw_headers.insert")
            && !source[owner..owner + store].contains("raw_headers.append"),
        "nothing may add a header between the Early-Data owner and the store"
    );
}

#[test]
fn request_trailer_boundary_removes_underscore_spellings() {
    let out = sanitized_backend_request_trailers_for_route(
        &[
            ("content_length", "0"),
            ("transfer_encoding", "chunked"),
            ("early_data", "1"),
            ("Early_Data", "1"),
            ("x_request_id", "keep-me"),
        ],
        &[],
    );
    let names: Vec<String> = out.into_iter().map(|(name, _)| name).collect();
    assert_eq!(names, vec!["x_request_id".to_string()]);
}

/// Every name the trailer boundary refuses is refused in the spellings a
/// folding backend reads as that name: the header-section-only fields, the
/// `grpc-` call parameters, and the shared header strip set.
#[test]
fn request_trailer_boundary_matches_every_folded_spelling_of_every_member() {
    let grpc_call_parameters = [
        "grpc-timeout",
        "grpc-encoding",
        "grpc-accept-encoding",
        "grpc-status",
    ];
    let refused = REQUEST_TRAILER_ONLY_STRIP_HEADER_NAMES
        .iter()
        .chain(BACKEND_REQUEST_STRIP_HEADER_NAMES)
        .chain(&grpc_call_parameters);
    for &name in refused {
        let mut spellings = folded_spellings(name);
        spellings.push(name.to_string());
        for spelling in spellings {
            let out = sanitized_backend_request_trailers_for_route(
                &[(spelling.as_str(), "client"), ("x_request_id", "keep-me")],
                &[],
            );
            assert_eq!(
                out,
                vec![("x_request_id".to_string(), "keep-me".to_string())],
                "trailer `{spelling}` is `{name}` to a folding backend"
            );
        }
    }
}

/// Application trailers that only resemble a refused name keep passing.
#[test]
fn request_trailer_folding_does_not_widen_past_the_inventory() {
    let kept = [
        ("content_types", "1"),
        ("x_content_type", "1"),
        ("content_digest", "1"),
        ("x_api_keys", "1"),
        ("api_key", "1"),
        ("x_user_agent", "1"),
        ("x_grpc_webs", "1"),
        ("grpcstatus", "1"),
        ("x_grpc_meta", "1"),
        ("grpc", "1"),
        ("x-checksum-sha256", "1"),
        ("server_timing", "1"),
    ];
    let mut out = sanitized_backend_request_trailers_for_route(&kept, &[]);
    out.sort();
    let mut expected: Vec<(String, String)> = kept
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect();
    expected.sort();
    assert_eq!(out, expected);
}

#[test]
fn backend_equivalent_removal_takes_every_spelling_and_nothing_else() {
    let mut headers: HashMap<String, String> = [
        "x-api-key",
        "X-Api-Key",
        "x_api_key",
        "X_API-KEY",
        "x-api-keys",
        "xapikey",
        "x.api.key",
    ]
    .into_iter()
    .map(|name| (name.to_string(), "v".to_string()))
    .collect();
    remove_backend_equivalent_request_headers(&mut headers, "X-API-Key");
    let mut names: Vec<&str> = headers.keys().map(String::as_str).collect();
    names.sort_unstable();
    assert_eq!(names, vec!["x-api-keys", "x.api.key", "xapikey"]);
}

#[test]
fn h3_websocket_collector_replaces_every_early_data_spelling() {
    let headers = hostile_request_headers();
    for is_early_data in [false, true] {
        let out = collect_forwardable_h3_websocket_headers_for_test(&headers, is_early_data);
        let names: Vec<String> = out.iter().map(|(name, _)| name.clone()).collect();
        assert_no_strip_alias(&names, "H3 WebSocket collector");
        let expected: Vec<&str> = if is_early_data { vec!["1"] } else { vec![] };
        assert_eq!(
            early_data_values(&out),
            expected,
            "only the gateway's own Early-Data may reach the backend (0-RTT={is_early_data}): {out:?}"
        );
    }
}

#[tokio::test]
async fn h3_native_backend_headers_remove_underscore_spellings_and_client_early_data() {
    let state = proxy_state();
    let proxy = https_proxy();
    let headers = hostile_request_headers();
    for is_early_data in [false, true] {
        let out = h3_native_backend_headers_for_test(&state, &proxy, &headers, is_early_data);
        let names: Vec<String> = out.iter().map(|(name, _)| name.clone()).collect();
        assert_no_strip_alias(&names, "native H3 builder");
        let expected: Vec<&str> = if is_early_data { vec!["1"] } else { vec![] };
        assert_eq!(
            early_data_values(&out),
            expected,
            "native H3 (0-RTT={is_early_data}): {out:?}"
        );
    }
}

#[tokio::test]
async fn h3_grpc_bridge_headers_remove_underscore_spellings_and_client_early_data() {
    let state = proxy_state();
    let headers = hostile_request_headers();
    for is_early_data in [false, true] {
        let out = h3_grpc_bridge_backend_headers_for_test(&state, &headers, is_early_data);
        let names: Vec<String> = out.iter().map(|(name, _)| name.clone()).collect();
        assert_no_strip_alias(&names, "H3 gRPC bridge");
        let expected: Vec<&str> = if is_early_data { vec!["1"] } else { vec![] };
        assert_eq!(
            early_data_values(&out),
            expected,
            "H3 gRPC bridge (0-RTT={is_early_data}): {out:?}"
        );
    }
}

#[tokio::test]
async fn h3_plain_bridge_request_removes_underscore_spellings_and_client_early_data() {
    let state = proxy_state();
    let proxy = https_proxy();
    let headers = hostile_request_headers();
    for is_early_data in [false, true] {
        let request = h3_plain_bridge_backend_request_with_early_data_for_test(
            &state,
            &proxy,
            &headers,
            "https://backend.example/echo",
            None,
            is_early_data,
        )
        .expect("request should build");
        let out: Vec<(String, String)> = request
            .headers()
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_string(),
                    value.to_str().expect("ascii value").to_string(),
                )
            })
            .collect();
        let names: Vec<String> = out.iter().map(|(name, _)| name.clone()).collect();
        assert_no_strip_alias(&names, "H3 plain bridge");
        let expected: Vec<&str> = if is_early_data { vec!["1"] } else { vec![] };
        assert_eq!(
            early_data_values(&out),
            expected,
            "H3 plain bridge (0-RTT={is_early_data}): {out:?}"
        );
    }
}

/// After plugins, an early-data request carries exactly one canonical marker
/// whatever a plugin removed or added; any other request is left alone.
#[test]
fn early_data_marker_is_reasserted_after_plugins_only_for_early_data() {
    // A plugin removed the marker.
    let mut removed = HashMap::from([("accept".to_string(), "*/*".to_string())]);
    reassert_early_data_request_header_in_map(true, &mut removed);
    assert_eq!(removed.get("early-data").map(String::as_str), Some("1"));
    assert_eq!(removed.len(), 2);

    // A plugin added a contradicting spelling beside the gateway's value.
    let mut contradicted = HashMap::from([
        ("early-data".to_string(), "1".to_string()),
        ("early_data".to_string(), "0".to_string()),
        ("Early-Data".to_string(), "0".to_string()),
    ]);
    reassert_early_data_request_header_in_map(true, &mut contradicted);
    assert_eq!(
        contradicted,
        HashMap::from([("early-data".to_string(), "1".to_string())])
    );

    // A plugin rewrote the value.
    let mut rewritten = HashMap::from([("early-data".to_string(), "0".to_string())]);
    reassert_early_data_request_header_in_map(true, &mut rewritten);
    assert_eq!(rewritten.get("early-data").map(String::as_str), Some("1"));

    // Not early data: nothing is added or removed here (HTTP/1.1 and HTTP/2
    // forward an upstream statement; HTTP/3 already owned the field at ingress).
    let mut untouched = HashMap::from([("early_data".to_string(), "1".to_string())]);
    reassert_early_data_request_header_in_map(false, &mut untouched);
    assert_eq!(
        untouched,
        HashMap::from([("early_data".to_string(), "1".to_string())])
    );
}

/// The shared gateway-assertion refresh (deferred passes and the finalized
/// egress overlay on every frontend) re-asserts the marker, so a deferred
/// plugin cannot strip it from a mirror or a mesh dispatch either.
#[test]
fn gateway_assertion_refresh_reasserts_the_early_data_marker() {
    let mut ctx = RequestContext::new("127.0.0.1".to_string(), "GET".to_string(), "/".to_string());
    ctx.is_early_data = true;
    let mut outbound = HashMap::from([
        ("accept".to_string(), "*/*".to_string()),
        ("early_data".to_string(), "0".to_string()),
    ]);
    ferrum_edge::proxy::refresh_backend_gateway_assertion_headers(&ctx, &mut outbound);
    let early: Vec<(&String, &String)> = outbound
        .iter()
        .filter(|(name, _)| is_early_data_request_header(name))
        .collect();
    assert_eq!(early, vec![(&"early-data".to_string(), &"1".to_string())]);

    ctx.is_early_data = false;
    let mut plain = HashMap::from([("accept".to_string(), "*/*".to_string())]);
    ferrum_edge::proxy::refresh_backend_gateway_assertion_headers(&ctx, &mut plain);
    assert!(!plain.keys().any(|name| is_early_data_request_header(name)));
}

/// The HTTP/3 ladder re-asserts the marker on the outbound map right after
/// the request-phase plugins, beside the hop-limit re-assertion.
#[test]
fn h3_ladder_reasserts_the_early_data_marker_after_request_plugins() {
    let source = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/http3/server.rs"),
    )
    .expect("read src/http3/server.rs");
    let hops = source
        .find("crate::proxy::hop_limit::reassert_outbound_proxy_hops(\n        crate::proxy::hop_limit::effective_outbound_proxy_hops(&ctx),")
        .expect("H3 hop-limit re-assertion");
    let max_forwards = source[hops..]
        .find("apply_options_max_forwards(")
        .expect("Max-Forwards decision follows the re-assertions");
    assert!(
        source[hops..hops + max_forwards].contains("reassert_early_data_request_header_in_map("),
        "the H3 ladder must re-assert Early-Data after the request-phase plugins"
    );
}

/// Every post-plugin boundary that can hand a 0-RTT request's headers to a
/// backend re-asserts the RFC 8470 marker: the initial gateway-assertion
/// refresh (before its anonymous fast return), the final backend header
/// policy, and the mirror after its value-based credential filter.
#[test]
fn early_data_marker_survives_every_post_plugin_boundary() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let proxy = std::fs::read_to_string(root.join("src/proxy/mod.rs")).expect("read proxy");
    let body_of = |source: &str, signature: &str| -> String {
        let start = source
            .find(signature)
            .unwrap_or_else(|| panic!("{signature}"));
        let end = source[start..]
            .find("\n}\n")
            .map(|offset| start + offset)
            .expect("function end");
        source[start..end].to_string()
    };

    let initial = body_of(
        &proxy,
        "pub(crate) fn refresh_initial_backend_gateway_assertion_headers(",
    );
    let reassert = initial
        .find("reassert_early_data_request_header_in_map(")
        .expect("initial refresh re-asserts Early-Data");
    let fast_return = initial.find("return;").expect("anonymous fast return");
    assert!(
        reassert < fast_return,
        "the marker must be re-asserted before the anonymous fast return"
    );

    let final_policy = body_of(
        &proxy,
        "pub(crate) fn run_final_backend_header_policy_hooks(",
    );
    assert!(final_policy.contains("reassert_early_data_request_header_in_map(ctx.is_early_data"));

    let shared = body_of(&proxy, "pub fn refresh_backend_gateway_assertion_headers(");
    assert!(shared.contains("reassert_early_data_request_header_in_map(ctx.is_early_data"));

    let mirror = std::fs::read_to_string(root.join("src/plugins/request_mirror.rs"))
        .expect("read request_mirror");
    let policy = mirror
        .find("apply_mirror_credential_policy(\n            &mut mirror_headers,")
        .expect("mirror credential policy call");
    let guard = mirror[policy..]
        .find("if ctx.is_early_data")
        .expect("mirror re-asserts Early-Data after the credential policy");
    assert!(
        mirror[policy..policy + guard]
            .matches("mirror_headers.push(")
            .count()
            == 0
    );
}
