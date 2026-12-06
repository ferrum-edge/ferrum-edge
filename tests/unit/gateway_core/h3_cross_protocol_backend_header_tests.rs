//! The HTTP/3 cross-protocol bridge must apply the CANONICAL backend-request
//! strip inventory, not a hand-maintained copy of part of it.
//!
//! Issue #5110: the bridge kept its own list and therefore forwarded the
//! gateway-internal `x-ferrum-original-content-encoding` handoff marker to
//! origins after `compression` normalized an upload — a header the H1/H2 and
//! native-H3 backend builders both remove, so origin-visible request metadata
//! depended on the client's frontend protocol.

use ferrum_edge::_test_support::cross_protocol_backend_header_is_stripped_for_test as bridge_strips;
use ferrum_edge::proxy::headers::{
    BACKEND_REQUEST_STRIP_HEADER_NAMES, is_backend_request_strip_header,
};

/// The bridge's forwarding-identity names. Held here rather than imported so a
/// silent narrowing of the bridge's own inventory fails this test.
const BRIDGE_FORWARDING_IDENTITY_NAMES: &[&str] = &[
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-forwarded-host",
    "via",
    "forwarded",
];

#[test]
fn bridge_strips_every_canonical_backend_request_name() {
    // Structural reuse rather than a second allowlist: enumerating the shared
    // inventory is what keeps a future strip arm from reaching the H1/H2 and
    // native-H3 builders while the bridge silently keeps forwarding it.
    for &name in BACKEND_REQUEST_STRIP_HEADER_NAMES {
        assert!(
            bridge_strips(name),
            "{name} is in the canonical backend strip inventory and must not reach an origin \
             through the H3 cross-protocol bridge"
        );
        assert!(
            bridge_strips(&name.to_ascii_uppercase()),
            "{name} must be stripped regardless of case"
        );
    }
}

#[test]
fn bridge_strips_the_internal_compression_handoff_marker() {
    // The exact #5110 regression: a marker the gateway itself writes after
    // successful request normalization, in both the wire-lowercase form and a
    // plugin-synthesised mixed-case form.
    for name in [
        "x-ferrum-original-content-encoding",
        "X-Ferrum-Original-Content-Encoding",
    ] {
        assert!(bridge_strips(name), "{name} must never reach the backend");
    }
    assert!(is_backend_request_strip_header(
        "x-ferrum-original-content-encoding"
    ));
}

#[test]
fn bridge_still_strips_its_own_forwarding_identity_names() {
    // Delegating to the canonical predicate must not drop the bridge's other
    // half: it regenerates these itself, and the plain builder APPENDS, so a
    // spoofed value that survived would precede the gateway-owned element.
    for &name in BRIDGE_FORWARDING_IDENTITY_NAMES {
        assert!(bridge_strips(name), "{name} must be stripped");
        assert!(
            bridge_strips(&name.to_ascii_uppercase()),
            "{name} must be stripped regardless of case"
        );
    }
}

#[test]
fn bridge_forwards_ordinary_application_and_grpc_headers() {
    for name in [
        "content-type",
        "grpc-timeout",
        "grpc-encoding",
        "user-agent",
        "accept-encoding",
        "x-forwarded",
        "Content-Type",
    ] {
        assert!(!bridge_strips(name), "{name} must reach the backend");
    }
}

// ── Outbound `Host` (issue #7566) ───────────────────────────────────────────
//
// The plain bridge (H3 frontend -> HTTP/1.1 or HTTP/2 backend over reqwest)
// must send the selected target's FULL authority, default port omitted, the
// same `Host` the H1/H2 reqwest path and the native H3 backend builder send
// (docs/routing.md "Outbound Host header"). It used to send the bare host, so
// `127.0.0.1:19101` arrived as `127.0.0.1`.

// `ProxyState::new` spawns its pool cleanup task, so callers run inside a Tokio runtime.
fn plain_bridge_host(proxy_json: serde_json::Value, client_host: &str) -> String {
    plain_bridge_host_for(proxy_json, Some(client_host), "http://backend.invalid/echo")
}

fn plain_bridge_host_for(
    proxy_json: serde_json::Value,
    client_host: Option<&str>,
    backend_url: &str,
) -> String {
    let headers: Vec<(&str, &str)> = client_host.map(|host| ("host", host)).into_iter().collect();
    plain_bridge_host_with_headers(proxy_json, &headers, backend_url)
}

/// Build the plain-bridge request for `headers` (names as a request plugin
/// left them) and return its single `Host`, asserting there is exactly one.
fn plain_bridge_host_with_headers(
    proxy_json: serde_json::Value,
    headers: &[(&str, &str)],
    backend_url: &str,
) -> String {
    use ferrum_edge::_test_support::h3_plain_bridge_backend_request_for_test;
    use ferrum_edge::config::env_config::EnvConfig;
    use ferrum_edge::config::types::{GatewayConfig, Proxy};
    use ferrum_edge::dns::{DnsCache, DnsConfig};
    use ferrum_edge::proxy::ProxyState;

    let (state, _) = ProxyState::new(
        GatewayConfig::default(),
        DnsCache::new(DnsConfig::default()),
        EnvConfig::default(),
        None,
        None,
    )
    .expect("test proxy state should build");
    let mut proxy: Proxy = serde_json::from_value(proxy_json).expect("proxy fixture");
    proxy.normalize_fields();
    let headers: std::collections::HashMap<String, String> = headers
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect();
    let request =
        h3_plain_bridge_backend_request_for_test(&state, &proxy, &headers, backend_url, None)
            .expect("request should build");
    let hosts: Vec<&str> = request
        .headers()
        .get_all("host")
        .iter()
        .map(|value| value.to_str().expect("ascii host"))
        .collect();
    assert_eq!(hosts.len(), 1, "exactly one Host must be sent: {hosts:?}");
    hosts[0].to_string()
}

#[tokio::test]
async fn plain_bridge_host_carries_a_non_default_backend_port() {
    assert_eq!(
        plain_bridge_host(
            serde_json::json!({
                "backend_scheme": "http",
                "backend_host": "127.0.0.1",
                "backend_port": 19101
            }),
            "gateway.example"
        ),
        "127.0.0.1:19101"
    );
    assert_eq!(
        plain_bridge_host(
            serde_json::json!({
                "backend_scheme": "https",
                "backend_host": "localhost",
                "backend_port": 19108
            }),
            "gateway.example"
        ),
        "localhost:19108"
    );
}

#[tokio::test]
async fn plain_bridge_host_omits_the_scheme_default_port() {
    assert_eq!(
        plain_bridge_host(
            serde_json::json!({
                "backend_scheme": "http",
                "backend_host": "backend.example",
                "backend_port": 80
            }),
            "gateway.example"
        ),
        "backend.example"
    );
    assert_eq!(
        plain_bridge_host(
            serde_json::json!({
                "backend_scheme": "https",
                "backend_host": "backend.example",
                "backend_port": 443
            }),
            "gateway.example"
        ),
        "backend.example"
    );
    // The default-port rule follows the backend scheme, not the HTTP/3
    // frontend's TLS: 443 is not the default for a plaintext backend.
    assert_eq!(
        plain_bridge_host(
            serde_json::json!({
                "backend_scheme": "http",
                "backend_host": "backend.example",
                "backend_port": 443
            }),
            "gateway.example"
        ),
        "backend.example:443"
    );
}

#[tokio::test]
async fn plain_bridge_host_brackets_an_ipv6_literal_target() {
    assert_eq!(
        plain_bridge_host(
            serde_json::json!({
                "backend_scheme": "https",
                "backend_host": "::1",
                "backend_port": 8443
            }),
            "gateway.example"
        ),
        "[::1]:8443"
    );
}

#[tokio::test]
async fn plain_bridge_preserve_host_header_still_forwards_the_client_host() {
    assert_eq!(
        plain_bridge_host(
            serde_json::json!({
                "backend_scheme": "http",
                "backend_host": "127.0.0.1",
                "backend_port": 19101,
                "preserve_host_header": true
            }),
            "gateway.example:8443"
        ),
        "gateway.example:8443"
    );
}

/// Issue #7566: when a transform removed `Host`, the bridge still sends the
/// selected target's authority rather than letting the HTTP client derive it
/// from a URL whose authority a backend TLS SNI override replaced.
#[tokio::test]
async fn plain_bridge_without_a_host_sends_the_target_authority_not_the_sni_name() {
    assert_eq!(
        plain_bridge_host_for(
            serde_json::json!({
                "backend_scheme": "https",
                "backend_host": "127.0.0.1",
                "backend_port": 19443
            }),
            None,
            "https://backend-sni.example:19443/echo",
        ),
        "127.0.0.1:19443"
    );
}

/// A request plugin can leave a single operator-cased `Host` in the map. The
/// bridge treats `Host` as a case-insensitive singleton: exactly one field is
/// sent under either preservation setting, and with several spellings the
/// lowercase key's value is the one preserved.
#[tokio::test]
async fn plain_bridge_sends_one_host_for_an_operator_cased_spelling() {
    let rewrite = serde_json::json!({
        "backend_scheme": "http",
        "backend_host": "127.0.0.1",
        "backend_port": 19101
    });
    let preserve = serde_json::json!({
        "backend_scheme": "http",
        "backend_host": "127.0.0.1",
        "backend_port": 19101,
        "preserve_host_header": true
    });
    let url = "http://127.0.0.1:19101/echo";
    assert_eq!(
        plain_bridge_host_with_headers(rewrite.clone(), &[("Host", "plugin.example")], url),
        "127.0.0.1:19101"
    );
    assert_eq!(
        plain_bridge_host_with_headers(preserve.clone(), &[("Host", "plugin.example")], url),
        "plugin.example"
    );
    assert_eq!(
        plain_bridge_host_with_headers(
            rewrite,
            &[("Host", "plugin.example"), ("host", "client.example")],
            url
        ),
        "127.0.0.1:19101"
    );
    assert_eq!(
        plain_bridge_host_with_headers(
            preserve,
            &[
                ("HOST", "upper.example"),
                ("host", "client.example"),
                ("Host", "mixed.example")
            ],
            url
        ),
        "client.example"
    );
}
