//! Table-driven consistency tests for forwarded client headers (issue #7547).
//!
//! Exercises ingress client-IP resolution and header materialization together
//! with the shared outbound composers (`build_xff_value`,
//! `apply_effective_backend_scheme_headers`,
//! `merge_proxy_headers_and_strip_for_grpc`, and
//! `collect_forwardable_websocket_headers`) across raw header edge cases
//! (non-UTF-8 last/middle/first lines, non-UTF-8 sharing a line with a valid
//! IP, valid UTF-8 obs-text, repeated lines, empty elements, OWS / folded
//! whitespace, ASCII malformed entries, IPv4-mapped IPv6 hops, and configured
//! `FERRUM_REAL_IP_HEADER` acceptance/rejection). Live end-to-end HTTP/1.1
//! gateway dispatch coverage lives in
//! `tests/functional/functional_forwarded_via_headers_test.rs`.

use ferrum_edge::_test_support::{
    apply_effective_backend_scheme_headers_for_test, build_xff_value_for_test,
    collect_forwardable_websocket_headers_for_test,
};
use ferrum_edge::plugins::RequestContext;
use ferrum_edge::proxy::client_ip::{
    RealIpHeaderOutcome, TrustedProxies, resolve_client_ip_field_lines,
    resolve_forwarded_client_ip_detailed,
};
use ferrum_edge::proxy::headers::{
    is_non_utf8_fail_closed_forwarding_header, is_wire_forwardable_header_value,
    merge_proxy_headers_and_strip_for_grpc,
};
use ferrum_edge::proxy::refresh_backend_gateway_assertion_headers;
use http::{HeaderMap, HeaderName, HeaderValue};
use std::collections::HashMap;
use std::net::IpAddr;

const TRUSTED_CIDRS: &str = "127.0.0.1/32,10.0.0.0/8,2001:db8::/32,::ffff:198.51.100.0/120";
const TRUSTED_PEER: &str = "127.0.0.1";
const UNTRUSTED_PEER: &str = "127.0.0.2";

fn trusted() -> TrustedProxies {
    TrustedProxies::parse_strict(TRUSTED_CIDRS, "test").expect("valid trusted proxies")
}

/// Simulate ingress client-IP resolution and header materialization exactly as
/// `proxy/mod.rs` and `http3/server.rs` run it.
fn simulate_ingress(
    peer_ip: &str,
    raw_headers: HeaderMap,
    trusted_proxies: &TrustedProxies,
    real_ip_header: Option<&str>,
) -> RequestContext {
    let mut ctx = RequestContext::new(peer_ip.to_string(), "GET".to_string(), "/".to_string());
    ctx.set_raw_headers(raw_headers);

    if let Some(name) = real_ip_header {
        ctx.set_configured_real_ip_header(name);
    }
    if !trusted_proxies.is_empty() {
        let socket_addr: Option<IpAddr> = peer_ip.parse().ok();
        let strip_rejected_real_ip_header = if let Some(ref addr) = socket_addr {
            ctx.forwarding_peer_trusted = trusted_proxies.contains(addr);
            let resolution = resolve_forwarded_client_ip_detailed(
                peer_ip,
                addr,
                real_ip_header
                    .map(|name| ctx.header_field_lines(name))
                    .into_iter()
                    .flatten(),
                ctx.header_field_lines("x-forwarded-for"),
                trusted_proxies,
            );
            if let Some(resolved) = resolution.client_ip {
                ctx.client_ip = resolved;
            }
            resolution.real_ip_header_outcome == RealIpHeaderOutcome::Rejected
        } else {
            true
        };
        if (strip_rejected_real_ip_header || !ctx.forwarding_peer_trusted)
            && let Some(name) = real_ip_header
        {
            ctx.mark_rejected_real_ip_header(name);
        }
    } else if let Some(name) = real_ip_header {
        ctx.mark_rejected_real_ip_header(name);
    }

    ctx.materialize_headers();
    ctx
}

fn header_map_from_lines(lines: &[(&str, &[u8])]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, bytes) in lines {
        let header_name = HeaderName::from_bytes(name.as_bytes()).expect("valid header name");
        let header_value = HeaderValue::from_bytes(bytes).expect("valid raw header bytes");
        map.append(header_name, header_value);
    }
    map
}

fn downstream_walk_xff(
    outbound_xff: &str,
    peer_ip: &str,
    trusted_proxies: &TrustedProxies,
) -> String {
    let peer_addr: IpAddr = peer_ip.parse().expect("valid peer IP");
    resolve_client_ip_field_lines(
        peer_ip,
        &peer_addr,
        std::iter::once(outbound_xff.as_bytes()),
        trusted_proxies,
    )
}

#[test]
fn xff_raw_header_table_matches_downstream_walk_across_all_protocols() {
    struct Case {
        label: &'static str,
        peer: &'static str,
        xff_lines: &'static [&'static [u8]],
        expected_client: &'static str,
        expected_forwarded: &'static str,
    }

    let cases = [
        Case {
            label: "non-UTF-8 last line replaces chain on fallback",
            peer: TRUSTED_PEER,
            xff_lines: &[b"203.0.113.7", b"\xff"],
            expected_client: "127.0.0.1",
            expected_forwarded: "127.0.0.1",
        },
        Case {
            label: "non-UTF-8 middle line before trusted hop replaces chain on fallback",
            peer: TRUSTED_PEER,
            xff_lines: &[b"203.0.113.7", b"\xff", b"10.0.0.1"],
            expected_client: "127.0.0.1",
            expected_forwarded: "127.0.0.1",
        },
        Case {
            label: "non-UTF-8 first line before valid client keeps client",
            peer: TRUSTED_PEER,
            xff_lines: &[b"\xff", b"203.0.113.7"],
            expected_client: "203.0.113.7",
            expected_forwarded: "203.0.113.7, 127.0.0.1",
        },
        Case {
            label: "non-UTF-8 prefix on same line as valid client seeds client",
            peer: TRUSTED_PEER,
            xff_lines: &[b"\xff, 203.0.113.7"],
            expected_client: "203.0.113.7",
            expected_forwarded: "203.0.113.7, 127.0.0.1",
        },
        Case {
            label: "non-UTF-8 line with comma after earlier UTF-8 line seeds resolved client",
            peer: TRUSTED_PEER,
            xff_lines: &[b"198.51.100.1", b"\xff, 203.0.113.7"],
            expected_client: "203.0.113.7",
            expected_forwarded: "198.51.100.1, 203.0.113.7, 127.0.0.1",
        },
        Case {
            label: "non-UTF-8 suffix on same line as trusted hop falls back to peer",
            peer: TRUSTED_PEER,
            xff_lines: &[b"203.0.113.7", b"10.0.0.1, \xff"],
            expected_client: "127.0.0.1",
            expected_forwarded: "127.0.0.1",
        },
        Case {
            label: "valid UTF-8 obs-text at end replaces chain on fallback",
            peer: TRUSTED_PEER,
            xff_lines: &[b"203.0.113.7, \xc3\xa9"],
            expected_client: "127.0.0.1",
            expected_forwarded: "127.0.0.1",
        },
        Case {
            label: "valid UTF-8 obs-text before client stays wire-valid and agrees",
            peer: TRUSTED_PEER,
            xff_lines: &[b"\xc3\xa9, 203.0.113.7"],
            expected_client: "203.0.113.7",
            expected_forwarded: "\u{00e9}, 203.0.113.7, 127.0.0.1",
        },
        Case {
            label: "repeated lines with client and trusted hop",
            peer: TRUSTED_PEER,
            xff_lines: &[b"198.51.100.1", b"203.0.113.7", b"10.1.2.3"],
            expected_client: "203.0.113.7",
            expected_forwarded: "198.51.100.1, 203.0.113.7, 10.1.2.3, 127.0.0.1",
        },
        Case {
            label: "empty elements around valid client",
            peer: TRUSTED_PEER,
            xff_lines: &[b", , 203.0.113.7, , "],
            expected_client: "203.0.113.7",
            expected_forwarded: ", , 203.0.113.7, , , 127.0.0.1",
        },
        Case {
            label: "empty trailing field line",
            peer: TRUSTED_PEER,
            xff_lines: &[b"203.0.113.7", b""],
            expected_client: "203.0.113.7",
            expected_forwarded: "203.0.113.7, , 127.0.0.1",
        },
        Case {
            label: "only empty/blank elements falls back cleanly to peer",
            peer: TRUSTED_PEER,
            xff_lines: &[b"   ", b"\t"],
            expected_client: "127.0.0.1",
            expected_forwarded: "127.0.0.1",
        },
        Case {
            label: "OWS / obs-fold-collapsed spaces and tabs around entries",
            peer: TRUSTED_PEER,
            xff_lines: &[b" \t 198.51.100.1 , \t 203.0.113.7 \t , 10.0.0.1 \t "],
            expected_client: "203.0.113.7",
            expected_forwarded: " \t 198.51.100.1 , \t 203.0.113.7 \t , 10.0.0.1 \t , 127.0.0.1",
        },
        Case {
            label: "ASCII malformed trailing entry replaces chain on peer fallback",
            peer: TRUSTED_PEER,
            xff_lines: &[b"203.0.113.7, garbage"],
            expected_client: "127.0.0.1",
            expected_forwarded: "127.0.0.1",
        },
        Case {
            label: "ASCII malformed middle entry before trusted hop replaces chain on peer fallback",
            peer: TRUSTED_PEER,
            xff_lines: &[b"203.0.113.7, garbage, 10.0.0.1"],
            expected_client: "127.0.0.1",
            expected_forwarded: "127.0.0.1",
        },
        Case {
            label: "IPv4-mapped IPv6 client hop canonicalizes and agrees downstream",
            peer: TRUSTED_PEER,
            xff_lines: &[b"::ffff:203.0.113.7, 10.0.0.1"],
            expected_client: "203.0.113.7",
            expected_forwarded: "::ffff:203.0.113.7, 10.0.0.1, 127.0.0.1",
        },
        Case {
            label: "untrusted peer drops inbound XFF completely",
            peer: UNTRUSTED_PEER,
            xff_lines: &[b"203.0.113.7", b"\xff"],
            expected_client: "127.0.0.2",
            expected_forwarded: "127.0.0.2",
        },
    ];

    let trusted_proxies = trusted();
    for case in cases {
        let mut raw_entries: Vec<(&str, &[u8])> = vec![("host", b"api.example")];
        for line in case.xff_lines {
            raw_entries.push(("x-forwarded-for", line));
        }
        let raw_headers = header_map_from_lines(&raw_entries);
        let ctx = simulate_ingress(case.peer, raw_headers.clone(), &trusted_proxies, None);

        assert_eq!(
            ctx.client_ip, case.expected_client,
            "[{}] gateway resolved client_ip mismatch",
            case.label
        );

        // 1. Primary HTTP/1.1, HTTP/2, HTTP/3, HBONE composer (`build_xff_value`)
        let outbound_xff = build_xff_value_for_test(
            ctx.headers.get("x-forwarded-for").map(String::as_str),
            &ctx.client_ip,
            case.peer,
            &trusted_proxies,
        );
        assert_eq!(
            outbound_xff, case.expected_forwarded,
            "[{}] build_xff_value mismatch",
            case.label
        );
        assert!(
            ferrum_edge::util::http_headers::header_value_from_text(&outbound_xff).is_ok(),
            "[{}] outbound XFF must always be a valid wire HeaderValue: {:?}",
            case.label,
            outbound_xff
        );
        assert_eq!(
            downstream_walk_xff(&outbound_xff, case.peer, &trusted_proxies),
            ctx.client_ip,
            "[{}] downstream trusted-proxy walk of outbound XFF disagreed with gateway client_ip",
            case.label
        );

        // 2. Shared gRPC & WebSocket normalizer (`apply_effective_backend_scheme_headers`)
        let mut scheme_headers = ctx.headers.clone();
        apply_effective_backend_scheme_headers_for_test(
            &mut scheme_headers,
            &ctx.client_ip,
            case.peer,
            &trusted_proxies,
            true,
            true,
        );
        assert_eq!(
            scheme_headers.get("x-forwarded-for").map(String::as_str),
            Some(case.expected_forwarded),
            "[{}] apply_effective_backend_scheme_headers XFF mismatch",
            case.label
        );
        let expected_forwarded_header =
            format!("for={};proto=https;host=api.example", ctx.client_ip);
        assert_eq!(
            scheme_headers.get("forwarded").map(String::as_str),
            Some(expected_forwarded_header.as_str()),
            "[{}] RFC 7239 Forwarded must match resolved client_ip",
            case.label
        );

        // 3. gRPC raw-map merge
        let mut grpc_headers = raw_headers.clone();
        merge_proxy_headers_and_strip_for_grpc(&mut grpc_headers, &scheme_headers);
        let grpc_xff: Vec<&[u8]> = grpc_headers
            .get_all("x-forwarded-for")
            .iter()
            .map(HeaderValue::as_bytes)
            .collect();
        assert_eq!(
            grpc_xff,
            vec![case.expected_forwarded.as_bytes()],
            "[{}] gRPC outbound XFF mismatch",
            case.label
        );
        assert_eq!(
            grpc_headers.get("forwarded").map(HeaderValue::as_bytes),
            Some(expected_forwarded_header.as_bytes()),
            "[{}] gRPC outbound Forwarded mismatch",
            case.label
        );

        // 4. WebSocket handshake header collector
        let ws_headers =
            collect_forwardable_websocket_headers_for_test(&raw_headers, &scheme_headers);
        let ws_xff: Vec<&str> = ws_headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("x-forwarded-for"))
            .map(|(_, value)| value.as_str())
            .collect();
        assert_eq!(
            ws_xff,
            vec![case.expected_forwarded],
            "[{}] WebSocket outbound XFF mismatch",
            case.label
        );
        let ws_forwarded: Vec<&str> = ws_headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("forwarded"))
            .map(|(_, value)| value.as_str())
            .collect();
        assert_eq!(
            ws_forwarded,
            vec![expected_forwarded_header.as_str()],
            "[{}] WebSocket outbound Forwarded mismatch",
            case.label
        );
    }
}

#[test]
fn rejected_configured_real_ip_header_is_stripped_and_xff_matches_peer_fallback() {
    type RejectedRealIpCase<'a> = (&'a str, &'a str, &'a str, &'a [(&'a str, &'a [u8])]);
    let trusted_proxies = trusted();
    let cases: &[RejectedRealIpCase<'_>] = &[
        (
            "X-Real-IP with non-UTF-8 second line alongside valid XFF",
            TRUSTED_PEER,
            "x-real-ip",
            &[
                ("x-real-ip", b"203.0.113.7"),
                ("x-real-ip", b"\xff"),
                ("x-forwarded-for", b"203.0.113.7"),
            ],
        ),
        (
            "X-Real-IP with non-UTF-8 first line alongside valid XFF",
            TRUSTED_PEER,
            "x-real-ip",
            &[
                ("x-real-ip", b"\xff"),
                ("x-real-ip", b"203.0.113.7"),
                ("x-forwarded-for", b"203.0.113.7"),
            ],
        ),
        (
            "CF-Connecting-IP duplicate UTF-8 lines alongside valid XFF",
            TRUSTED_PEER,
            "cf-connecting-ip",
            &[
                ("cf-connecting-ip", b"203.0.113.7"),
                ("cf-connecting-ip", b"198.51.100.1"),
                ("x-forwarded-for", b"203.0.113.7"),
            ],
        ),
        (
            "CF-Connecting-IP comma list alongside valid XFF",
            TRUSTED_PEER,
            "cf-connecting-ip",
            &[
                ("cf-connecting-ip", b"203.0.113.7, 198.51.100.1"),
                ("x-forwarded-for", b"203.0.113.7"),
            ],
        ),
        (
            "CF-Connecting-IP from untrusted peer",
            UNTRUSTED_PEER,
            "cf-connecting-ip",
            &[
                ("cf-connecting-ip", b"203.0.113.7"),
                ("x-forwarded-for", b"203.0.113.7"),
            ],
        ),
    ];

    for (label, peer, real_ip_name, lines) in cases {
        let raw_headers = header_map_from_lines(lines);
        let ctx = simulate_ingress(
            peer,
            raw_headers.clone(),
            &trusted_proxies,
            Some(real_ip_name),
        );

        assert_eq!(ctx.client_ip, *peer, "[{label}] must fall back to peer");
        assert!(
            !ctx.headers.contains_key(*real_ip_name),
            "[{label}] rejected configured real-IP header must be stripped from materialized map"
        );
        assert!(
            ctx.header_field_lines(real_ip_name).next().is_none(),
            "[{label}] rejected configured real-IP header must be stripped from raw headers"
        );

        let outbound_xff = build_xff_value_for_test(
            ctx.headers.get("x-forwarded-for").map(String::as_str),
            &ctx.client_ip,
            peer,
            &trusted_proxies,
        );
        assert_eq!(
            outbound_xff, *peer,
            "[{label}] outbound XFF must match peer fallback"
        );
        assert_eq!(
            downstream_walk_xff(&outbound_xff, peer, &trusted_proxies),
            ctx.client_ip,
            "[{label}] downstream XFF walk must match gateway fallback"
        );

        let mut scheme_headers = ctx.headers.clone();
        apply_effective_backend_scheme_headers_for_test(
            &mut scheme_headers,
            &ctx.client_ip,
            peer,
            &trusted_proxies,
            false,
            false,
        );
        let mut grpc_headers = raw_headers.clone();
        merge_proxy_headers_and_strip_for_grpc(&mut grpc_headers, &scheme_headers);
        assert!(
            grpc_headers.get(*real_ip_name).is_none(),
            "[{label}] gRPC must not resurrect rejected real-IP header"
        );

        let ws_headers =
            collect_forwardable_websocket_headers_for_test(&raw_headers, &scheme_headers);
        assert!(
            ws_headers
                .iter()
                .all(|(name, _)| !name.eq_ignore_ascii_case(real_ip_name)),
            "[{label}] WebSocket must not forward rejected real-IP header"
        );
    }

    // Empty trust list must also strip a configured custom real-IP header.
    let no_trust = TrustedProxies::none();
    let raw_headers = header_map_from_lines(&[("cf-connecting-ip", b"203.0.113.7")]);
    let ctx = simulate_ingress(
        TRUSTED_PEER,
        raw_headers,
        &no_trust,
        Some("cf-connecting-ip"),
    );
    assert_eq!(ctx.client_ip, TRUSTED_PEER);
    assert!(!ctx.headers.contains_key("cf-connecting-ip"));
}

#[test]
fn accepted_real_ip_header_wins_over_conflicting_xff_even_when_client_appears_earlier() {
    let trusted_proxies = trusted();
    let raw_headers = header_map_from_lines(&[
        ("cf-connecting-ip", b"203.0.113.7"),
        // Client IP appears earlier, but a genuinely untrusted IP (`192.0.2.9`,
        // outside `TRUSTED_CIDRS`) sits to its right.
        ("x-forwarded-for", b"203.0.113.7, 192.0.2.9"),
    ]);
    let ctx = simulate_ingress(
        TRUSTED_PEER,
        raw_headers,
        &trusted_proxies,
        Some("cf-connecting-ip"),
    );
    assert_eq!(ctx.client_ip, "203.0.113.7");
    assert_eq!(
        ctx.headers.get("cf-connecting-ip").map(String::as_str),
        Some("203.0.113.7")
    );

    let outbound_xff = build_xff_value_for_test(
        ctx.headers.get("x-forwarded-for").map(String::as_str),
        &ctx.client_ip,
        TRUSTED_PEER,
        &trusted_proxies,
    );
    assert_eq!(
        outbound_xff,
        "203.0.113.7, 192.0.2.9, 203.0.113.7, 127.0.0.1"
    );
    assert_eq!(
        downstream_walk_xff(&outbound_xff, TRUSTED_PEER, &trusted_proxies),
        "203.0.113.7"
    );
}

#[test]
fn distinct_downstream_peer_never_surfaces_discarded_untrusted_client_on_fallback() {
    let shared_trust = trusted();
    let edge_egress_peer = "10.0.0.2";
    let lb_ingress_peer = "10.0.0.1";
    let raw_headers = header_map_from_lines(&[
        ("host", b"api.example"),
        ("x-forwarded-for", b"203.0.113.7"),
        ("x-forwarded-for", b"\xff"),
    ]);
    let ctx = simulate_ingress(lb_ingress_peer, raw_headers, &shared_trust, None);
    assert_eq!(ctx.client_ip, lb_ingress_peer);

    let outbound_xff = build_xff_value_for_test(
        ctx.headers.get("x-forwarded-for").map(String::as_str),
        &ctx.client_ip,
        lb_ingress_peer,
        &shared_trust,
    );
    assert_eq!(outbound_xff, lb_ingress_peer);

    // Downstream trusting both Edge (`10.0.0.2`) and the LB (`10.0.0.1`) sees
    // only trusted hops and fails closed to its own peer (`10.0.0.2`) — NEVER
    // the discarded untrusted `203.0.113.7`.
    assert_eq!(
        downstream_walk_xff(&outbound_xff, edge_egress_peer, &shared_trust),
        edge_egress_peer
    );
    // Downstream trusting ONLY Edge (`10.0.0.2`) resolves `10.0.0.1` verbatim.
    let edge_only_trust =
        TrustedProxies::parse_strict(edge_egress_peer, "test").expect("valid edge-only trust");
    assert_eq!(
        downstream_walk_xff(&outbound_xff, edge_egress_peer, &edge_only_trust),
        lb_ingress_peer
    );
    // And RFC 7239 Forwarded always carries the exact resolved IP verbatim.
    let mut scheme_headers = ctx.headers.clone();
    apply_effective_backend_scheme_headers_for_test(
        &mut scheme_headers,
        &ctx.client_ip,
        lb_ingress_peer,
        &shared_trust,
        true,
        true,
    );
    assert_eq!(
        scheme_headers.get("forwarded").map(String::as_str),
        Some("for=10.0.0.1;proto=https;host=api.example")
    );
}

#[test]
fn rejected_real_ip_header_stays_stripped_even_if_plugin_reintroduces_it() {
    let trusted_proxies = trusted();
    let raw_headers = header_map_from_lines(&[
        ("cf-connecting-ip", b"203.0.113.7"),
        ("cf-connecting-ip", b"\xff"),
    ]);
    let ctx = simulate_ingress(
        TRUSTED_PEER,
        raw_headers,
        &trusted_proxies,
        Some("cf-connecting-ip"),
    );
    assert_eq!(ctx.rejected_real_ip_header(), Some("cf-connecting-ip"));

    // Simulate a request_transformer add-if-absent rule attempting to re-add
    // the rejected configured real-IP header (including CGI underscore form).
    let mut outbound_headers = HashMap::from([
        ("cf-connecting-ip".to_string(), "192.0.2.5".to_string()),
        ("cf_connecting_ip".to_string(), "192.0.2.6".to_string()),
        ("x-keep".to_string(), "ok".to_string()),
    ]);
    refresh_backend_gateway_assertion_headers(&ctx, &mut outbound_headers);
    assert!(!outbound_headers.contains_key("cf-connecting-ip"));
    assert!(!outbound_headers.contains_key("cf_connecting_ip"));
    assert_eq!(
        outbound_headers.get("x-keep").map(String::as_str),
        Some("ok")
    );
}

#[test]
fn non_utf8_x_real_ip_or_forwarded_sibling_omits_entire_header_fail_closed() {
    assert!(is_non_utf8_fail_closed_forwarding_header("x-real-ip"));
    assert!(is_non_utf8_fail_closed_forwarding_header("X-Real-IP"));
    assert!(is_non_utf8_fail_closed_forwarding_header("forwarded"));
    assert!(is_non_utf8_fail_closed_forwarding_header("Forwarded"));
    assert!(!is_non_utf8_fail_closed_forwarding_header(
        "x-forwarded-for"
    ));
    assert!(!is_non_utf8_fail_closed_forwarding_header("x-custom"));

    let trusted_proxies = trusted();
    let raw_headers = header_map_from_lines(&[
        ("x-real-ip", b"203.0.113.7"),
        ("x-real-ip", b"\xff"),
        ("forwarded", b"for=203.0.113.7"),
        ("forwarded", b"\xff"),
        ("x-keep", b"ok"),
    ]);
    // Even with FERRUM_REAL_IP_HEADER unset and FERRUM_ADD_FORWARDED_HEADER off,
    // materialization must drop both poisoned headers whole rather than leaving
    // only their UTF-8 sibling line standing.
    let ctx = simulate_ingress(TRUSTED_PEER, raw_headers.clone(), &trusted_proxies, None);
    assert!(!ctx.headers.contains_key("x-real-ip"));
    assert!(!ctx.headers.contains_key("forwarded"));
    assert_eq!(ctx.headers.get("x-keep").map(String::as_str), Some("ok"));

    let mut grpc_headers = raw_headers;
    merge_proxy_headers_and_strip_for_grpc(&mut grpc_headers, &ctx.headers);
    assert!(grpc_headers.get("x-real-ip").is_none());
    assert!(grpc_headers.get("forwarded").is_none());
}

#[test]
fn wire_forwardable_header_value_rejects_blank_and_control_bytes() {
    assert!(is_wire_forwardable_header_value("203.0.113.7"));
    assert!(is_wire_forwardable_header_value(" \t 203.0.113.7 "));
    assert!(is_wire_forwardable_header_value("\u{00e9}, 203.0.113.7"));
    assert!(!is_wire_forwardable_header_value(""));
    assert!(!is_wire_forwardable_header_value("   \t  "));
    assert!(!is_wire_forwardable_header_value("203.0.113.7\r\n"));
    assert!(!is_wire_forwardable_header_value("203.0.113.7\x7f"));
}

#[test]
fn rejected_real_ip_header_scrubs_backend_equivalent_aliases_from_raw_headers() {
    let trusted_proxies = trusted();

    // 1. Alias-only request from an UNTRUSTED peer (exact header absent):
    //    ingress marks the configured real-IP header rejected and scrubs the
    //    underscore alias from raw/passthrough, materialized, and assertion
    //    refresh boundaries.
    let untrusted_raw =
        header_map_from_lines(&[("cf_connecting_ip", b"198.51.100.9"), ("x-keep", b"ok")]);
    let untrusted_ctx = simulate_ingress(
        UNTRUSTED_PEER,
        untrusted_raw,
        &trusted_proxies,
        Some("cf-connecting-ip"),
    );
    assert_eq!(untrusted_ctx.client_ip, UNTRUSTED_PEER);
    assert_eq!(
        untrusted_ctx.rejected_real_ip_header(),
        Some("cf-connecting-ip")
    );
    assert!(untrusted_ctx.raw_header_get("cf_connecting_ip").is_none());
    assert!(!untrusted_ctx.headers.contains_key("cf_connecting_ip"));
    assert_eq!(
        untrusted_ctx.headers.get("x-keep").map(String::as_str),
        Some("ok")
    );
    assert!(untrusted_ctx.should_strip_configured_real_ip_header("cf-connecting-ip"));
    assert!(untrusted_ctx.should_strip_configured_real_ip_header("cf_connecting_ip"));

    // 2. Alias-only request from a TRUSTED peer (exact header absent -> resolver
    //    returns Absent, NOT Rejected): ingress still scrubs `cf_connecting_ip`
    //    from raw/passthrough & materialized headers and seals aliases against
    //    reintroduction while allowing the exact name if present on a trusted peer.
    let trusted_alias_only =
        header_map_from_lines(&[("cf_connecting_ip", b"198.51.100.9"), ("x-keep", b"ok")]);
    let trusted_ctx = simulate_ingress(
        TRUSTED_PEER,
        trusted_alias_only,
        &trusted_proxies,
        Some("cf-connecting-ip"),
    );
    assert_eq!(trusted_ctx.client_ip, TRUSTED_PEER);
    assert!(trusted_ctx.rejected_real_ip_header().is_none());
    assert!(trusted_ctx.raw_header_get("cf_connecting_ip").is_none());
    assert!(!trusted_ctx.headers.contains_key("cf_connecting_ip"));
    assert!(trusted_ctx.should_strip_configured_real_ip_header("cf_connecting_ip"));
    assert!(!trusted_ctx.should_strip_configured_real_ip_header("cf-connecting-ip"));
    let mut outbound = HashMap::from([
        ("cf_connecting_ip".to_string(), "198.51.100.9".to_string()),
        ("x-keep".to_string(), "ok".to_string()),
    ]);
    refresh_backend_gateway_assertion_headers(&trusted_ctx, &mut outbound);
    assert!(!outbound.contains_key("cf_connecting_ip"));
    assert_eq!(outbound.get("x-keep").map(String::as_str), Some("ok"));

    // 3. Trusted peer sending BOTH a valid exact header and a competing alias:
    //    exact header is accepted, alias is stripped before materialization.
    let trusted_both = header_map_from_lines(&[
        ("cf-connecting-ip", b"203.0.113.7"),
        ("cf_connecting_ip", b"198.51.100.9"),
        ("x-keep", b"ok"),
    ]);
    let accepted_ctx = simulate_ingress(
        TRUSTED_PEER,
        trusted_both,
        &trusted_proxies,
        Some("cf-connecting-ip"),
    );
    assert_eq!(accepted_ctx.client_ip, "203.0.113.7");
    assert_eq!(
        accepted_ctx.raw_header_get("cf-connecting-ip"),
        Some("203.0.113.7")
    );
    assert!(accepted_ctx.raw_header_get("cf_connecting_ip").is_none());
    assert_eq!(
        accepted_ctx
            .headers
            .get("cf-connecting-ip")
            .map(String::as_str),
        Some("203.0.113.7")
    );
    assert!(!accepted_ctx.headers.contains_key("cf_connecting_ip"));
}

#[test]
fn alternate_forwarded_and_x_real_ip_policy_matches_documented_contract() {
    let trusted_proxies = trusted();

    // Conflicting client-supplied Forwarded and X-Real-IP from an untrusted peer:
    // - X-Real-IP is stripped whether Forwarded generation is off or on.
    // - Forwarded is replaced with gateway-owned `for=<client_ip>` when
    //   `FERRUM_ADD_FORWARDED_HEADER=true`, and passes through when disabled on
    //   H1/H2/native-H3.
    let base_untrusted = HashMap::from([
        ("host".to_string(), "api.example".to_string()),
        ("x-real-ip".to_string(), "198.51.100.77".to_string()),
        ("forwarded".to_string(), "for=198.51.100.88".to_string()),
    ]);

    let mut off_untrusted = base_untrusted.clone();
    apply_effective_backend_scheme_headers_for_test(
        &mut off_untrusted,
        UNTRUSTED_PEER,
        UNTRUSTED_PEER,
        &trusted_proxies,
        true,
        false,
    );
    assert!(!off_untrusted.contains_key("x-real-ip"));
    assert_eq!(
        off_untrusted.get("forwarded").map(String::as_str),
        Some("for=198.51.100.88")
    );
    assert_eq!(
        off_untrusted.get("x-forwarded-for").map(String::as_str),
        Some(UNTRUSTED_PEER)
    );

    let mut on_untrusted = base_untrusted;
    apply_effective_backend_scheme_headers_for_test(
        &mut on_untrusted,
        UNTRUSTED_PEER,
        UNTRUSTED_PEER,
        &trusted_proxies,
        true,
        true,
    );
    assert!(!on_untrusted.contains_key("x-real-ip"));
    assert_eq!(
        on_untrusted.get("forwarded").map(String::as_str),
        Some("for=127.0.0.2;proto=https;host=api.example")
    );

    // Trusted peer sending valid UTF-8 X-Real-IP alongside a different XFF client:
    // - X-Real-IP passes through when not rejected as FERRUM_REAL_IP_HEADER.
    // - Forwarded is replaced with the resolved client IP when enabled.
    let mut on_trusted = HashMap::from([
        ("host".to_string(), "api.example".to_string()),
        ("x-forwarded-for".to_string(), "203.0.113.50".to_string()),
        ("x-real-ip".to_string(), "198.51.100.77".to_string()),
        ("forwarded".to_string(), "for=198.51.100.88".to_string()),
    ]);
    apply_effective_backend_scheme_headers_for_test(
        &mut on_trusted,
        "203.0.113.50",
        TRUSTED_PEER,
        &trusted_proxies,
        true,
        true,
    );
    assert_eq!(
        on_trusted.get("x-real-ip").map(String::as_str),
        Some("198.51.100.77")
    );
    assert_eq!(
        on_trusted.get("forwarded").map(String::as_str),
        Some("for=203.0.113.50;proto=https;host=api.example")
    );
    assert_eq!(
        on_trusted.get("x-forwarded-for").map(String::as_str),
        Some("203.0.113.50, 127.0.0.1")
    );
}
