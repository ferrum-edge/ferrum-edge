//! Client-visible error-response headers: RFC 9110 `Allow` on 405 and
//! `X-Gateway-Error` on gateway-synthesized 5xx.

use std::collections::HashMap;

use ferrum_edge::_test_support::{
    PROTOCOL_LEVEL_405_ALLOW_FOR_TEST, admin_builder_failure_response_for_test,
    allow_header_from_allowed_methods_for_test,
    apply_authoritative_backend_gateway_error_header_for_test,
    internal_error_fallback_response_for_test, request_method_is_allowed_for_test,
    x_gateway_error_for_backend_failure_for_test,
};

fn gateway_error_values(headers: &HashMap<String, String>) -> Vec<&str> {
    let mut values: Vec<&str> = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("x-gateway-error"))
        .map(|(_, value)| value.as_str())
        .collect();
    values.sort_unstable();
    values
}

#[test]
fn x_gateway_error_maps_connect_timeout_and_backend_5xx() {
    assert_eq!(
        x_gateway_error_for_backend_failure_for_test(true, 502),
        Some("connection_failure")
    );
    assert_eq!(
        x_gateway_error_for_backend_failure_for_test(false, 504),
        Some("backend_timeout")
    );
    assert_eq!(
        x_gateway_error_for_backend_failure_for_test(false, 500),
        Some("backend_error")
    );
    assert_eq!(
        x_gateway_error_for_backend_failure_for_test(false, 503),
        Some("backend_error")
    );
    assert_eq!(
        x_gateway_error_for_backend_failure_for_test(false, 404),
        None
    );
    // #6770 / #6771: a connect timeout (504) and a pre-dial maxConnections
    // refusal (503) are still pre-wire connection failures for the header.
    assert_eq!(
        x_gateway_error_for_backend_failure_for_test(true, 504),
        Some("connection_failure")
    );
    assert_eq!(
        x_gateway_error_for_backend_failure_for_test(true, 503),
        Some("connection_failure")
    );
}

#[test]
fn response_builder_fallback_is_500_not_default_200() {
    // #6775: `Response::new` defaults to 200 OK, so every builder-failure
    // fallback must set 500 explicitly and keep a fixed, safe body.
    for (body, content_type) in [
        (r#"{"error":"Internal server error"}"#, "application/json"),
        ("Internal server error", "text/plain"),
    ] {
        let response = internal_error_fallback_response_for_test(body);
        assert_eq!(response.status(), hyper::StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            response
                .headers()
                .get(hyper::header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some(content_type)
        );
    }
}

#[test]
fn no_proxy_response_fallback_defaults_to_200() {
    // Guard the pattern itself: a bare `Response::new(ProxyBody::from_string(..))`
    // in the proxy core must set its status before it can be returned.
    let proxy = include_str!("../../../src/proxy/mod.rs");
    for (index, _) in proxy.match_indices("Response::new(ProxyBody::from_string(") {
        let window = &proxy[index..proxy.len().min(index + 400)];
        assert!(
            window.contains(".status_mut()"),
            "Response::new fallback without an explicit status near: {}",
            &proxy[index..proxy.len().min(index + 120)]
        );
    }
}

#[test]
fn allow_header_uppercases_in_config_order() {
    let methods = vec!["get".to_string(), "HEAD".to_string(), "post".to_string()];
    assert_eq!(
        allow_header_from_allowed_methods_for_test(&methods),
        "GET, HEAD, POST"
    );
}

#[test]
fn padded_allowed_methods_admit_and_advertise_the_trimmed_token() {
    let methods = vec![" GET ".to_string(), "post".to_string()];
    assert!(request_method_is_allowed_for_test(&methods, "GET"));
    assert!(request_method_is_allowed_for_test(&methods, "POST"));
    assert!(!request_method_is_allowed_for_test(&methods, "DELETE"));
    assert_eq!(
        allow_header_from_allowed_methods_for_test(&methods),
        "GET, POST"
    );
}

#[test]
fn late_hook_cannot_erase_or_spoof_authoritative_gateway_error() {
    let mut headers = HashMap::new();
    headers.insert("X-Gateway-Error".to_string(), "spoofed".to_string());
    headers.insert("x-gateway-error".to_string(), "also-spoofed".to_string());
    assert!(apply_authoritative_backend_gateway_error_header_for_test(
        &mut headers,
        true,
        403
    ));
    assert_eq!(gateway_error_values(&headers), ["connection_failure"]);

    headers.clear();
    assert!(apply_authoritative_backend_gateway_error_header_for_test(
        &mut headers,
        true,
        502
    ));
    assert_eq!(gateway_error_values(&headers), ["connection_failure"]);

    headers.insert("x-gateway-error".to_string(), "backend_error".to_string());
    assert!(apply_authoritative_backend_gateway_error_header_for_test(
        &mut headers,
        false,
        504
    ));
    assert_eq!(gateway_error_values(&headers), ["backend_timeout"]);

    headers.insert("X-Gateway-Error".to_string(), "spoofed".to_string());
    assert!(!apply_authoritative_backend_gateway_error_header_for_test(
        &mut headers,
        false,
        200
    ));
    assert!(gateway_error_values(&headers).is_empty());
}

#[test]
fn protocol_level_405_allow_omits_trace_and_connect() {
    assert_eq!(
        PROTOCOL_LEVEL_405_ALLOW_FOR_TEST,
        "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS"
    );
    assert!(
        !PROTOCOL_LEVEL_405_ALLOW_FOR_TEST.contains("TRACE")
            && !PROTOCOL_LEVEL_405_ALLOW_FOR_TEST.contains("CONNECT")
    );
}

#[test]
fn protocol_level_405_sites_emit_static_allow() {
    let proxy = include_str!("../../../src/proxy/mod.rs");
    assert!(
        proxy.contains("fn build_method_not_allowed_response("),
        "H1/H2 TRACE/CONNECT 405s must share one Allow-bearing builder"
    );
    assert!(
        proxy.contains("_with_allow(body, PROTOCOL_LEVEL_405_ALLOW)"),
        "H1/H2 protocol-level 405 must attach the static Allow value"
    );
    assert!(
        proxy.contains(".header(\"Allow\", allow)"),
        "the shared 405 builder must attach the Allow header it is given"
    );
    let h3 = include_str!("../../../src/http3/server.rs");
    assert_eq!(
        h3.matches("send_h3_protocol_method_not_allowed(").count(),
        3,
        "H3 TRACE and CONNECT must both call send_h3_protocol_method_not_allowed (plus definition)"
    );
    let cross = include_str!("../../../src/http3/cross_protocol.rs");
    assert!(
        cross.contains("crate::proxy::PROTOCOL_LEVEL_405_ALLOW"),
        "unparseable-method 405 on the H3→HTTP bridge must advertise Allow"
    );
}

#[test]
fn circuit_breaker_open_sites_use_distinct_token() {
    for (name, src) in [
        ("H1/H2", include_str!("../../../src/proxy/mod.rs")),
        ("H3", include_str!("../../../src/http3/server.rs")),
        ("HBONE", include_str!("../../../src/proxy/hbone_proxy.rs")),
    ] {
        assert!(
            src.contains("circuit_breaker_open_reject_headers()"),
            "{name} open-breaker 503 must start from the precomputed header snapshot"
        );
        assert!(
            src.contains("X_GATEWAY_ERROR_CIRCUIT_BREAKER_OPEN"),
            "{name} must restore circuit_breaker_open after after_proxy"
        );
    }
}

#[test]
fn overload_and_stale_config_sites_set_distinct_gateway_error() {
    let proxy = include_str!("../../../src/proxy/mod.rs");
    assert!(
        proxy.contains("build_response_with_gateway_error("),
        "H1/H2 gateway-authored 503 fences must share the X-Gateway-Error builder"
    );
    assert!(
        proxy.contains("X_GATEWAY_ERROR_OVERLOAD"),
        "H1/H2 overload 503 must attach overload"
    );
    assert!(
        proxy.contains("X_GATEWAY_ERROR_CONFIG_STALE"),
        "H1/H2 stale-config 503 must attach config_stale"
    );

    let h3 = include_str!("../../../src/http3/server.rs");
    assert!(
        h3.contains("overload_reject_headers()"),
        "H3 overload 503 must start from the precomputed overload header snapshot"
    );
    assert!(
        h3.contains("config_stale_reject_headers()"),
        "H3 stale-config 503 must start from the precomputed stale-config header snapshot"
    );
}

#[test]
fn adaptive_concurrency_plugin_uses_concurrency_limit_token() {
    let src = include_str!("../../../src/plugins/adaptive_concurrency.rs");
    assert!(
        src.contains("OBS_CONCURRENCY_LIMIT"),
        "adaptive_concurrency 503 must intern the closed concurrency_limit token"
    );
    assert!(
        src.contains("\"x-gateway-error\""),
        "adaptive_concurrency 503 must set x-gateway-error"
    );
}

#[test]
fn h3_cross_protocol_classified_failures_keep_typed_gateway_error() {
    let cross = include_str!("../../../src/http3/cross_protocol.rs");
    let helper_definition = "fn reqwest_error_response_for_cross_protocol(";
    let helper_end = cross
        .find(helper_definition)
        .expect("cross-protocol reqwest classifier definition")
        + helper_definition.len();

    // The prebuffered (buffered-exhausted) bridge wraps its attempt failure in
    // `PlainAttemptFailure` so a route attempt budget (#5646) can share the
    // retry/terminal path. Its `attempt_result` must still classify transport
    // failures through the reqwest classifier, and an attempt-budget expiry
    // must use proxy core's classified backend-timeout response.
    let failure_impl_start = cross
        .find("impl PlainAttemptFailure {")
        .expect("prebuffered attempt failure classifier must remain present");
    let failure_impl = &cross[failure_impl_start..];
    let failure_impl_end = failure_impl
        .find("\n}\n")
        .expect("PlainAttemptFailure impl must close");
    let failure_impl = &failure_impl[..failure_impl_end];
    let transport_arm =
        "Self::Transport(error) => reqwest_error_response_for_cross_protocol(state, error, None)";
    assert!(
        failure_impl.contains(transport_arm),
        "prebuffered transport failures must classify through the reqwest classifier"
    );
    assert!(
        failure_impl.contains("crate::proxy::http_backend_dispatch_error_response(class, None)"),
        "prebuffered attempt-budget expiry must use the classified backend-timeout response"
    );

    let mut classified_writes = 0usize;
    // Search only after the helper definition. Slicing at the function-name
    // match itself loses the preceding `fn `, so trying to reject the
    // definition from the suffix misclassifies it as a call site. The
    // prebuffered bridge classifies via `e.attempt_result(state)` (which
    // delegates to the helper, asserted above); the streaming bridge calls
    // the helper directly.
    let classifier_call_sites = [
        "reqwest_error_response_for_cross_protocol(",
        "let attempt_result = e.attempt_result(state);",
    ];
    for needle in classifier_call_sites {
        let mut search = &cross[helper_end..];
        while let Some(idx) = search.find(needle) {
            let suffix = &search[idx..];
            let end = suffix
                .find("return Ok(outcome);")
                .expect("classified dispatch branch must return its written outcome")
                + "return Ok(outcome);".len();
            let window = &suffix[..end];
            assert!(
                window.contains("write_classified_backend_dispatch_error("),
                "classified H3→HTTP dispatch failure must use the classified error writer"
            );
            assert!(
                !window.contains(r#"{"error":"Bad Gateway"}"#),
                "classified H3→HTTP dispatch failure must not collapse to generic Bad Gateway"
            );
            classified_writes += 1;
            search = &search[idx + 1..];
        }
    }
    assert_eq!(
        classified_writes, 2,
        "buffered-exhausted and streaming send failures must both keep classified status/body/header"
    );
}

#[test]
fn native_h3_dispatch_failures_send_typed_gateway_error() {
    let h3 = include_str!("../../../src/http3/server.rs");
    assert!(
        h3.contains("fn send_h3_backend_failure_response("),
        "native H3 dispatch failures must share one X-Gateway-Error writer"
    );
    let buffered = h3
        .split("// ===== BUFFERED RESPONSE PATH =====")
        .nth(1)
        .expect("native H3 buffered response path");
    let after_proxy = buffered
        .find("run_after_proxy_hooks(")
        .expect("buffered native H3 after_proxy");
    let committed = buffered[after_proxy..]
        .find("run_deadline_bounded_response_committed_hooks(")
        .map(|idx| after_proxy + idx)
        .expect("buffered native H3 committed hooks");
    let sanitize = buffered[committed..]
        .find("sanitize_client_response_headers_for_wire(")
        .map(|idx| committed + idx)
        .expect("buffered native H3 pre-wire sanitize");
    // The context-aware writer, so an output-ceiling refusal reads `overload`
    // and a route-deadline 504 no backend held reads `request_timeout`.
    let restore = buffered[sanitize..]
        .find("apply_authoritative_gateway_error_header_for_response(")
        .map(|idx| sanitize + idx)
        .expect("buffered native H3 must restore X-Gateway-Error after committed hooks");
    assert!(
        !buffered[..sanitize].contains("apply_authoritative_gateway_error_header_for_response("),
        "buffered native H3 must not restore X-Gateway-Error before the final pre-wire boundary"
    );
    assert!(
        restore > sanitize,
        "buffered native H3 must restore X-Gateway-Error after sanitizing for the wire"
    );
}

/// Issue #5807: the HTTP/3 bridge's gateway error terminal writes
/// `X-Gateway-Error` after the `after_proxy` hooks, as HTTP/1.1 and HTTP/2 do,
/// from the typed `connection_error` signal. Its callers hand over that signal,
/// never a header map that already carries the token.
#[test]
fn h3_gateway_error_terminal_writes_the_token_after_after_proxy_hooks() {
    let cross = include_str!("../../../src/http3/cross_protocol.rs");
    let token_writer = "apply_authoritative_gateway_error_header_for_response(";
    let writer = cross
        .split("async fn write_plain_gateway_error_terminal<S>(")
        .nth(1)
        .expect("the HTTP/3 gateway error terminal writer")
        .split("\n}\n")
        .next()
        .expect("the writer body");
    assert!(
        writer.contains("connection_error: bool"),
        "the writer must take the typed connection-error signal"
    );
    let hooks = writer
        .find("apply_after_proxy_hooks_to_gateway_error_terminal(")
        .expect("the writer runs the after_proxy hooks");
    let token = writer
        .find(token_writer)
        .expect("the writer applies the gateway token itself");
    // The committed observers see the client response as written, token
    // included (read-only), and settle request state such as the
    // `request_deduplication` in-flight lease before the wire write.
    let committed = writer
        .find("run_cross_protocol_reject_committed_hooks_with(")
        .expect("the writer runs the response_committed observers");
    let write = writer
        .find("write_normalized_plain_gateway_reject(")
        .expect("the writer writes through the normalized gateway reject writer");
    assert!(
        hooks < token && token < committed && committed < write,
        "the token must be written after the hooks, and the committed observers \
         must run over that terminal before the wire write"
    );
    // The observers race the RPC / authorization deadline (not charged) and
    // may never replace the gateway terminal (`replace_on_deadline: false`).
    let writer_compact: String = writer.chars().filter(|ch| !ch.is_whitespace()).collect();
    assert!(
        writer_compact.contains(
            "run_cross_protocol_reject_committed_hooks_with(plugins,ctx,false,false,false,"
        ),
        "the gateway terminal's observers must race the deadline without replacing it"
    );
    // The pooled-client failure terminal is written inside the caller's
    // deadline race, so it runs no observers.
    let pool_body =
        "Bytes::from_static(crate::proxy::CONNECTION_POOL_CLIENT_ERROR_BODY.as_bytes()),";
    let pool_start = cross
        .find(pool_body)
        .expect("the pooled-client failure terminal body");
    let pool_call: String = cross[pool_start..]
        .split(".await?;")
        .next()
        .expect("the pooled-client failure terminal call")
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect();
    assert!(
        pool_call.contains("),true,false,backend_start,0,"),
        "the raced pooled-client failure terminal must not run committed observers"
    );
    // A deadline that passed while an observer was pending leaves the gateway
    // terminal to the bounded post-deadline write, never the unbounded one.
    let bounded_after_observers = writer[committed..]
        .find("return write_normalized_plain_gateway_reject_after_deadline(")
        .map(|idx| committed + idx)
        .expect("a deadline that passed during the observers is detected");
    assert!(
        bounded_after_observers < write,
        "the bounded post-deadline write must be selected after the committed \
         observers and before the unbounded gateway reject write"
    );
    assert_eq!(
        writer.matches(token_writer).count(),
        1,
        "the token is applied exactly once, after the hooks"
    );

    let classified = cross
        .split("async fn write_classified_backend_dispatch_error<S>(")
        .nth(1)
        .expect("the classified dispatch error writer")
        .split("\n}\n")
        .next()
        .expect("the classified writer body");
    assert!(
        !classified.contains(token_writer),
        "the classified writer must not apply the token before the hooks"
    );
    assert!(
        !classified.contains("restore_authoritative_gateway_error_header"),
        "the classified writer must not restore the token before the hooks"
    );
    assert!(
        !classified.contains("insert_x_gateway_error_for_backend_failure"),
        "the classified writer must not insert the token before the hooks"
    );
    assert!(
        classified.contains("attempt_result.connection_error"),
        "the classified writer must hand the typed signal to the terminal writer"
    );

    // The declared-oversize 502 hands the writer its non-connection signal.
    let oversized_body = r##"br#"{"error":"Backend response body exceeds maximum size"}"#"##;
    let body_start = cross
        .find(oversized_body)
        .expect("the declared-oversize response body");
    let call_start = cross[..body_start]
        .rfind("let mut outcome = write_plain_gateway_error_terminal(")
        .expect("the declared-oversize terminal writer call");
    let oversized = cross[call_start..]
        .split(".await?;")
        .next()
        .expect("the declared-oversize terminal writer call");
    let oversized_compact: String = oversized.chars().filter(|ch| !ch.is_whitespace()).collect();
    assert!(
        oversized_compact.contains(
            "write_plain_gateway_error_terminal(stream,plugins,ctx,StatusCode::BAD_GATEWAY,"
        ) && oversized_compact.contains("Bytes::from_static(")
            // `connection_error: false`, then `run_committed_observers: true`.
            && oversized_compact.contains("),false,true,backend_start,bytes_sent,")
            && !oversized.contains(token_writer)
            && !oversized_compact.contains("headers"),
        "the declared-oversize 502 must hand the typed signal to the terminal writer"
    );
}

#[test]
fn admin_builder_fallback_is_500_not_default_200() {
    let response = admin_builder_failure_response_for_test();
    assert_eq!(response.status(), hyper::StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        response
            .headers()
            .get(hyper::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/json")
    );
    // The fallback carries the full admin security-header set (issue #7074).
    for (name, expected) in [
        (hyper::header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (hyper::header::CACHE_CONTROL, "no-store"),
        (hyper::header::X_FRAME_OPTIONS, "DENY"),
    ] {
        assert_eq!(
            response
                .headers()
                .get(&name)
                .and_then(|value| value.to_str().ok()),
            Some(expected),
            "{name}"
        );
    }
    for (file, source) in [
        (
            "src/admin/mod.rs",
            include_str!("../../../src/admin/mod.rs"),
        ),
        (
            "src/admin/config_export.rs",
            include_str!("../../../src/admin/config_export.rs"),
        ),
        (
            "src/admin/api_specs/handlers.rs",
            include_str!("../../../src/admin/api_specs/handlers.rs"),
        ),
    ] {
        assert!(
            !source.contains("unwrap_or_else(|_| Response::new("),
            "{file}: admin builder fallbacks must not default to 200"
        );
        // A hand-built fallback (`Response::new`) bypasses the explicit 500 and
        // the security headers; only `admin_builder_failure_response` may
        // construct one.
        assert!(
            source.matches("Response::new(").count() <= usize::from(file == "src/admin/mod.rs"),
            "{file}: build admin fallbacks with admin_builder_failure_response()"
        );
        // Security headers come from `with_admin_security_headers` /
        // `insert_missing_admin_security_headers`, never per-response copies.
        for literal in [
            "\"X-Content-Type-Options\"",
            "\"X-Frame-Options\"",
            "\"Cache-Control\", \"no-store\"",
        ] {
            assert!(
                !source.contains(literal),
                "{file}: set {literal} through with_admin_security_headers()"
            );
        }
    }
}

/// A backend DNS failure on the H3 cross-protocol path answers the documented
/// generic 502 body, the same as the HTTP/1.1 and HTTP/2 DNS preflight
/// (issue #7691).
#[test]
fn h3_cross_protocol_dns_failure_uses_the_generic_unavailable_body() {
    use ferrum_edge::_test_support::h3_cross_protocol_classified_error_response_for_test;
    use ferrum_edge::retry::{ErrorClass, ResponseBody};

    let resp =
        h3_cross_protocol_classified_error_response_for_test(ErrorClass::DnsLookupError, None);
    assert_eq!(resp.status_code, 502);
    assert!(resp.connection_error);
    let ResponseBody::Buffered(body) = &resp.body else {
        panic!("buffered body expected");
    };
    assert_eq!(body.as_ref(), br#"{"error":"Backend unavailable"}"#);
}

#[test]
fn h3_cross_protocol_dispatch_policy_rejected_reads_connection_failure_and_stays_neutral() {
    use ferrum_edge::_test_support::{
        error_class_is_backend_failure_for_test, error_class_is_health_neutral_for_test,
        h3_cross_protocol_classified_error_response_for_test,
        h3_plain_attempt_failed_x_gateway_error_for_test, record_backend_dispatch_outcome_for_test,
        response_policy_observability_for_test,
    };
    use ferrum_edge::config::types::RetryConfig;
    use ferrum_edge::plugins::RequestContext;
    use ferrum_edge::retry::{ErrorClass, OBS_BACKEND_ERROR, OBS_CONNECTION_FAILURE, should_retry};

    let resp = h3_cross_protocol_classified_error_response_for_test(
        ErrorClass::DispatchPolicyRejected,
        None,
    );
    assert_eq!(resp.status_code, 502);
    assert_eq!(resp.error_class, Some(ErrorClass::DispatchPolicyRejected));
    assert!(
        !resp.connection_error,
        "H3 cross-protocol DispatchPolicyRejected must keep connection_error=false"
    );
    assert!(
        !resp.request_on_wire,
        "H3 cross-protocol DispatchPolicyRejected never put request bytes on the wire"
    );
    assert!(error_class_is_health_neutral_for_test(
        ErrorClass::DispatchPolicyRejected
    ));
    assert!(!error_class_is_backend_failure_for_test(
        ErrorClass::DispatchPolicyRejected
    ));
    let retry = RetryConfig {
        max_retries: 2,
        retry_on_connect_failure: true,
        retryable_status_codes: vec![502],
        retryable_methods: vec!["GET".to_string(), "POST".to_string()],
        ..RetryConfig::default()
    };
    assert!(!should_retry(&retry, "GET", &resp, 0));
    assert!(!should_retry(&retry, "POST", &resp, 0));

    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "GET".to_string(),
        "/h3-egress".to_string(),
    );
    record_backend_dispatch_outcome_for_test(&mut ctx, resp.error_class, resp.request_on_wire);
    assert_eq!(
        response_policy_observability_for_test(&ctx, resp.status_code).1,
        Some(OBS_CONNECTION_FAILURE)
    );

    assert_eq!(
        h3_plain_attempt_failed_x_gateway_error_for_test(ErrorClass::DispatchPolicyRejected, 502),
        Some(OBS_CONNECTION_FAILURE),
        "PlainAttemptRecord::failed(DispatchPolicyRejected) must record PreWireFailure"
    );
    assert_eq!(
        h3_plain_attempt_failed_x_gateway_error_for_test(ErrorClass::ConnectionReset, 502),
        Some(OBS_BACKEND_ERROR),
        "post-wire PlainAttemptRecord::failed(ConnectionReset) must remain backend_error"
    );
}

#[test]
fn h3_literal_ip_egress_policy_refusals_stamp_connection_failure_and_preserve_grpc() {
    use ferrum_edge::_test_support::{
        h3_egress_policy_refusal_headers_for_test, h3_plain_gateway_error_headers_for_test,
    };
    use ferrum_edge::retry::{OBS_BACKEND_TIMEOUT, OBS_CONNECTION_FAILURE};

    // First-target literal-IP / dns_override egress refusal in H3 server:
    // Plain and WebSocket flavors both carry X-Gateway-Error: connection_failure.
    for websocket in [false, true] {
        let headers = h3_egress_policy_refusal_headers_for_test(websocket);
        assert_eq!(
            headers.get("x-gateway-error").map(String::as_str),
            Some(OBS_CONNECTION_FAILURE),
            "H3 literal-IP egress refusal (websocket={websocket}) must set connection_failure"
        );
        assert_eq!(
            headers.get("content-type").map(String::as_str),
            Some("application/json")
        );
    }

    // Native gRPC and gRPC-Web on the H3 literal-IP egress refusal site keep
    // HTTP 200 + grpc-status: 14 via send_h3_error_flavor_aware_with_policy
    // without a 5xx X-Gateway-Error header.
    let h3_server = include_str!("../../../src/http3/server.rs");
    let refusal_fn = h3_server
        .split("async fn send_h3_egress_policy_refusal(")
        .nth(1)
        .expect("send_h3_egress_policy_refusal definition")
        .split("async fn send_h3_error_flavor_aware_with_policy(")
        .next()
        .expect("bounded send_h3_egress_policy_refusal body");
    assert!(
        refusal_fn.contains(
            "if grpc_web_response_content_type.is_some() || matches!(flavor, HttpFlavor::Grpc)"
        ) && refusal_fn.contains("send_h3_error_flavor_aware_with_policy(")
            && refusal_fn.contains("grpc_status::UNAVAILABLE"),
        "H3 literal-IP egress refusal must preserve HTTP 200 + grpc-status UNAVAILABLE for gRPC"
    );

    // Rotated literal-IP egress refusal in H3 cross-protocol bridge:
    // preserves gateway-error-reason and stamps X-Gateway-Error: connection_failure.
    let rotated = h3_plain_gateway_error_headers_for_test(
        true,
        502,
        Some(("gateway-error-reason", "backend-egress-policy-denied")),
    );
    assert_eq!(
        rotated.get("x-gateway-error").map(String::as_str),
        Some(OBS_CONNECTION_FAILURE)
    );
    assert_eq!(
        rotated.get("gateway-error-reason").map(String::as_str),
        Some("backend-egress-policy-denied")
    );

    // Explicit x-gateway-error (e.g. backend_timeout) and 4xx errors stay intact.
    let explicit_timeout = h3_plain_gateway_error_headers_for_test(
        false,
        504,
        Some(("x-gateway-error", "backend_timeout")),
    );
    assert_eq!(
        explicit_timeout.get("x-gateway-error").map(String::as_str),
        Some(OBS_BACKEND_TIMEOUT)
    );
    assert_eq!(
        explicit_timeout
            .keys()
            .filter(|k| k.eq_ignore_ascii_case("x-gateway-error"))
            .count(),
        1
    );

    let method_not_allowed =
        h3_plain_gateway_error_headers_for_test(false, 405, Some(("allow", "GET")));
    assert!(
        !method_not_allowed
            .keys()
            .any(|k| k.eq_ignore_ascii_case("x-gateway-error"))
    );
}
