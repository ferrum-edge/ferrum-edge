//! Tests for retry logic module

use ferrum_edge::config::types::{BackoffStrategy, RetryConfig};
use ferrum_edge::proxy::grpc_proxy::{GrpcDeadlinePhase, GrpcProxyError, GrpcTimeoutKind};
use ferrum_edge::retry::{
    BackendResponse, ErrorClass, ResponseBody, WS_MESH_BACKEND_REQUEST_TARGET_INVALID,
    classify_body_error, classify_boxed_error, classify_boxed_setup_error,
    classify_grpc_proxy_error, retry_delay, should_retry,
};
use std::collections::HashMap;
use std::time::Duration;

fn default_config() -> RetryConfig {
    RetryConfig::default()
}

fn http_response(status_code: u16) -> BackendResponse {
    BackendResponse {
        status_code,
        body: ResponseBody::buffered(Vec::new()),
        headers: HashMap::new(),
        connection_error: false,
        backend_resolved_ip: None,
        error_class: None,
        request_on_wire: true,
        buffered_trailers: None,
    }
}

fn connection_failure() -> BackendResponse {
    BackendResponse {
        status_code: 502,
        body: ResponseBody::buffered(Vec::new()),
        headers: HashMap::new(),
        connection_error: true,
        backend_resolved_ip: None,
        error_class: Some(ferrum_edge::retry::ErrorClass::ConnectionRefused),
        request_on_wire: false,
        buffered_trailers: None,
    }
}

fn post_header_body_read_failure() -> BackendResponse {
    BackendResponse {
        status_code: 502,
        body: ResponseBody::buffered(Vec::new()),
        headers: HashMap::new(),
        connection_error: false,
        backend_resolved_ip: None,
        error_class: Some(ErrorClass::ConnectionReset),
        request_on_wire: true,
        buffered_trailers: None,
    }
}

fn dispatch_policy_rejection() -> BackendResponse {
    BackendResponse {
        status_code: 502,
        body: ResponseBody::buffered(Vec::new()),
        headers: HashMap::new(),
        connection_error: false,
        backend_resolved_ip: None,
        error_class: Some(ErrorClass::DispatchPolicyRejected),
        request_on_wire: false,
        buffered_trailers: None,
    }
}

fn terminal_gateway_error(status_code: u16, error_class: ErrorClass) -> BackendResponse {
    BackendResponse {
        status_code,
        body: ResponseBody::buffered(Vec::new()),
        headers: HashMap::new(),
        connection_error: false,
        backend_resolved_ip: None,
        error_class: Some(error_class),
        request_on_wire: true,
        buffered_trailers: None,
    }
}

#[test]
fn test_should_retry_on_retryable_status() {
    let config = RetryConfig {
        retryable_status_codes: vec![502, 503, 504],
        ..default_config()
    };
    assert!(should_retry(&config, "GET", &http_response(502), 0));
    assert!(should_retry(&config, "GET", &http_response(503), 0));
    assert!(should_retry(&config, "GET", &http_response(504), 0));
}

#[test]
fn test_default_config_no_status_code_retries() {
    // Default config has empty retryable_status_codes — only connection failures retry.
    let config = default_config();
    assert!(!should_retry(&config, "GET", &http_response(502), 0));
    assert!(!should_retry(&config, "GET", &http_response(503), 0));
    assert!(!should_retry(&config, "GET", &http_response(504), 0));
}

#[test]
fn test_should_not_retry_on_success() {
    let config = RetryConfig {
        retryable_status_codes: vec![502, 503, 504],
        ..default_config()
    };
    assert!(!should_retry(&config, "GET", &http_response(200), 0));
    assert!(!should_retry(&config, "GET", &http_response(404), 0));
}

#[test]
fn test_should_not_retry_post_by_default() {
    let config = RetryConfig {
        retryable_status_codes: vec![502],
        ..default_config()
    };
    assert!(!should_retry(&config, "POST", &http_response(502), 0));
    assert!(!should_retry(&config, "PATCH", &http_response(502), 0));
}

#[test]
fn test_should_retry_put_and_delete() {
    let config = RetryConfig {
        retryable_status_codes: vec![503],
        ..default_config()
    };
    assert!(should_retry(&config, "PUT", &http_response(503), 0));
    assert!(should_retry(&config, "DELETE", &http_response(503), 0));
}

#[test]
fn test_max_retries_exceeded() {
    let config = RetryConfig {
        max_retries: 2,
        retryable_status_codes: vec![502],
        ..default_config()
    };
    assert!(should_retry(&config, "GET", &http_response(502), 0));
    assert!(should_retry(&config, "GET", &http_response(502), 1));
    assert!(!should_retry(&config, "GET", &http_response(502), 2));
}

#[test]
fn test_fixed_backoff() {
    let config = RetryConfig {
        backoff: BackoffStrategy::Fixed { delay_ms: 100 },
        ..default_config()
    };
    assert_eq!(retry_delay(&config, 0), Duration::from_millis(100));
    assert_eq!(retry_delay(&config, 5), Duration::from_millis(100));
}

#[test]
fn test_exponential_backoff() {
    let config = RetryConfig {
        backoff: BackoffStrategy::Exponential {
            base_ms: 100,
            max_ms: 5000,
        },
        ..default_config()
    };
    // Jitter produces values in [capped/2, capped*3/2) capped at max_ms.
    // Attempt 0: base=100, jitter range [50, 150)
    let d0 = retry_delay(&config, 0).as_millis();
    assert!((50..150).contains(&d0), "attempt 0: got {}ms", d0);
    // Attempt 1: base=200, jitter range [100, 300)
    let d1 = retry_delay(&config, 1).as_millis();
    assert!((100..300).contains(&d1), "attempt 1: got {}ms", d1);
    // Attempt 2: base=400, jitter range [200, 600)
    let d2 = retry_delay(&config, 2).as_millis();
    assert!((200..600).contains(&d2), "attempt 2: got {}ms", d2);
    // Attempt 3: base=800, jitter range [400, 1200)
    let d3 = retry_delay(&config, 3).as_millis();
    assert!((400..1200).contains(&d3), "attempt 3: got {}ms", d3);
    // Should cap at max_ms
    let d10 = retry_delay(&config, 10).as_millis();
    assert!(
        (2500..=5000).contains(&d10),
        "attempt 10: got {}ms, should be capped at 5000",
        d10
    );
}

#[test]
fn test_case_insensitive_method_matching() {
    let config = RetryConfig {
        retryable_status_codes: vec![502],
        ..default_config()
    };
    assert!(should_retry(&config, "get", &http_response(502), 0));
    assert!(should_retry(&config, "Get", &http_response(502), 0));
}

// --- Connection failure vs HTTP status tests ---

#[test]
fn test_connection_failure_retried_by_default() {
    let config = default_config();
    assert!(should_retry(&config, "GET", &connection_failure(), 0));
}

#[test]
fn test_connection_failure_not_retried_when_disabled() {
    let config = RetryConfig {
        retry_on_connect_failure: false,
        ..default_config()
    };
    assert!(!should_retry(&config, "GET", &connection_failure(), 0));
}

#[test]
fn test_connection_failure_retried_even_without_502_in_status_codes() {
    // Remove 502 from retryable status codes — connection failures
    // should still be retried because they're a different category.
    let config = RetryConfig {
        retryable_status_codes: vec![503, 504],
        ..default_config()
    };
    assert!(should_retry(&config, "GET", &connection_failure(), 0));
}

#[test]
fn test_http_502_not_retried_when_removed_from_status_codes() {
    // A real HTTP 502 (not a connection failure) should NOT be retried
    // when 502 is removed from retryable_status_codes.
    let config = RetryConfig {
        retryable_status_codes: vec![503, 504],
        ..default_config()
    };
    assert!(!should_retry(&config, "GET", &http_response(502), 0));
}

#[test]
fn test_connection_failure_ignores_method_filter() {
    // Connection failures retry regardless of HTTP method — the request
    // never reached the backend so idempotency is not a concern.
    let config = default_config();
    assert!(should_retry(&config, "POST", &connection_failure(), 0));
    assert!(should_retry(&config, "PATCH", &connection_failure(), 0));
}

#[test]
fn test_post_header_body_read_failure_respects_method_filter() {
    // Once response headers have arrived, a response-body read failure is
    // post-wire: the backend may already have committed side effects. It must
    // not be marked as a connection failure, because that path intentionally
    // bypasses retryable_methods for pre-wire failures only.
    let config = RetryConfig {
        max_retries: 3,
        retry_on_connect_failure: true,
        retryable_status_codes: vec![502],
        ..default_config()
    };
    let response = post_header_body_read_failure();

    assert!(!should_retry(&config, "POST", &response, 0));
    assert!(should_retry(&config, "GET", &response, 0));
}

#[test]
fn test_status_code_retry_respects_method_filter() {
    // HTTP status-code retries should still respect retryable_methods.
    let config = RetryConfig {
        retryable_status_codes: vec![502],
        ..default_config()
    };
    assert!(!should_retry(&config, "POST", &http_response(502), 0));
    assert!(should_retry(&config, "GET", &http_response(502), 0));
}

#[test]
fn test_connection_failure_still_respects_max_retries() {
    let config = RetryConfig {
        max_retries: 1,
        ..default_config()
    };
    assert!(should_retry(&config, "GET", &connection_failure(), 0));
    assert!(!should_retry(&config, "GET", &connection_failure(), 1));
}

#[test]
fn test_dispatch_policy_rejection_is_never_retried() {
    let config = RetryConfig {
        max_retries: 3,
        retry_on_connect_failure: true,
        retryable_status_codes: vec![502],
        ..default_config()
    };

    assert!(!should_retry(
        &config,
        "GET",
        &dispatch_policy_rejection(),
        0
    ));
}

#[test]
fn test_terminal_gateway_errors_are_never_retried_by_status_policy() {
    let config = RetryConfig {
        max_retries: 3,
        retry_on_connect_failure: true,
        retryable_status_codes: vec![413, 499, 502, 503],
        retryable_methods: vec!["GET".to_string(), "POST".to_string()],
        ..default_config()
    };

    for (status, class) in [
        (413, ErrorClass::RequestBodyTooLarge),
        (499, ErrorClass::ClientDisconnect),
        (502, ErrorClass::DispatchPolicyRejected),
        (503, ErrorClass::DispatchPolicyRejected),
        (502, ErrorClass::ResponseBodyTooLarge),
    ] {
        assert!(
            !should_retry(&config, "GET", &terminal_gateway_error(status, class), 0),
            "{class:?} must be terminal even when status {status} is configured retryable"
        );
    }
}

#[test]
fn test_terminal_gateway_errors_are_never_retried_as_connection_failures() {
    let config = RetryConfig {
        max_retries: 3,
        retry_on_connect_failure: true,
        retryable_status_codes: vec![502],
        ..default_config()
    };

    for class in [
        ErrorClass::ClientDisconnect,
        ErrorClass::DispatchPolicyRejected,
        ErrorClass::RequestBodyTooLarge,
        ErrorClass::ResponseBodyTooLarge,
    ] {
        let mut response = terminal_gateway_error(502, class);
        response.connection_error = true;

        assert!(
            !should_retry(&config, "POST", &response, 0),
            "{class:?} must be terminal even if a caller marks connection_error=true"
        );
    }
}

#[test]
fn http_retry_re_resolves_mesh_transport_before_each_dispatch() {
    let src = include_str!("../../../src/proxy/mod.rs");
    let retry_loop = src
        .find("while retry::should_retry(retry_config, &method, &result, attempt)")
        .expect("HTTP retry loop not found");
    let retry_tail = &src[retry_loop..];
    let end = retry_tail
        .find("(result, current_cb_target_key, final_upstream_target)")
        .expect("HTTP retry loop end not found");
    let retry_body = &retry_tail[..end];

    let selection = retry_body
        .find("select_next_retry_target(")
        .expect("retry target rotation not found");
    let retry_cap_gate = retry_body
        .find("retry_attempt_allowed_for_target(")
        .expect("HTTP retry must re-check DestinationRule maxRetries for the candidate");
    let current_cap_gate = retry_body
        .find("current_retry_attempt_allowed(")
        .expect("HTTP retry must re-check DestinationRule maxRetries for the current target");
    assert!(
        retry_body.contains("route_retry_ceiling"),
        "HTTP retry must authorize against the original route ceiling"
    );
    assert!(
        current_cap_gate < selection,
        "current-target maxRetries must gate retry authorization before rotation"
    );
    assert!(
        selection < retry_cap_gate,
        "candidate maxRetries must be re-resolved after select_next_retry_target"
    );
    let intermediate_record = retry_body
        .find("record_backend_admission_retry_outcome(")
        .expect("HTTP retry intermediate outcome recording must remain present");
    let intermediate_helper = src
        .split_once("pub(crate) fn record_backend_admission_retry_outcome(")
        .expect("HTTP retry intermediate outcome helper must remain present")
        .1
        .split_once("\n}\n")
        .expect("HTTP retry intermediate outcome helper end not found")
        .0;
    assert!(
        intermediate_helper.contains("if let Some(permits) = permits.take()")
            && intermediate_helper.contains("permits.record_backend_outcome(outcome);"),
        "the retry outcome helper must consume and settle the replaced attempt's permit"
    );
    assert!(
        retry_cap_gate < intermediate_record
            && retry_body[retry_cap_gate..intermediate_record].contains("break;"),
        "a candidate that exceeds its maxRetries cap must abort before intermediate outcome accounting"
    );
    let hbone = retry_body
        .find("target_hbone_enabled")
        .expect("HBONE transport resolution not found");
    let mesh_mtls = retry_body
        .find("target_mesh_mtls_enabled")
        .expect("sidecar mTLS transport resolution not found");
    let admission = retry_body
        .find("run_backend_admission_plugins(")
        .expect("per-attempt backend admission not found");
    let mesh_dispatch = retry_body
        .find("proxy_to_backend_mesh_retry(")
        .expect("mesh retry dispatch not found");
    let plain_dispatch = retry_body
        .find("proxy_to_backend_retry(")
        .expect("plain retry dispatch not found");

    assert!(
        intermediate_record < admission,
        "the replaced attempt must be settled before admission and dispatch of each retry"
    );
    assert!(selection < hbone && selection < mesh_mtls);
    assert!(hbone < admission && mesh_mtls < admission);
    assert!(admission < mesh_dispatch && mesh_dispatch < plain_dispatch);

    // Capability-aware mesh dispatch stays preferred, but any mesh-required
    // shape that cannot ride HBONE/mTLS — including cross-cluster-only — must
    // still hit the shared refusal helper before CB/admission/plain dial.
    let refusal = retry_body
        .find("direct_http_mesh_transport_refusal(")
        .expect(
            "generic retry loop must screen mesh-required shapes via \
             direct_http_mesh_transport_refusal before plain dial",
        );
    assert!(
        hbone < refusal && mesh_mtls < refusal,
        "refusal must follow per-attempt transport resolution"
    );
    assert!(
        refusal < admission,
        "mesh refusal must precede backend admission and dial"
    );
    assert!(
        retry_body[refusal..].contains("!retry_dispatch_hbone")
            && retry_body[refusal..].contains("!retry_dispatch_mesh_mtls"),
        "refusal gate must only fire when neither mesh transport is dispatchable"
    );

    let mesh_unavailable = retry_body
        .find("Mesh retry target cannot be dispatched securely; failing closed")
        .expect("mesh transport unavailable fail-closed not found");
    let grpc_shape = retry_body[mesh_unavailable..]
        .find("mesh_grpc_unavailable_response(")
        .expect("gRPC mesh-unavailable fail-closed must use Trailers-Only UNAVAILABLE");
    let json_shape = retry_body[mesh_unavailable..]
        .find("Mesh transport dispatch required for this backend target")
        .expect("plain HTTP mesh-unavailable fail-closed must keep JSON 502");
    assert!(
        grpc_shape < json_shape,
        "is_grpc_request must select mesh_grpc_unavailable_response before the JSON 502 arm"
    );
    assert!(
        retry_body[mesh_unavailable..].contains("skip_final_cb_record = true"),
        "mesh dispatch refusal must stay backend-health-neutral"
    );
}

/// A buffered body that counts when its bytes are freed.
struct DropCountedBody(std::sync::Arc<std::sync::atomic::AtomicUsize>);

impl AsRef<[u8]> for DropCountedBody {
    fn as_ref(&self) -> &[u8] {
        b"unavailable"
    }
}

impl Drop for DropCountedBody {
    fn drop(&mut self) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

#[test]
fn releasing_a_replaced_response_frees_its_payload_and_keeps_its_outcome() {
    let drops = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut response = http_response(503);
    response.body = ResponseBody::Buffered(bytes::Bytes::from_owner(DropCountedBody(
        std::sync::Arc::clone(&drops),
    )));
    response
        .headers
        .insert("retry-after".to_string(), "1".to_string());
    response.buffered_trailers = Some(Box::new(http::HeaderMap::new()));
    response.error_class = Some(ErrorClass::ConnectionReset);
    response.backend_resolved_ip = Some("192.0.2.1".to_string());

    response.release_payload();

    assert_eq!(drops.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(response.body_bytes().is_empty());
    assert!(response.headers.is_empty());
    assert!(response.buffered_trailers.is_none());
    assert_eq!(response.status_code, 503);
    assert_eq!(response.error_class, Some(ErrorClass::ConnectionReset));
    assert_eq!(response.backend_resolved_ip.as_deref(), Some("192.0.2.1"));
    assert!(response.request_on_wire);
    assert!(!response.connection_error);
}

/// Issue #8300: the previous response is the fallback while the breaker can
/// still refuse the retry, and is dead weight once the attempt is admitted.
/// Both buffering retry loops must release it in between, exactly once.
#[test]
fn retry_loops_release_the_previous_response_between_admission_and_dispatch() {
    let release = "result.release_payload();";
    for (name, src, start, end, breaker, admission, dispatches) in [
        (
            "H1/H2",
            include_str!("../../../src/proxy/mod.rs"),
            "while retry::should_retry(retry_config, &method, &result, attempt)",
            "(result, current_cb_target_key, final_upstream_target)",
            "circuit_breaker_cache.can_execute(",
            "run_backend_admission_plugins(",
            [
                "proxy_to_backend_mesh_retry(",
                "proxy_to_backend_http3_retry(",
                "proxy_to_backend_retry(",
            ],
        ),
        (
            "H3",
            include_str!("../../../src/http3/server.rs"),
            "while crate::retry::should_retry(",
            "} else if let Some(result) = refined_buffered_response {",
            "crate::proxy::admit_retry_attempt(",
            "run_h3_backend_admission_or_send_reject(",
            [
                "boxed_proxy_h3_plain_http_mesh_buffered(",
                "proxy_to_backend_h3(",
                "proxy_to_backend_retry(",
            ],
        ),
    ] {
        let (_, tail) = src
            .split_once(start)
            .unwrap_or_else(|| panic!("{name} retry loop not found"));
        let (body, _) = tail
            .split_once(end)
            .unwrap_or_else(|| panic!("{name} retry loop end not found"));
        let at = |needle: &str| {
            body.find(needle)
                .unwrap_or_else(|| panic!("{name}: `{needle}` not found in the retry loop"))
        };

        assert_eq!(body.matches(release).count(), 1, "{name}");
        let released = at(release);
        assert!(
            at(breaker) < at(admission) && at(admission) < released,
            "{name}: a refused retry must still be able to serve the previous response"
        );
        for dispatch in dispatches {
            assert!(
                released < at(dispatch),
                "{name}: the previous response must not be held across `{dispatch}`"
            );
        }
        assert!(
            !body[released..].contains("break;"),
            "{name}: nothing may leave the loop with a released response"
        );
    }
}

#[test]
fn mesh_retry_replays_finalized_bytes_without_rerunning_body_hooks() {
    let src = include_str!("../../../src/proxy/mod.rs");
    let helper = src
        .find("async fn proxy_to_backend_mesh_retry(")
        .expect("mesh retry helper not found");
    let helper_tail = &src[helper..];
    let end = helper_tail
        .find("/// Proxy the request to the backend.")
        .expect("mesh retry helper end not found");
    let helper_body = &helper_tail[..end];

    assert!(helper_body.contains("MeshClientRequestBody::Replayable {"));
    assert!(helper_body.contains("resolve_effective_proxy_for_target("));
    assert!(!helper_body.contains("apply_request_body_plugins_with_context("));
    assert!(!helper_body.contains("run_final_request_body_hooks("));
}

#[test]
fn buffered_mesh_request_refuses_native_trailers_independent_of_retry_retain() {
    let src = include_str!("../../../src/proxy/mod.rs");
    let helper = src
        .find("async fn prepare_mesh_request_body(")
        .expect("prepare_mesh_request_body not found");
    let helper_tail = &src[helper..];
    let end = helper_tail
        .find("pub(crate) fn store_request_body_metadata(")
        .expect("prepare_mesh_request_body end not found");
    let helper_body = &helper_tail[..end];

    assert!(
        helper_body.contains("ClientRequestBody::Streaming(request) if stream_request_body =>"),
        "streaming native requests must remain the unchanged fast path"
    );
    assert!(
        helper_body.contains(
            ".trailers\n        .as_ref()\n        .is_some_and(|trailers| !trailers.is_empty())"
        ),
        "buffered mesh path must refuse any non-empty native inbound trailers"
    );
    assert!(
        !helper_body.contains("if retain_request_body\n        && buffered"),
        "native trailer refusal must not be gated on retain_request_body / retries"
    );
    assert!(
        helper_body.contains("ErrorClass::DispatchPolicyRejected"),
        "native trailer refusal must stay health-neutral DispatchPolicyRejected"
    );
    assert!(
        helper_body.contains("staged_request_trailers"),
        "validated gRPC-Web staged trailers must still populate Replayable"
    );
}

// --- classify_grpc_proxy_error tests ---

#[test]
fn test_grpc_connect_timeout_classified() {
    let err = GrpcProxyError::BackendTimeout {
        kind: GrpcTimeoutKind::Connect,
        message: "Connect timeout after 5000ms to 10.0.0.1:50051".into(),
    };
    assert_eq!(
        classify_grpc_proxy_error(&err),
        ErrorClass::ConnectionTimeout
    );
}

#[test]
fn test_grpc_read_timeout_classified() {
    let err = GrpcProxyError::BackendTimeout {
        kind: GrpcTimeoutKind::Read,
        message: "Read timeout after 30000ms".into(),
    };
    assert_eq!(
        classify_grpc_proxy_error(&err),
        ErrorClass::ReadWriteTimeout
    );
}

#[test]
fn test_grpc_client_deadline_before_dispatch_is_neutral() {
    let err = GrpcProxyError::ClientDeadlineExceeded(GrpcDeadlinePhase::ConnectionAcquisition);
    assert_eq!(
        classify_grpc_proxy_error(&err),
        ErrorClass::ClientDisconnect
    );
}

#[test]
fn test_grpc_body_read_timeout_classified() {
    let err = GrpcProxyError::BackendTimeout {
        kind: GrpcTimeoutKind::Read,
        message: "Body read timeout after 30000ms".into(),
    };
    assert_eq!(
        classify_grpc_proxy_error(&err),
        ErrorClass::ReadWriteTimeout
    );
}

#[test]
fn test_grpc_tls_handshake_failure_classified() {
    // Construction site emits TlsHandshake kind; classifier reads it directly
    // — no substring match against the (now informational-only) message.
    let err = GrpcProxyError::backend_unavailable(
        ferrum_edge::proxy::grpc_proxy::GrpcBackendUnavailableKind::TlsHandshake,
        "TLS handshake failed: certificate verify failed".into(),
    );
    assert_eq!(classify_grpc_proxy_error(&err), ErrorClass::TlsError);
}

#[test]
fn test_grpc_h2_handshake_failure_classified() {
    let err = GrpcProxyError::backend_unavailable(
        ferrum_edge::proxy::grpc_proxy::GrpcBackendUnavailableKind::H2Handshake,
        "h2 handshake failed: protocol error".into(),
    );
    assert_eq!(classify_grpc_proxy_error(&err), ErrorClass::TlsError);
}

#[test]
fn test_grpc_connection_refused_classified() {
    let err = GrpcProxyError::backend_unavailable(
        ferrum_edge::proxy::grpc_proxy::GrpcBackendUnavailableKind::Connect,
        "Connection refused: connection refused".into(),
    );
    assert_eq!(
        classify_grpc_proxy_error(&err),
        ErrorClass::ConnectionRefused
    );
}

#[test]
fn test_grpc_h2c_handshake_failure_classified_as_pre_wire() {
    // h2c handshake fails BEFORE any HTTP/2 stream is opened — request
    // bytes never reach the backend's application layer. Must classify
    // as a pre-wire class so request_reached_wire returns false and
    // the connect-failure retry can replay regardless of method
    // idempotency, in agreement with is_connect_class().
    let err = GrpcProxyError::backend_unavailable(
        ferrum_edge::proxy::grpc_proxy::GrpcBackendUnavailableKind::H2cHandshake,
        "h2c handshake failed: connection reset".into(),
    );
    let class = classify_grpc_proxy_error(&err);
    assert_eq!(class, ErrorClass::ConnectionRefused);
    assert!(
        !ferrum_edge::retry::request_reached_wire(class),
        "H2cHandshake must be pre-wire to agree with is_connect_class"
    );
}

#[test]
fn test_grpc_protocol_mismatch_is_pre_wire_and_says_nothing_about_the_backend() {
    // A backend that was never seen to serve HTTP/2 answered the connection
    // attempt in another protocol, or ended it, before any stream was opened: a
    // connect-failure retry may pick another target, and this one is not charged.
    use ferrum_edge::proxy::grpc_proxy::GrpcBackendUnavailableKind as K;
    for kind in [K::ProtocolMismatch, K::ProtocolUnproven] {
        let err = GrpcProxyError::backend_unavailable(
            kind,
            "h2c handshake failed: frame with invalid size".into(),
        );
        let class = classify_grpc_proxy_error(&err);
        assert_eq!(class, ErrorClass::BackendProtocolMismatch);
        assert_eq!(class.as_str(), "backend_protocol_mismatch");
        assert!(!ferrum_edge::retry::request_reached_wire(class));
        assert!(ferrum_edge::_test_support::error_class_is_health_neutral_for_test(class));
        assert!(!ferrum_edge::_test_support::error_class_is_backend_failure_for_test(class));
        assert_eq!(
            ferrum_edge::retry::x_gateway_error_token_for_class(class),
            "connection_failure"
        );
    }
}

#[test]
fn test_grpc_invalid_server_name_classified() {
    let err = GrpcProxyError::backend_unavailable(
        ferrum_edge::proxy::grpc_proxy::GrpcBackendUnavailableKind::InvalidServerName,
        "Invalid server name: invalid dnsname".into(),
    );
    assert_eq!(classify_grpc_proxy_error(&err), ErrorClass::DnsLookupError);
}

#[test]
fn test_grpc_backend_request_classifies_as_post_wire() {
    // CRITICAL: BackendRequest is emitted from `sender.send_request().await`
    // AFTER the H2 connection is established and ALPN has succeeded — request
    // bytes may already be on the wire. Classify it as ConnectionReset
    // (post-wire / mid-stream) so request_reached_wire returns true and the
    // connect-failure retry path does NOT replay non-idempotent POSTs.
    let err = GrpcProxyError::backend_unavailable(
        ferrum_edge::proxy::grpc_proxy::GrpcBackendUnavailableKind::BackendRequest,
        "Backend error: something went wrong".into(),
    );
    let class = classify_grpc_proxy_error(&err);
    assert_eq!(class, ErrorClass::ConnectionReset);
    assert!(
        ferrum_edge::retry::request_reached_wire(class),
        "BackendRequest must classify as post-wire so retry_on_connect_failure \
         cannot bypass retry_on_methods for non-idempotent gRPC POSTs"
    );
}

#[test]
fn test_grpc_dispatch_canceled_classifies_as_pre_wire_pool_error() {
    // hyper `is_canceled` on a buffered body proves the request never left
    // the client. Map to ConnectionPoolError so request_reached_wire is
    // false and retry_on_connect_failure can redial after pool invalidation.
    let err = GrpcProxyError::backend_unavailable(
        ferrum_edge::proxy::grpc_proxy::GrpcBackendUnavailableKind::DispatchCanceled,
        "Backend error: canceled".into(),
    );
    let class = classify_grpc_proxy_error(&err);
    assert_eq!(class, ErrorClass::ConnectionPoolError);
    assert!(
        ferrum_edge::proxy::grpc_proxy::GrpcBackendUnavailableKind::DispatchCanceled
            .is_connect_class()
    );
    assert!(
        !ferrum_edge::retry::request_reached_wire(class),
        "DispatchCanceled must be pre-wire so buffered unary RPCs retry on \
         pooled-sender GOAWAY races"
    );
}

#[test]
fn test_grpc_kind_is_connect_class_partitions_correctly() {
    use ferrum_edge::proxy::grpc_proxy::GrpcBackendUnavailableKind as K;
    // Pre-wire (safe to replay regardless of method idempotency): retry loops
    // include these in the connect-failure matcher.
    for kind in [
        K::DnsResolution,
        K::Connect,
        K::TlsHandshake,
        K::H2Handshake,
        K::H2cHandshake,
        K::ProtocolMismatch,
        K::ProtocolUnproven,
        K::InvalidServerName,
        K::DispatchCanceled,
        K::ProtocolNack,
        K::TrustWithdrawn,
        K::MaxConnections,
    ] {
        assert!(
            kind.is_connect_class(),
            "{kind:?} must be classified as a connect-class kind"
        );
    }
    // Post-wire: retry loops must EXCLUDE this from the connect-failure
    // matcher so retry_on_methods governs replay decisions.
    for kind in [K::BackendRequest, K::ResponseBody] {
        assert!(
            !kind.is_connect_class(),
            "{kind:?} is post-handshake — must not be a connect-class kind"
        );
    }
}

#[test]
fn test_every_connect_class_kind_classifies_as_pre_wire() {
    // STRUCTURAL CONTRACT: `is_connect_class()` and the unified
    // `request_reached_wire` boundary must agree for every variant. If a
    // kind is in the connect-class predicate (gRPC retry loops fire
    // `retry_on_connect_failure` for it), its classified `ErrorClass` MUST
    // satisfy `!request_reached_wire(class)` — otherwise the retry path
    // bypasses `retry_on_methods` for a post-wire failure and could replay
    // non-idempotent POSTs.
    //
    // This test enumerates EVERY `GrpcBackendUnavailableKind` variant via
    // an exhaustive match — adding a new variant is a compile error here
    // until you decide its connect-class membership AND its classified
    // ErrorClass, in lockstep.
    use ferrum_edge::proxy::grpc_proxy::GrpcBackendUnavailableKind as K;
    let all_kinds = [
        K::DnsResolution,
        K::Connect,
        K::TlsHandshake,
        K::H2Handshake,
        K::H2cHandshake,
        K::ProtocolMismatch,
        K::ProtocolUnproven,
        K::InvalidServerName,
        K::BackendRequest,
        K::ResponseBody,
        K::DispatchCanceled,
        K::ProtocolNack,
        K::MaxConnections,
    ];
    // Compile-time exhaustiveness: if a new variant is added, this match
    // forces an update before tests can compile.
    for kind in all_kinds {
        let _exhaustive: () = match kind {
            K::DnsResolution
            | K::Connect
            | K::TlsHandshake
            | K::H2Handshake
            | K::H2cHandshake
            | K::ProtocolMismatch
            | K::ProtocolUnproven
            | K::InvalidServerName
            | K::BackendRequest
            | K::ResponseBody
            | K::DispatchCanceled
            | K::ProtocolNack
            | K::TrustWithdrawn
            | K::MaxConnections => (),
        };
        let err = GrpcProxyError::backend_unavailable(kind, format!("{kind:?} test"));
        let class = classify_grpc_proxy_error(&err);
        if kind.is_connect_class() {
            assert!(
                !ferrum_edge::retry::request_reached_wire(class),
                "{kind:?} is connect-class but classified as {class:?} \
                 (request_reached_wire={}); the retry-loop predicate would \
                 fire retry_on_connect_failure for a post-wire failure",
                ferrum_edge::retry::request_reached_wire(class),
            );
        } else {
            assert!(
                ferrum_edge::retry::request_reached_wire(class),
                "{kind:?} is NOT connect-class but classified as {class:?} \
                 (request_reached_wire=false); operators expect post-wire \
                 classes for non-connect kinds — connect-class membership \
                 may need updating",
            );
        }
    }
}

#[test]
fn test_grpc_classifier_ignores_substring_drift_in_message() {
    // Regression: the legacy substring-matching classifier returned
    // `TlsError` for ANY message containing "TLS handshake failed", even when
    // attached to the wrong kind. The typed classifier must read the kind,
    // not the message — so a Connect kind with an arbitrarily-worded
    // message still classifies as ConnectionRefused.
    let err = GrpcProxyError::backend_unavailable(
        ferrum_edge::proxy::grpc_proxy::GrpcBackendUnavailableKind::Connect,
        // Adversarial wording mentioning "TLS" and "handshake" — must NOT
        // mislead the typed classifier.
        "Connection failed: TLS handshake failed by accident".into(),
    );
    assert_eq!(
        classify_grpc_proxy_error(&err),
        ErrorClass::ConnectionRefused,
        "typed kind must override misleading message wording"
    );
}

#[test]
fn test_grpc_internal_error_classified() {
    let err = GrpcProxyError::Internal("Failed to read client cert from /path: not found".into());
    assert_eq!(classify_grpc_proxy_error(&err), ErrorClass::RequestError);
}

#[test]
fn test_grpc_response_too_large_classified_as_backend_failure() {
    // F04 (PR #1408): an oversized BACKEND response body is
    // GrpcProxyError::ResponseTooLarge — distinct from the oversized CLIENT
    // request (ResourceExhausted, classified as a client-side RequestError).
    // It must classify as ResponseBodyTooLarge so the circuit breaker treats it
    // as a backend failure (502), mirroring the HTTP path, rather than a neutral
    // client-side outcome.
    let err = GrpcProxyError::ResponseTooLarge(
        "gRPC response payload size exceeds maximum of 1024 bytes".into(),
    );
    assert_eq!(
        classify_grpc_proxy_error(&err),
        ErrorClass::ResponseBodyTooLarge
    );
}

// --- classify_boxed_error tests (WebSocket / generic errors) ---

// The substring fallback is phase-gated like the typed walk (issues #4536,
// #7213): the error TEXT is not phase evidence, so the pre-wire verdicts are
// issued only through the setup-phase entry point and the post-connect entry
// point maps them to their post-wire twins.

#[test]
fn test_boxed_error_connect_timeout() {
    let err: Box<dyn std::error::Error + Send + Sync> =
        "WebSocket backend connect timeout (5000ms) for proxy ws-1".into();
    assert_eq!(
        classify_boxed_setup_error(err.as_ref()),
        ErrorClass::ConnectionTimeout
    );
    assert_eq!(
        classify_boxed_error(err.as_ref()),
        ErrorClass::ReadWriteTimeout
    );
}

#[test]
fn test_boxed_error_timed_out() {
    let err: Box<dyn std::error::Error + Send + Sync> = "operation timed out".into();
    assert_eq!(
        classify_boxed_setup_error(err.as_ref()),
        ErrorClass::ConnectionTimeout
    );
    let post = classify_boxed_error(err.as_ref());
    assert_eq!(post, ErrorClass::ReadWriteTimeout);
    assert!(ferrum_edge::retry::request_reached_wire(post));
}

#[test]
fn test_boxed_error_connection_refused() {
    let err: Box<dyn std::error::Error + Send + Sync> = "Connection refused (os error 111)".into();
    assert_eq!(
        classify_boxed_setup_error(err.as_ref()),
        ErrorClass::ConnectionRefused
    );
    let post = classify_boxed_error(err.as_ref());
    assert_eq!(
        post,
        ErrorClass::ConnectionReset,
        "a stringified ECONNREFUSED after the connect phase (an ICMP port-unreachable \
         on a connected UDP socket) must not read as a pre-wire refusal"
    );
    assert!(ferrum_edge::retry::request_reached_wire(post));
}

#[test]
fn test_boxed_error_tls() {
    let err: Box<dyn std::error::Error + Send + Sync> =
        "TLS handshake failed: certificate verify failed".into();
    assert_eq!(
        classify_boxed_setup_error(err.as_ref()),
        ErrorClass::TlsError
    );
    assert_eq!(
        classify_boxed_error(err.as_ref()),
        ErrorClass::ConnectionReset
    );
}

#[test]
fn test_boxed_error_dns() {
    let err: Box<dyn std::error::Error + Send + Sync> =
        "failed to lookup address information: Name or service not known".into();
    assert_eq!(
        classify_boxed_error(err.as_ref()),
        ErrorClass::DnsLookupError
    );
}

#[test]
fn test_boxed_error_connection_reset() {
    let err: Box<dyn std::error::Error + Send + Sync> = "connection reset by peer".into();
    assert_eq!(
        classify_boxed_error(err.as_ref()),
        ErrorClass::ConnectionReset
    );
}

#[test]
fn test_boxed_error_broken_pipe() {
    let err: Box<dyn std::error::Error + Send + Sync> = "broken pipe".into();
    assert_eq!(
        classify_boxed_error(err.as_ref()),
        ErrorClass::ConnectionClosed
    );
}

#[test]
fn test_boxed_error_unknown_fallback() {
    let err: Box<dyn std::error::Error + Send + Sync> = "some unknown error".into();
    assert_eq!(classify_boxed_error(err.as_ref()), ErrorClass::RequestError);
}

// ── Port exhaustion (EADDRNOTAVAIL) classification ─────────────────

#[test]
fn test_is_port_exhaustion_with_io_error_linux() {
    // OS error 99 is EADDRNOTAVAIL on Linux
    let io_err = std::io::Error::from_raw_os_error(99);
    assert!(ferrum_edge::retry::is_port_exhaustion(&io_err));
}

#[test]
fn test_is_port_exhaustion_with_io_error_macos() {
    // OS error 49 is EADDRNOTAVAIL on macOS/BSD
    let io_err = std::io::Error::from_raw_os_error(49);
    assert!(ferrum_edge::retry::is_port_exhaustion(&io_err));
}

#[test]
fn test_is_port_exhaustion_false_for_connection_refused() {
    // OS error 111 is ECONNREFUSED on Linux
    let io_err = std::io::Error::from_raw_os_error(111);
    assert!(!ferrum_edge::retry::is_port_exhaustion(&io_err));
}

#[test]
fn test_is_port_exhaustion_false_for_generic_error() {
    let err = std::io::Error::other("something else");
    assert!(!ferrum_edge::retry::is_port_exhaustion(&err));
}

#[test]
fn test_is_port_exhaustion_message_linux() {
    assert!(ferrum_edge::retry::is_port_exhaustion_message(
        "Connection failed: Cannot assign requested address (os error 99)"
    ));
}

#[test]
fn test_is_port_exhaustion_message_macos() {
    assert!(ferrum_edge::retry::is_port_exhaustion_message(
        "Connection failed: Can't assign requested address (os error 49)"
    ));
}

#[test]
fn test_is_port_exhaustion_message_text() {
    assert!(ferrum_edge::retry::is_port_exhaustion_message(
        "address not available"
    ));
}

#[test]
fn test_is_port_exhaustion_message_false() {
    assert!(!ferrum_edge::retry::is_port_exhaustion_message(
        "Connection refused"
    ));
}

#[test]
fn test_grpc_port_exhaustion_classified() {
    // Port exhaustion is detected via either typed io::Error source walk
    // OR the message-substring fallback. This test exercises the message
    // path (no typed source attached).
    let err = GrpcProxyError::backend_unavailable(
        ferrum_edge::proxy::grpc_proxy::GrpcBackendUnavailableKind::Connect,
        "Connection failed: Can't assign requested address (os error 99)".into(),
    );
    assert_eq!(classify_grpc_proxy_error(&err), ErrorClass::PortExhaustion);
}

#[test]
fn test_grpc_port_exhaustion_via_typed_source() {
    // The typed io::Error attached as a source must be discoverable by the
    // chain walker even when the message has no port-exhaustion wording.
    let io_err = std::io::Error::from_raw_os_error(99);
    let err = GrpcProxyError::backend_unavailable_with_source(
        ferrum_edge::proxy::grpc_proxy::GrpcBackendUnavailableKind::Connect,
        "Connection failed".into(),
        io_err,
    );
    assert_eq!(
        classify_grpc_proxy_error(&err),
        ErrorClass::PortExhaustion,
        "typed io::Error source must drive port-exhaustion classification"
    );
}

#[test]
fn test_boxed_error_port_exhaustion_linux() {
    let err: Box<dyn std::error::Error + Send + Sync> =
        "Backend connect failed: Can't assign requested address (os error 99)".into();
    assert_eq!(
        classify_boxed_setup_error(err.as_ref()),
        ErrorClass::PortExhaustion
    );
    // Only a dial can exhaust ephemeral ports: the same text after the
    // connect phase is not claimed as the pre-wire class.
    let post = classify_boxed_error(err.as_ref());
    assert_ne!(post, ErrorClass::PortExhaustion);
    assert!(ferrum_edge::retry::request_reached_wire(post));
}

#[test]
fn test_boxed_error_port_exhaustion_macos() {
    let err: Box<dyn std::error::Error + Send + Sync> =
        "Backend connect failed: Can't assign requested address (os error 49)".into();
    assert_eq!(
        classify_boxed_setup_error(err.as_ref()),
        ErrorClass::PortExhaustion
    );
    let post = classify_boxed_error(err.as_ref());
    assert_ne!(post, ErrorClass::PortExhaustion);
    assert!(ferrum_edge::retry::request_reached_wire(post));
}

#[test]
fn test_port_exhaustion_display() {
    assert_eq!(format!("{}", ErrorClass::PortExhaustion), "port_exhaustion");
}

#[test]
fn test_is_port_exhaustion_with_io_error_windows() {
    // OS error 10049 is WSAEADDRNOTAVAIL on Windows
    let io_err = std::io::Error::from_raw_os_error(10049);
    assert!(ferrum_edge::retry::is_port_exhaustion(&io_err));
}

#[test]
fn test_is_port_exhaustion_message_windows() {
    assert!(ferrum_edge::retry::is_port_exhaustion_message(
        "Connection failed: address not available (os error 10049)"
    ));
}

#[test]
fn test_grpc_dns_failure_classified_as_dns_error() {
    // The H2/gRPC pools attach DnsResolution kind when dns_cache.resolve()
    // fails — the typed kind drives classification regardless of message
    // wording.
    let err = GrpcProxyError::backend_unavailable(
        ferrum_edge::proxy::grpc_proxy::GrpcBackendUnavailableKind::DnsResolution,
        "DNS resolution failed for backend.example.com: no record found".into(),
    );
    assert_eq!(classify_grpc_proxy_error(&err), ErrorClass::DnsLookupError);
}

// -- classify_body_error ------------------------------------------------------
// Covers the streaming-response-body error path. The classifier must return
// (ErrorClass, client_disconnected) where the second field is used by the
// deferred logger to populate `TransactionSummary.client_disconnected`.

#[test]
fn test_classify_body_error_broken_pipe_is_backend_close() {
    // classify_body_error is called from ProxyBody::poll_frame on the backend
    // response body, so a BrokenPipe there means the backend closed — not the
    // client. client_disconnected must remain false.
    let io_err = std::io::Error::new(std::io::ErrorKind::BrokenPipe, "backend went away");
    let (class, disconnected) = classify_body_error(&io_err);
    assert_eq!(class, ErrorClass::ConnectionClosed);
    assert!(!disconnected);
}

#[test]
fn test_classify_body_error_connection_reset_is_backend_close() {
    let io_err = std::io::Error::new(std::io::ErrorKind::ConnectionReset, "backend RST");
    let (class, disconnected) = classify_body_error(&io_err);
    assert_eq!(class, ErrorClass::ConnectionClosed);
    assert!(!disconnected);
}

#[test]
fn test_classify_body_error_connection_aborted_is_backend_close() {
    let io_err = std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "backend aborted");
    let (class, disconnected) = classify_body_error(&io_err);
    assert_eq!(class, ErrorClass::ConnectionClosed);
    assert!(!disconnected);
}

#[test]
fn test_classify_body_error_hyper_canceled_is_client_disconnect() {
    // hyper::Error::is_canceled / is_incomplete_message are the signals that
    // unambiguously identify a client abort. We can't construct a real
    // hyper::Error here, but the string-fallback path has a "canceled" branch
    // that also maps to ConnectionClosed. Per the updated classifier, the
    // string fallback stays false too — only typed hyper::Error can set
    // client_disconnected=true, which is exercised in integration tests.
    let err: Box<dyn std::error::Error + Send + Sync> = "request canceled by caller".into();
    let (class, disconnected) = classify_body_error(&*err);
    assert_eq!(class, ErrorClass::ConnectionClosed);
    assert!(!disconnected);
}

#[test]
fn test_classify_body_error_timed_out_is_not_client_disconnect() {
    let io_err = std::io::Error::new(std::io::ErrorKind::TimedOut, "backend read timeout");
    let (class, disconnected) = classify_body_error(&io_err);
    assert_eq!(class, ErrorClass::ReadWriteTimeout);
    assert!(!disconnected);
}

#[test]
fn test_classify_body_error_unknown_defaults_to_request_error() {
    #[derive(Debug)]
    struct DummyErr;
    impl std::fmt::Display for DummyErr {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "some unrelated failure")
        }
    }
    impl std::error::Error for DummyErr {}
    let err = DummyErr;
    let (class, disconnected) = classify_body_error(&err);
    assert_eq!(class, ErrorClass::RequestError);
    assert!(!disconnected);
}

#[test]
fn test_classify_body_error_string_fallback_broken_pipe() {
    // Box<dyn Error> constructed from a string — no downcastable io::Error,
    // but the message still indicates a broken pipe and should classify
    // as ConnectionClosed. client_disconnected stays false: a string-only
    // error cannot prove the client was the disconnecting side.
    let err: Box<dyn std::error::Error + Send + Sync> = "hyper::Error(Io, kind: BrokenPipe)".into();
    let (class, disconnected) = classify_body_error(&*err);
    assert_eq!(class, ErrorClass::ConnectionClosed);
    assert!(!disconnected);
}

#[test]
fn test_classify_body_error_string_fallback_protocol_error() {
    let err: Box<dyn std::error::Error + Send + Sync> =
        "h2::Error { kind: GOAWAY(INTERNAL_ERROR) }".into();
    let (class, disconnected) = classify_body_error(&*err);
    assert_eq!(class, ErrorClass::ProtocolError);
    assert!(!disconnected);
}

#[test]
fn test_classify_body_error_response_size_limit_is_explicit() {
    // SizeLimitedStreamingResponse emits this literal message when the backend
    // exceeds max_response_body_size_bytes mid-stream. Must classify as
    // ResponseBodyTooLarge, not the generic RequestError fallback, so
    // policy-enforced truncations are distinguishable in metrics.
    let err: Box<dyn std::error::Error + Send + Sync> = "response body exceeds maximum size".into();
    let (class, disconnected) = classify_body_error(&*err);
    assert_eq!(class, ErrorClass::ResponseBodyTooLarge);
    assert!(!disconnected);
}

#[test]
fn test_classify_body_error_bare_canceled_is_not_client_disconnect() {
    let err: Box<dyn std::error::Error + Send + Sync> = "H2 stream canceled by peer".into();
    let (class, disconnected) = classify_body_error(&*err);
    assert_eq!(class, ErrorClass::ConnectionClosed);
    assert!(!disconnected);
}

#[test]
fn test_classify_body_error_client_canceled_token_is_client_disconnect() {
    let err: Box<dyn std::error::Error + Send + Sync> = "request canceled by client".into();
    let (class, disconnected) = classify_body_error(&*err);
    assert_eq!(class, ErrorClass::ClientDisconnect);
    assert!(disconnected);
}

#[test]
fn test_classify_body_error_walks_source_chain_to_io_error() {
    // Wrap an io::Error in a custom error with a `source()` chain — the
    // classifier should walk the chain and find the BrokenPipe underneath.
    #[derive(Debug)]
    struct Wrapper(std::io::Error);
    impl std::fmt::Display for Wrapper {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "wrapped: {}", self.0)
        }
    }
    impl std::error::Error for Wrapper {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.0)
        }
    }
    let wrapped = Wrapper(std::io::Error::new(
        std::io::ErrorKind::BrokenPipe,
        "peer closed",
    ));
    let (class, disconnected) = classify_body_error(&wrapped);
    assert_eq!(class, ErrorClass::ConnectionClosed);
    assert!(!disconnected);
}

// A backend RST_STREAM after response DATA reaches the body classifier as
// `hyper::Error(Body)` wrapping a remote `h2::Error`. Its text matches no string
// fallback token, so only the typed h2 arm keeps it from becoming a
// `RequestError` that circuit breaker and passive health bank as a success.
mod h2_body_reset_classification {
    use super::*;
    use bytes::Bytes;
    use ferrum_edge::_test_support::proxy_body_streaming_for_test;
    use ferrum_edge::proxy::body::ProxyBodyError;
    use http_body_util::{BodyExt, Empty, StreamBody};
    use hyper::client::conn::http2 as h2_client;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use tokio::sync::oneshot;

    const RESET_WAIT: Duration = Duration::from_secs(5);

    /// An upload that never ends.
    type OpenUpload = StreamBody<
        futures_util::stream::Pending<Result<http_body::Frame<Bytes>, std::convert::Infallible>>,
    >;

    /// Serve one H2 response that sends `partial` and then resets with
    /// `reason`, and return the client body once it has yielded that DATA
    /// frame. The reset is all that is left in it. The sender keeps the
    /// connection open.
    async fn body_before_remote_reset(
        reason: h2::Reason,
    ) -> (h2_client::SendRequest<Empty<Bytes>>, hyper::body::Incoming) {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (data_seen_tx, data_seen_rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io)
                .await
                .expect("h2 server handshake");
            let Some(Ok((_request, mut respond))) = conn.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut stream = respond
                    .send_response(http::Response::new(()), false)
                    .expect("response headers");
                stream
                    .send_data(Bytes::from_static(b"partial"), false)
                    .expect("partial DATA");
                // Reset only after the client holds the DATA frame, so the
                // reset cannot discard it while still queued.
                let _ = data_seen_rx.await;
                stream.send_reset(reason);
            });
            // Keep driving the connection until the client goes away.
            while conn.accept().await.is_some() {}
        });

        let io = TokioIo::new(client_io);
        let handshake = h2_client::handshake::<_, _, Empty<Bytes>>(TokioExecutor::new(), io);
        let (mut sender, connection) = handshake.await.expect("h2 client handshake");
        tokio::spawn(connection);
        let request = hyper::Request::builder()
            .uri("http://backend.test/")
            .body(Empty::<Bytes>::new())
            .expect("request");
        let response = sender
            .send_request(request)
            .await
            .expect("response headers");
        let mut body = response.into_body();
        let first = body
            .frame()
            .await
            .expect("partial DATA frame")
            .expect("partial DATA");
        assert_eq!(
            first.data_ref().map(|data| data.as_ref()),
            Some(&b"partial"[..])
        );
        let _ = data_seen_tx.send(());
        (sender, body)
    }

    #[tokio::test]
    async fn remote_reset_mid_body_is_a_backend_protocol_error() {
        // `NO_ERROR` included: hyper masked it as a clean end of body up to
        // 1.13.0, so a response the backend cut short passed for a complete one.
        for reason in [
            h2::Reason::NO_ERROR,
            h2::Reason::CANCEL,
            h2::Reason::INTERNAL_ERROR,
        ] {
            let result = tokio::time::timeout(RESET_WAIT, async {
                let (_sender, mut body) = body_before_remote_reset(reason).await;
                body.frame().await
            })
            .await
            .expect("remote reset must reach the client body");
            let err = match result {
                Some(Err(err)) => err,
                other => panic!("{reason:?}: expected a body error, got {other:?}"),
            };
            let h2_err = std::error::Error::source(&err)
                .and_then(|source| source.downcast_ref::<h2::Error>())
                .expect("hyper body error carries the h2 error");
            assert!(h2_err.is_reset() && h2_err.is_remote(), "{reason:?}");
            assert_eq!(h2_err.reason(), Some(reason));

            let (class, disconnected) = classify_body_error(&err);
            assert_eq!(class, ErrorClass::ProtocolError, "{reason:?}");
            assert!(!disconnected, "{reason:?}");

            // The same error boxed the way the streaming adapters hand it on.
            let boxed: Box<dyn std::error::Error + Send + Sync> = Box::new(err);
            let (class, disconnected) = classify_body_error(&*boxed);
            assert_eq!(class, ErrorClass::ProtocolError, "{reason:?}");
            assert!(!disconnected, "{reason:?}");

            // And as the error of a buffered native gRPC response.
            let buffered = GrpcProxyError::BackendUnavailable {
                kind: ferrum_edge::proxy::grpc_proxy::GrpcBackendUnavailableKind::ResponseBody,
                message: "reading the response body".to_string(),
                source: Some(boxed),
            };
            assert_eq!(
                classify_grpc_proxy_error(&buffered),
                ErrorClass::ProtocolError,
                "{reason:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_complete_early_response_is_not_failed_by_its_no_error_reset() {
        // RFC 9113 §8.1: a server that answered in full may stop the client's
        // upload with RST_STREAM(NO_ERROR). h2 sends that reset when the server
        // drops the stream of an unread upload after its END_STREAM.
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io)
                .await
                .expect("h2 server handshake");
            let Some(Ok((request, mut respond))) = conn.accept().await else {
                return;
            };
            let mut stream = respond
                .send_response(http::Response::new(()), false)
                .expect("response headers");
            stream
                .send_data(Bytes::from_static(b"complete"), true)
                .expect("final DATA");
            drop((request, respond, stream));
            while conn.accept().await.is_some() {}
        });

        let io = TokioIo::new(client_io);
        let handshake = h2_client::handshake::<_, _, OpenUpload>(TokioExecutor::new(), io);
        let (mut sender, connection) = handshake.await.expect("h2 client handshake");
        tokio::spawn(connection);
        let request = hyper::Request::builder()
            .method("POST")
            .uri("http://backend.test/upload")
            .body(StreamBody::new(futures_util::stream::pending()))
            .expect("request");
        let collected = tokio::time::timeout(RESET_WAIT, async {
            let response = sender.send_request(request).await.expect("response head");
            response.into_body().collect().await
        })
        .await
        .expect("the complete response must end")
        .expect("a reset after END_STREAM is not a body error");
        assert_eq!(collected.to_bytes(), Bytes::from_static(b"complete"));
    }

    #[tokio::test]
    async fn a_cut_response_never_relays_no_error_to_the_client() {
        // hyper resets the client's HTTP/2 stream with the h2 reason in the
        // response body's error. `NO_ERROR` there would tell the client that
        // the truncated response was complete.
        for (reason, relayed) in [
            (h2::Reason::NO_ERROR, h2::Reason::INTERNAL_ERROR),
            (h2::Reason::CANCEL, h2::Reason::CANCEL),
        ] {
            let (_sender, backend_body) =
                tokio::time::timeout(RESET_WAIT, body_before_remote_reset(reason))
                    .await
                    .expect("response body");
            let backend_body = backend_body.map_err(|error| Box::new(error) as ProxyBodyError);
            let mut body = proxy_body_streaming_for_test(Box::pin(backend_body));
            let error = tokio::time::timeout(RESET_WAIT, body.frame())
                .await
                .expect("the reset must reach the client-visible body")
                .expect("not a clean end")
                .expect_err("not a frame");
            let mut source: Option<&(dyn std::error::Error + 'static)> = Some(&*error);
            let mut found = None;
            while let Some(node) = source {
                if let Some(h2_err) = node.downcast_ref::<h2::Error>() {
                    found = h2_err.reason();
                    break;
                }
                source = node.source();
            }
            assert_eq!(found, Some(relayed), "{reason:?}: {error:?}");
        }
    }

    #[test]
    fn gateway_originated_h2_reason_is_not_charged_to_the_backend() {
        // `h2::Error::from(Reason)` is how the upload pump relays a client
        // CANCEL. It is neither received from nor caused by the backend.
        #[derive(Debug)]
        struct Wrapper(h2::Error);
        impl std::fmt::Display for Wrapper {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "error reading a body from connection")
            }
        }
        impl std::error::Error for Wrapper {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }
        for reason in [
            h2::Reason::CANCEL,
            h2::Reason::INTERNAL_ERROR,
            h2::Reason::NO_ERROR,
        ] {
            let wrapped = Wrapper(h2::Error::from(reason));
            let (class, disconnected) = classify_body_error(&wrapped);
            assert_eq!(class, ErrorClass::RequestError, "{reason:?}");
            assert!(!disconnected, "{reason:?}");
        }
    }
}

// Who caused an HTTP/2 reset decides whether it is a backend failure (issue
// #6022, #6028 review R2-1 and R2-4).
//
// R2-4: when the gateway's request body fails (a relayed client reset, an
// authorization expiry, a size refusal), hyper resets the BACKEND stream with
// the reason it finds in that error. The upload adapters yield a bare CANCEL
// (`h2_upload_reset_error`), so the backend sees `RST_STREAM(CANCEL)`. h2
// records that reset as user-initiated, and neither the streaming nor the
// reqwest classifier may charge it to the backend.
//
// R2-1: a reset the BACKEND sends before the response headers, or while a
// buffered body is read, is `ProtocolError` on the reqwest classifier exactly as
// on the streaming one, and stays post-wire so `retry_on_connect_failure` never
// replays it.
mod h2_reset_origin_classification {
    use super::*;
    use bytes::Bytes;
    use ferrum_edge::retry::{classify_reqwest_error, request_reached_wire};
    use futures_util::{Stream, StreamExt};
    use http_body::Frame;
    use http_body_util::StreamBody;
    use hyper::client::conn::http2 as h2_client;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use std::pin::Pin;
    use tokio::sync::oneshot;

    type BoxError = Box<dyn std::error::Error + Send + Sync>;
    type ByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, BoxError>> + Send>>;
    type FrameStream = Pin<Box<dyn Stream<Item = Result<Frame<Bytes>, BoxError>> + Send>>;

    /// The classes the deferred dispatch charges to the backend once the
    /// request reached the wire (`error_class_is_post_wire_backend_failure`).
    fn charged_post_wire(class: ErrorClass) -> bool {
        matches!(
            class,
            ErrorClass::ReadWriteTimeout
                | ErrorClass::ConnectionReset
                | ErrorClass::ConnectionClosed
                | ErrorClass::ProtocolError
                | ErrorClass::ResponseBodyTooLarge
        )
    }

    /// Neither charged as a post-wire backend failure nor pre-wire (which the
    /// circuit breaker would record as a connection failure).
    fn assert_not_charged_to_backend(class: ErrorClass, case: &str) {
        assert!(
            !charged_post_wire(class),
            "{case}: a gateway-initiated reset was charged to the backend as {class:?}"
        );
        assert!(
            request_reached_wire(class),
            "{case}: a gateway-initiated reset must not look pre-wire: {class:?}"
        );
    }

    /// One upload DATA frame, then the bare CANCEL the gateway's upload
    /// adapters yield (`h2_upload_reset_error`) once `fail` fires.
    fn failing_upload(fail: oneshot::Receiver<()>) -> ByteStream {
        let first =
            futures_util::stream::once(async { Ok::<_, BoxError>(Bytes::from_static(b"partial")) });
        let failure = futures_util::stream::once(async move {
            let _ = fail.await;
            Err::<Bytes, BoxError>(h2::Error::from(h2::Reason::CANCEL).into())
        });
        Box::pin(first.chain(failure))
    }

    /// How the backend saw the upload end after its first DATA frame.
    #[derive(Debug)]
    enum UploadEnd {
        Reset(h2::Reason),
        EndStream,
        // Only read through `Debug` in assertion messages.
        Other(#[allow(dead_code)] String),
    }

    /// Serve one HTTP/2 stream on `io` that never answers: read the first
    /// request DATA frame, fire `data_seen`, and report how the upload ended.
    /// The connection keeps running afterwards, so the client's own reset (and
    /// not a closed connection) is what ends its request.
    async fn observe_upload<T>(io: T, data_seen: oneshot::Sender<()>) -> UploadEnd
    where
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let mut conn = h2::server::handshake(io)
            .await
            .expect("h2 server handshake");
        let Some(Ok((request, respond))) = conn.accept().await else {
            return UploadEnd::Other("no request stream".into());
        };
        tokio::spawn(async move { while conn.accept().await.is_some() {} });
        let mut body = request.into_body();
        let end = match body.data().await {
            Some(Ok(data)) => {
                let _ = body.flow_control().release_capacity(data.len());
                let _ = data_seen.send(());
                match body.data().await {
                    None => UploadEnd::EndStream,
                    Some(Err(err)) if err.is_reset() => match err.reason() {
                        Some(reason) => UploadEnd::Reset(reason),
                        None => UploadEnd::Other(err.to_string()),
                    },
                    Some(Err(err)) => UploadEnd::Other(err.to_string()),
                    Some(Ok(more)) => UploadEnd::Other(format!("unexpected DATA: {more:?}")),
                }
            }
            other => UploadEnd::Other(format!("first upload frame: {other:?}")),
        };
        drop(respond);
        end
    }

    async fn assert_backend_saw_cancel(observer: tokio::task::JoinHandle<UploadEnd>) {
        let end = tokio::time::timeout(Duration::from_secs(5), observer)
            .await
            .expect("the backend must observe the upload end")
            .expect("observer task");
        assert!(
            matches!(end, UploadEnd::Reset(h2::Reason::CANCEL)),
            "the backend must see RST_STREAM(CANCEL), never END_STREAM: {end:?}"
        );
    }

    #[tokio::test]
    async fn gateway_initiated_backend_reset_is_not_charged_to_the_backend() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (data_seen_tx, data_seen_rx) = oneshot::channel();
        let observer = tokio::spawn(observe_upload(server_io, data_seen_tx));

        let io = TokioIo::new(client_io);
        let handshake =
            h2_client::handshake::<_, _, StreamBody<FrameStream>>(TokioExecutor::new(), io);
        let (mut sender, connection) = handshake.await.expect("h2 client handshake");
        tokio::spawn(connection);
        let frames: FrameStream =
            Box::pin(failing_upload(data_seen_rx).map(|r| r.map(Frame::data)));
        let request = hyper::Request::builder()
            .method("POST")
            .uri("http://backend.test/upload")
            .body(StreamBody::new(frames))
            .expect("request");
        let err = tokio::time::timeout(Duration::from_secs(5), sender.send_request(request))
            .await
            .expect("the gateway's reset must end the request")
            .expect_err("the backend never answers");
        assert_backend_saw_cancel(observer).await;

        // Whatever h2 error hyper hands back is the gateway's own reset.
        let mut source: Option<&(dyn std::error::Error + 'static)> = Some(&err);
        while let Some(node) = source {
            if let Some(h2_err) = node.downcast_ref::<h2::Error>() {
                assert!(
                    !h2_err.is_remote() && !h2_err.is_library(),
                    "the reset must be recorded as gateway-initiated: {h2_err:?}"
                );
            }
            source = node.source();
        }
        let (class, _) = classify_body_error(&err);
        assert_not_charged_to_backend(class, "classify_body_error");
        let boxed: BoxError = Box::new(err);
        let (class, _) = classify_body_error(&*boxed);
        assert_not_charged_to_backend(class, "classify_body_error (boxed)");
    }

    #[tokio::test]
    async fn gateway_initiated_reset_through_reqwest_is_not_charged_to_the_backend() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let (data_seen_tx, data_seen_rx) = oneshot::channel();
        let observer = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept");
            observe_upload(socket, data_seen_tx).await
        });

        let client = reqwest::Client::builder()
            .no_proxy()
            .http2_prior_knowledge()
            .build()
            .expect("client");
        let send = client
            .post(format!("http://127.0.0.1:{port}/upload"))
            .body(reqwest::Body::wrap_stream(failing_upload(data_seen_rx)))
            .send();
        let err = tokio::time::timeout(Duration::from_secs(5), send)
            .await
            .expect("the gateway's reset must end the request")
            .expect_err("the backend never answers");
        assert_backend_saw_cancel(observer).await;
        assert_not_charged_to_backend(classify_reqwest_error(&err), "classify_reqwest_error");
    }

    /// Serve one HTTP/2 stream that the backend resets with `reason`. With
    /// `after_headers`, the backend first sends response headers and one DATA
    /// frame, then waits for `reset_now` before resetting.
    async fn spawn_resetting_backend(
        reason: h2::Reason,
        after_headers: Option<oneshot::Receiver<()>>,
    ) -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept");
            let mut conn = h2::server::handshake(socket)
                .await
                .expect("h2 server handshake");
            let Some(Ok((_request, mut respond))) = conn.accept().await else {
                return;
            };
            tokio::spawn(async move {
                match after_headers {
                    None => respond.send_reset(reason),
                    Some(reset_now) => {
                        let mut stream = respond
                            .send_response(http::Response::new(()), false)
                            .expect("response headers");
                        stream
                            .send_data(Bytes::from_static(b"partial"), false)
                            .expect("partial DATA");
                        let _ = reset_now.await;
                        stream.send_reset(reason);
                    }
                }
            });
            while conn.accept().await.is_some() {}
        });
        port
    }

    fn h2c_client() -> reqwest::Client {
        reqwest::Client::builder()
            .no_proxy()
            .http2_prior_knowledge()
            .build()
            .expect("client")
    }

    #[tokio::test]
    async fn backend_reset_before_response_headers_is_a_post_wire_protocol_error() {
        for reason in [h2::Reason::CANCEL, h2::Reason::INTERNAL_ERROR] {
            let port = spawn_resetting_backend(reason, None).await;
            let send = h2c_client()
                .post(format!("http://127.0.0.1:{port}/"))
                .body("payload")
                .send();
            let err = tokio::time::timeout(Duration::from_secs(5), send)
                .await
                .expect("the backend reset must end the request")
                .expect_err("the backend reset the stream before headers");
            let class = classify_reqwest_error(&err);
            assert_eq!(class, ErrorClass::ProtocolError, "{reason:?}: {err:?}");
            assert!(
                request_reached_wire(class),
                "{reason:?}: a reset before headers must never be replayed as a connect failure"
            );
            let config = RetryConfig {
                max_retries: 3,
                retryable_status_codes: vec![502],
                retry_on_connect_failure: true,
                ..default_config()
            };
            let response = BackendResponse {
                status_code: 502,
                body: ResponseBody::buffered(Vec::new()),
                headers: HashMap::new(),
                connection_error: !request_reached_wire(class),
                backend_resolved_ip: None,
                error_class: Some(class),
                request_on_wire: true,
                buffered_trailers: None,
            };
            assert!(
                !should_retry(&config, "POST", &response, 0),
                "{reason:?}: a non-idempotent request reset before headers must not be retried"
            );
        }
    }

    #[tokio::test]
    async fn backend_reset_during_a_buffered_body_read_is_a_protocol_error() {
        for reason in [
            h2::Reason::NO_ERROR,
            h2::Reason::CANCEL,
            h2::Reason::INTERNAL_ERROR,
        ] {
            let (reset_now_tx, reset_now_rx) = oneshot::channel();
            let port = spawn_resetting_backend(reason, Some(reset_now_rx)).await;
            let response = tokio::time::timeout(
                Duration::from_secs(5),
                h2c_client().get(format!("http://127.0.0.1:{port}/")).send(),
            )
            .await
            .expect("response headers timeout")
            .expect("response headers");
            let _ = reset_now_tx.send(());
            let err = tokio::time::timeout(Duration::from_secs(5), response.bytes())
                .await
                .expect("the backend reset must end the body")
                .expect_err("the backend reset the stream mid-body");
            assert_eq!(
                classify_reqwest_error(&err),
                ErrorClass::ProtocolError,
                "{reason:?}: {err:?}"
            );
        }
    }
}

// --- Typed StreamSetupError classification (Gap 2 + Gap 4) ---

#[test]
fn test_classify_boxed_error_typed_frontend_tls_error() {
    use ferrum_edge::proxy::stream_error::{StreamSetupError, StreamSetupKind};
    let err: Box<dyn std::error::Error + Send + Sync> = Box::new(StreamSetupError::new(
        StreamSetupKind::FrontendTlsHandshake,
        "from 1.2.3.4:5678",
    ));
    assert_eq!(classify_boxed_error(&*err), ErrorClass::TlsError);
}

#[test]
fn test_classify_boxed_error_typed_backend_dtls_error() {
    use ferrum_edge::proxy::stream_error::{StreamSetupError, StreamSetupKind};
    let err: Box<dyn std::error::Error + Send + Sync> = Box::new(StreamSetupError::new(
        StreamSetupKind::BackendDtlsHandshake,
        ": certificate verify failed",
    ));
    assert_eq!(classify_boxed_error(&*err), ErrorClass::TlsError);
}

#[test]
fn test_classify_boxed_error_typed_dns_lookup() {
    use ferrum_edge::proxy::stream_error::StreamSetupError;
    let err: Box<dyn std::error::Error + Send + Sync> = Box::new(StreamSetupError::dns_lookup(
        "backend.example.com",
        anyhow::Error::from(std::io::Error::other(
            "DNS resolution returned no addresses",
        )),
    ));
    assert_eq!(classify_boxed_error(&*err), ErrorClass::DnsLookupError);
}

/// A resolve refused by the backend egress policy dialed nothing and answered
/// no query. Typing it as a DNS setup error would take precedence over its
/// typed egress marker and silently move it from
/// `dispatch_policy_rejected` (non-retryable, backend-health-neutral) to
/// `dns_lookup_error`, contradicting the neutral circuit-breaker accounting the
/// same call sites already perform.
#[test]
fn test_stream_dns_setup_error_keeps_egress_policy_denials_dispatch_rejected() {
    let denied = ferrum_edge::_test_support::stream_dns_setup_error_for_test(
        "10.0.0.5",
        anyhow::Error::new(ferrum_edge::dns::EgressPolicyDenied::new(
            "literal backend 10.0.0.5 denied by backend egress policy",
        )),
    );
    assert_eq!(
        classify_boxed_error(denied.as_ref()),
        ErrorClass::DispatchPolicyRejected
    );

    // The same wording without the typed marker is a DNS failure: error text
    // is never evidence of a policy denial (issue #7811).
    let spoofed = ferrum_edge::_test_support::stream_dns_setup_error_for_test(
        "10.0.0.5",
        anyhow::anyhow!("literal backend 10.0.0.5 denied by backend egress policy"),
    );
    assert_eq!(
        classify_boxed_error(spoofed.as_ref()),
        ErrorClass::DnsLookupError
    );

    let genuine = ferrum_edge::_test_support::stream_dns_setup_error_for_test(
        "backend.local",
        anyhow::anyhow!("DNS resolution returned no addresses for backend.local"),
    );
    assert_eq!(
        classify_boxed_error(genuine.as_ref()),
        ErrorClass::DnsLookupError
    );
}

#[test]
fn test_classify_boxed_error_live_dns_no_addresses_wording() {
    let err: Box<dyn std::error::Error + Send + Sync> =
        "DNS resolution returned no addresses for backend.local".into();
    assert_eq!(classify_boxed_error(&*err), ErrorClass::DnsLookupError);
}

#[test]
fn test_classify_boxed_error_tls_close_without_notify_is_connection_closed() {
    use ferrum_edge::retry::TLS_CLOSE_WITHOUT_NOTIFY;
    let io_err = std::io::Error::new(
        std::io::ErrorKind::UnexpectedEof,
        format!(
            "peer closed connection {TLS_CLOSE_WITHOUT_NOTIFY}: \
             https://docs.rs/rustls/latest/rustls/manual/_03_howto/index.html#unexpected-eof"
        ),
    );
    assert_eq!(classify_boxed_error(&io_err), ErrorClass::ConnectionClosed);
}

#[test]
fn test_close_notify_eof_wrapping_rustls_stays_connection_closed() {
    // Nearest false-positive to the handshake-rustls → TlsError change
    // (#4051): omitted close_notify is UnexpectedEof whose Display names
    // the rustls teardown, and get_ref() may hold a rustls::Error. The
    // close_notify check must win before handshake-class rustls can steal
    // it as tls_error.
    use ferrum_edge::retry::TLS_CLOSE_WITHOUT_NOTIFY;
    #[derive(Debug)]
    struct CloseNotifyPayload(rustls::Error);
    impl std::fmt::Display for CloseNotifyPayload {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(
                f,
                "peer closed connection {TLS_CLOSE_WITHOUT_NOTIFY}: \
                 https://docs.rs/rustls/latest/rustls/manual/_03_howto/index.html#unexpected-eof"
            )
        }
    }
    impl std::error::Error for CloseNotifyPayload {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.0)
        }
    }
    let io_err = std::io::Error::new(
        std::io::ErrorKind::UnexpectedEof,
        CloseNotifyPayload(rustls::Error::HandshakeNotComplete),
    );
    let class = classify_boxed_error(&io_err);
    assert_eq!(class, ErrorClass::ConnectionClosed);
    assert_ne!(class, ErrorClass::TlsError);
}

#[test]
fn test_classify_boxed_setup_error_handshake_alert_is_tls_error() {
    let rustls_err = rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure);
    assert_eq!(
        classify_boxed_setup_error(&rustls_err),
        ErrorClass::TlsError
    );
}

#[test]
fn test_classify_boxed_error_typed_no_healthy_targets() {
    use ferrum_edge::proxy::stream_error::{StreamSetupError, StreamSetupKind};
    let err: Box<dyn std::error::Error + Send + Sync> = Box::new(StreamSetupError::new(
        StreamSetupKind::NoHealthyTargets,
        "for upstream foo",
    ));
    // RequestError is the umbrella class for gateway-side rejections that
    // weren't TLS/DNS/connect failures. The typed kind is what carries the
    // backend-vs-client attribution downstream.
    assert_eq!(classify_boxed_error(&*err), ErrorClass::RequestError);
}

#[test]
fn test_classify_boxed_error_typed_client_admission_disconnect() {
    use ferrum_edge::proxy::stream_error::{StreamSetupError, StreamSetupKind};
    let err: Box<dyn std::error::Error + Send + Sync> = Box::new(StreamSetupError::new(
        StreamSetupKind::ClientDisconnectedDuringAdmission,
        "TCP",
    ));
    assert_eq!(classify_boxed_error(&*err), ErrorClass::RequestError);
}

#[test]
fn test_classify_boxed_error_typed_sni_admission_refused() {
    // The Display still contains "refused", which the substring fallback
    // maps to ConnectionRefused. The typed kind must win so operators do
    // not treat SNI admission as a backend SYN/RST (issue #4407).
    use ferrum_edge::proxy::stream_error::{StreamSetupError, StreamSetupKind};
    let err: Box<dyn std::error::Error + Send + Sync> = Box::new(StreamSetupError::with_message(
        StreamSetupKind::SniAdmissionRefused,
        "SNI-routed stream listener on port 21582 refused connection (not_tls)",
    ));
    assert_eq!(
        classify_boxed_error(&*err),
        ErrorClass::DispatchPolicyRejected
    );
}

#[test]
fn test_classify_boxed_error_typed_target_transport_required() {
    // This Display also contains "refused", and nothing was dialed: the typed
    // kind must win over the substring fallback here too.
    use ferrum_edge::proxy::stream_error::{StreamSetupError, StreamSetupKind};
    let err: Box<dyn std::error::Error + Send + Sync> =
        Box::new(StreamSetupError::with_colon_detail(
            StreamSetupKind::TargetTransportRequired,
            "10.0.0.10:8080 of upstream orders: HBONE dispatch required for this backend target",
        ));
    assert_eq!(
        classify_boxed_error(&*err),
        ErrorClass::DispatchPolicyRejected
    );
}

#[test]
fn test_classify_boxed_error_typed_kind_survives_anyhow_context() {
    // Construction sites convert StreamSetupError to anyhow::Error via
    // .into() and may further .context(...) it before reaching the cause
    // mapper. The downcast must keep working through both layers.
    use ferrum_edge::proxy::stream_error::{StreamSetupError, StreamSetupKind};
    let original: anyhow::Error = StreamSetupError::new(
        StreamSetupKind::BackendTlsHandshake,
        "to backend.example.com:8443",
    )
    .into();
    let wrapped = original.context("dispatch failed");
    assert_eq!(classify_boxed_error(wrapped.as_ref()), ErrorClass::TlsError);
}

// --- WebSocket graceful close (Gap 3) ---

#[test]
fn test_classify_boxed_error_ws_connection_closed_is_graceful() {
    // RFC 6455 normal closure surfaces as tungstenite::Error::ConnectionClosed.
    // Must classify as GracefulRemoteClose so WS sessions that ended cleanly
    // don't pollute connection-error metrics.
    let err: Box<dyn std::error::Error + Send + Sync> =
        Box::new(tokio_tungstenite::tungstenite::Error::ConnectionClosed);
    assert_eq!(classify_boxed_error(&*err), ErrorClass::GracefulRemoteClose);
}

#[test]
fn test_classify_boxed_error_ws_already_closed_is_graceful() {
    // Writing after a Close frame surfaces as Error::AlreadyClosed —
    // semantically the same orderly close.
    let err: Box<dyn std::error::Error + Send + Sync> =
        Box::new(tokio_tungstenite::tungstenite::Error::AlreadyClosed);
    assert_eq!(classify_boxed_error(&*err), ErrorClass::GracefulRemoteClose);
}

#[test]
fn test_classify_boxed_error_ws_protocol_error_is_protocol_class() {
    use tokio_tungstenite::tungstenite::error::ProtocolError;
    let err: Box<dyn std::error::Error + Send + Sync> = Box::new(
        tokio_tungstenite::tungstenite::Error::Protocol(ProtocolError::HandshakeIncomplete),
    );
    assert_eq!(classify_boxed_error(&*err), ErrorClass::ProtocolError);
}

#[test]
fn test_classify_boxed_setup_error_ws_io_reset_stays_post_wire() {
    // Regression for the WSS handshake-reset hazard: tokio-tungstenite's
    // `connect_async_tls_with_config` writes and flushes the Upgrade
    // request BEFORE reading the response. If the backend RSTs the
    // connection after receiving the request but before sending a 101,
    // the failure surfaces as `tungstenite::Error::Io(ConnectionReset)`.
    //
    // The hazard: with phase_is_connect=true (WSS dial uses
    // classify_boxed_setup_error), the io::Error walker would override
    // ConnectionReset → ConnectionRefused (pre-wire) per the standard
    // connect-phase RST rule. The WS retry predicate
    // `!request_reached_wire(...)` would then return true and
    // retry_on_connect_failure would replay the already-sent upgrade.
    // The explicit `WsError::Io` arm in the typed walker keeps the
    // io::Error::ConnectionReset → ConnectionReset (post-wire) mapping
    // even when invoked from the setup classifier.
    let io_reset = std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset by peer");
    let err: Box<dyn std::error::Error + Send + Sync> =
        Box::new(tokio_tungstenite::tungstenite::Error::Io(io_reset));
    let class = classify_boxed_setup_error(&*err);
    assert_eq!(
        class,
        ErrorClass::ConnectionReset,
        "tungstenite Io(ConnectionReset) must stay post-wire even via the setup classifier"
    );
    assert!(
        ferrum_edge::retry::request_reached_wire(class),
        "WS handshake-read reset must be post-wire so retry_on_connect_failure \
         doesn't replay the already-sent Upgrade"
    );
}

#[test]
fn test_classify_boxed_setup_error_ws_io_econnrefused_stays_pre_wire() {
    // Counterpart to the reset test: a genuine ECONNREFUSED on initial
    // TCP connect (SYN got RST before any bytes were written) is still
    // pre-wire and should stay retryable as a connect failure. tungstenite
    // wraps this as Error::Io too, but the io::ErrorKind unambiguously
    // identifies the case.
    let io_refused = std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "refused");
    let err: Box<dyn std::error::Error + Send + Sync> =
        Box::new(tokio_tungstenite::tungstenite::Error::Io(io_refused));
    let class = classify_boxed_setup_error(&*err);
    assert_eq!(class, ErrorClass::ConnectionRefused);
    assert!(
        !ferrum_edge::retry::request_reached_wire(class),
        "ECONNREFUSED on initial connect must remain pre-wire \
         so retry_on_connect_failure can replay safely"
    );
}

#[test]
fn test_classify_boxed_error_ws_session_io_errno_stays_post_wire() {
    // Issue #7213: the `WsError::Io` ECONNREFUSED / EADDRNOTAVAIL exceptions
    // are pre-wire only when the CALLER is dialing. On an established
    // WebSocket session (`classify_boxed_error`) the same errno proves
    // nothing about the request and must keep the post-wire twin.
    let refused: Box<dyn std::error::Error + Send + Sync> =
        Box::new(tokio_tungstenite::tungstenite::Error::Io(
            std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "refused"),
        ));
    let post = classify_boxed_error(&*refused);
    assert_eq!(post, ErrorClass::ConnectionReset);
    assert!(ferrum_edge::retry::request_reached_wire(post));

    for raw in [99, 49, 10049] {
        let exhausted: Box<dyn std::error::Error + Send + Sync> = Box::new(
            tokio_tungstenite::tungstenite::Error::Io(std::io::Error::from_raw_os_error(raw)),
        );
        assert_eq!(
            classify_boxed_setup_error(&*exhausted),
            ErrorClass::PortExhaustion,
            "raw_os_error({raw}) during the WebSocket dial is port exhaustion"
        );
        let post = classify_boxed_error(&*exhausted);
        assert_ne!(post, ErrorClass::PortExhaustion);
        assert!(
            ferrum_edge::retry::request_reached_wire(post),
            "raw_os_error({raw}) on a live WebSocket session must be post-wire (got {post:?})"
        );
    }
}

#[test]
fn test_classify_body_error_eaddrnotavail_is_post_wire_backend_failure() {
    // Issue #7213: a body error is post-headers, so EADDRNOTAVAIL there is
    // never a dial's port exhaustion; it is charged as a post-wire reset.
    for raw in [99, 49, 10049] {
        let io_err = std::io::Error::from_raw_os_error(raw);
        let (class, disconnected) = classify_body_error(&io_err);
        assert_eq!(class, ErrorClass::ConnectionReset, "raw_os_error({raw})");
        assert!(!disconnected);
        assert!(ferrum_edge::retry::request_reached_wire(class));
    }
}

#[test]
fn h3_mesh_websocket_invalid_request_target_is_policy_rejection() {
    let err: Box<dyn std::error::Error + Send + Sync> =
        WS_MESH_BACKEND_REQUEST_TARGET_INVALID.into();
    assert_eq!(
        classify_boxed_setup_error(err.as_ref()),
        ErrorClass::DispatchPolicyRejected
    );
}

#[test]
fn test_classify_boxed_error_ws_http_response_is_post_wire_request_error() {
    // The backend received the upgrade request and replied with a non-101
    // response (e.g., 401, 403, 404). Post-wire by definition — request
    // bytes already crossed to the backend's application layer. Classify
    // as RequestError so request_reached_wire == true and the
    // retry-on-connect-failure path does NOT loop forever replaying an
    // upgrade the backend already rejected.
    let response = http::Response::builder()
        .status(401)
        .body(None)
        .expect("valid http response");
    let err: Box<dyn std::error::Error + Send + Sync> = Box::new(
        tokio_tungstenite::tungstenite::Error::Http(Box::new(response)),
    );
    let class = classify_boxed_error(&*err);
    assert_eq!(class, ErrorClass::RequestError);
    assert!(
        ferrum_edge::retry::request_reached_wire(class),
        "WS upgrade rejection (HTTP response from backend) must be post-wire"
    );
    // Setup-phase classifier MUST also keep this post-wire — the WSS dial
    // path uses classify_boxed_setup_error, but a backend-side upgrade
    // rejection is post-wire regardless of phase.
    let setup_class = classify_boxed_setup_error(&*err);
    assert!(
        ferrum_edge::retry::request_reached_wire(setup_class),
        "even via setup classifier, WS Http response is post-wire"
    );
}

// --- Typed rustls and io::Error walks (tightened typed-first classification) ---

#[test]
fn test_classify_boxed_error_post_connect_rustls_is_post_wire() {
    // `classify_boxed_error` calls `classify_typed_chain` with
    // `phase_is_connect=false` because its callers (WebSocket session
    // forwarding, TCP relay mid-stream, response-body classification)
    // are all post-handshake. A *record-layer* rustls error here
    // (decrypt failed, oversized record) MUST classify as a post-wire
    // class so request_reached_wire returns true and
    // `retry_on_connect_failure` does NOT replay non-idempotent
    // requests whose bytes may already have crossed the encrypted
    // channel. Peer-provided alert descriptions are equally ambiguous.
    let err: Box<dyn std::error::Error + Send + Sync> = Box::new(rustls::Error::DecryptError);
    let class = classify_boxed_error(&*err);
    assert_eq!(
        class,
        ErrorClass::ConnectionReset,
        "post-handshake rustls record-layer errors must map to a mid-stream class"
    );
    assert!(
        ferrum_edge::retry::request_reached_wire(class),
        "post-handshake rustls error must be post-wire (got {class:?}); \
         a pre-wire class would let retry_on_connect_failure replay \
         non-idempotent requests already on the wire"
    );
}

#[test]
fn test_classify_boxed_error_post_connect_handshake_alert_is_post_wire() {
    // A peer may send CertificateRequired after processing application data.
    // Without independent handshake-phase evidence the alert is post-wire so
    // retry_on_connect_failure cannot replay a non-idempotent request.
    let alert = rustls::AlertDescription::CertificateRequired;
    let err: Box<dyn std::error::Error + Send + Sync> =
        Box::new(rustls::Error::AlertReceived(alert));
    let class = classify_boxed_error(&*err);
    assert_eq!(class, ErrorClass::ConnectionReset);
    assert!(
        ferrum_edge::retry::request_reached_wire(class),
        "an attacker-controlled alert must not authorize a pre-wire retry"
    );
}

// ── Issue #4536: a peer-supplied alert kind never proves the phase ──────

/// The exact shape from issue #4536: a TLS 1.3 origin that requests a client
/// certificate AFTER reading the request line and the whole POST body (RFC
/// 8446 §4.6.2 post-handshake authentication). rustls has no PHA support, so
/// it raises `InappropriateHandshakeMessage`; an origin that instead sends a
/// fatal alert raises `AlertReceived(_)`. Both are reported with no
/// setup-phase context, and both MUST be post-wire so `should_retry` consults
/// `retryable_methods` (which excludes POST by default) instead of replaying
/// on `retry_on_connect_failure`.
#[test]
fn post_handshake_rustls_alerts_are_post_wire_and_do_not_replay_a_post() {
    let post_handshake_shapes: Vec<rustls::Error> = vec![
        rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure),
        rustls::Error::AlertReceived(rustls::AlertDescription::CertificateRequired),
        rustls::Error::AlertReceived(rustls::AlertDescription::AccessDenied),
        // What rustls returns from `ExpectTraffic::handle` when a TLS 1.3
        // origin sends `CertificateRequest` post-handshake (rustls has no PHA
        // support): only `NewSessionTicket` / `KeyUpdate` are expected there.
        rustls::Error::InappropriateHandshakeMessage {
            expect_types: vec![
                rustls::HandshakeType::NewSessionTicket,
                rustls::HandshakeType::KeyUpdate,
            ],
            got_type: rustls::HandshakeType::CertificateRequest,
        },
    ];

    let config = RetryConfig {
        max_retries: 3,
        retry_on_connect_failure: true,
        ..default_config()
    };

    for shape in post_handshake_shapes {
        let boxed: Box<dyn std::error::Error + Send + Sync> = Box::new(shape.clone());
        let class = classify_boxed_error(&*boxed);
        assert_eq!(
            class,
            ErrorClass::ConnectionReset,
            "{shape:?} carries no phase evidence and must be post-wire"
        );
        assert!(
            ferrum_edge::retry::request_reached_wire(class),
            "{shape:?} must not arm the connect-failure replay"
        );

        // Same error reached through the io wrapper reqwest/tokio-rustls use.
        let io_wrapped: Box<dyn std::error::Error + Send + Sync> = Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            shape.clone(),
        ));
        assert_eq!(
            classify_boxed_error(&*io_wrapped),
            ErrorClass::ConnectionReset,
            "{shape:?} in io::Error::get_ref() must not become pre-wire either"
        );

        // The dispatch paths set `connection_error == !request_reached_wire`,
        // and `should_retry` short-circuits `retryable_methods` on that flag.
        let response = BackendResponse {
            status_code: 502,
            body: ResponseBody::buffered(Vec::new()),
            headers: HashMap::new(),
            connection_error: !ferrum_edge::retry::request_reached_wire(class),
            backend_resolved_ip: None,
            error_class: Some(class),
            request_on_wire: ferrum_edge::retry::request_reached_wire(class),
            buffered_trailers: None,
        };
        assert!(
            !should_retry(&config, "POST", &response, 0),
            "{shape:?} must not replay a fully transmitted POST past \
             retryable_methods (issue #4536)"
        );

        // The SAME error during a known setup phase is still pre-wire, so the
        // #4406 / #4476 mTLS-misconfiguration signal survives by context — and
        // a connect-phase failure is still replayable regardless of method.
        let setup_class = classify_boxed_setup_error(&shape);
        assert_eq!(
            setup_class,
            ErrorClass::TlsError,
            "{shape:?} during setup keeps the tls_error operator signal"
        );
        assert!(!ferrum_edge::retry::request_reached_wire(setup_class));
        let setup_response = BackendResponse {
            status_code: 502,
            body: ResponseBody::buffered(Vec::new()),
            headers: HashMap::new(),
            connection_error: true,
            backend_resolved_ip: None,
            error_class: Some(setup_class),
            request_on_wire: false,
            buffered_trailers: None,
        };
        assert!(
            should_retry(&config, "POST", &setup_response, 0),
            "{shape:?} during setup keeps the #4406 connect-failure replay"
        );
    }
}

/// Issue #4536, residual site 1: `io::ErrorKind::ConnectionRefused` used to
/// return the pre-wire `ConnectionRefused` with no phase gate, unlike its
/// `TimedOut` / `ConnectionReset` neighbours.
#[test]
fn post_connect_econnrefused_is_post_wire_but_setup_phase_is_not() {
    let io_err = std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "refused");
    let err: Box<dyn std::error::Error + Send + Sync> = Box::new(io_err);

    let post = classify_boxed_error(&*err);
    assert_eq!(post, ErrorClass::ConnectionReset);
    assert!(
        ferrum_edge::retry::request_reached_wire(post),
        "ECONNREFUSED outside a known dial must not arm the connect-failure replay"
    );

    let setup = classify_boxed_setup_error(&*err);
    assert_eq!(setup, ErrorClass::ConnectionRefused);
    assert!(!ferrum_edge::retry::request_reached_wire(setup));
}

/// Issue #4536, residual site 2: `EADDRNOTAVAIL` is a DIAL signal, and
/// `PortExhaustion` is pre-wire. The typed walk only claims it inside a known
/// connect phase now.
#[test]
fn post_connect_eaddrnotavail_is_not_pre_wire_port_exhaustion() {
    for raw in [99, 49, 10049] {
        // Wrapped so the Display wording ("Cannot assign requested address")
        // cannot reach the shared substring fallback — this pins the TYPED
        // walk, which is the path reqwest's post-connect branch uses.
        #[derive(Debug)]
        struct Opaque(std::io::Error);
        impl std::fmt::Display for Opaque {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "backend dispatch failed")
            }
        }
        impl std::error::Error for Opaque {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }

        let setup = classify_boxed_setup_error(&Opaque(std::io::Error::from_raw_os_error(raw)));
        assert_eq!(
            setup,
            ErrorClass::PortExhaustion,
            "raw_os_error({raw}) during a dial is still port exhaustion"
        );
        assert!(!ferrum_edge::retry::request_reached_wire(setup));

        let post = classify_boxed_error(&Opaque(std::io::Error::from_raw_os_error(raw)));
        assert!(
            ferrum_edge::retry::request_reached_wire(post),
            "raw_os_error({raw}) with no dial context must not be pre-wire \
             (got {post:?})"
        );
    }
}

#[test]
fn test_classify_boxed_error_handshake_failure_alert_is_post_wire() {
    let alert = rustls::AlertDescription::HandshakeFailure;
    let err: Box<dyn std::error::Error + Send + Sync> =
        Box::new(rustls::Error::AlertReceived(alert));
    let class = classify_boxed_error(&*err);
    assert_eq!(class, ErrorClass::ConnectionReset);
    assert!(ferrum_edge::retry::request_reached_wire(class));
}

#[test]
fn test_classify_typed_chain_treats_hyper_is_canceled_as_pool_error() {
    // Issue #4406 live reqwest path: hyper reports is_canceled with no
    // rustls in the request chain. classify_typed_chain must map that
    // typed flag to ConnectionPoolError (pre-wire). hyper::Error is not
    // constructible here; this guards the arm, and the live reqwest
    // handshake in backend_mtls_tests exercises the real error.
    let src = include_str!("../../../src/retry.rs");
    assert!(
        src.contains("if hyper_err.is_canceled()")
            && src.contains("// hyper 1.9 contract (issue #3578 rejected a downgrade)")
            && src.contains("return Some(ErrorClass::ConnectionPoolError);"),
        "classify_typed_chain must map hyper is_canceled to ConnectionPoolError"
    );
    assert!(
        !src.contains("source_chain.contains(\"connection was not ready\")")
            && !src.contains("error_str.contains(\"connection was not ready\")")
            && !src.contains("debug_str.contains(\"connection was not ready\")"),
        "must not classify by matching the hyper Display label"
    );
}

#[test]
fn test_classify_boxed_error_close_notify_alert_is_connection_closed() {
    // #4051: CloseNotify is teardown, not a handshake. Must not become
    // tls_error even when the typed rustls error is reachable.
    let alert = rustls::AlertDescription::CloseNotify;
    let err: Box<dyn std::error::Error + Send + Sync> =
        Box::new(rustls::Error::AlertReceived(alert));
    let class = classify_boxed_error(&*err);
    assert_eq!(class, ErrorClass::ConnectionClosed);
    assert!(ferrum_edge::retry::request_reached_wire(class));
}

#[test]
fn test_classify_boxed_error_post_connect_rustls_buried_in_chain() {
    // Issue #4536: the chain walker still REACHES the buried rustls error —
    // that part is unchanged — but the rustls VARIANT is no longer taken as
    // proof of phase. `classify_boxed_error` carries no setup context, so a
    // handshake-named rustls error is post-wire and `retry_on_connect_failure`
    // cannot replay a non-idempotent request past `retryable_methods`.
    // The setup-phase counterpart
    // (`test_classify_boxed_setup_error_keeps_rustls_as_tls_error_pre_wire`)
    // pins that the same error is still `TlsError` when the caller knows it is
    // connecting.
    #[derive(Debug)]
    struct Wrapper(rustls::Error);
    impl std::fmt::Display for Wrapper {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "outer wrapper: {}", self.0)
        }
    }
    impl std::error::Error for Wrapper {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.0)
        }
    }
    let wrapped = Wrapper(rustls::Error::HandshakeNotComplete);
    let class = classify_boxed_error(&wrapped);
    assert_eq!(class, ErrorClass::ConnectionReset);
    assert!(ferrum_edge::retry::request_reached_wire(class));
    let setup_class = classify_boxed_setup_error(&wrapped);
    assert_eq!(
        setup_class,
        ErrorClass::TlsError,
        "the identical buried rustls error stays pre-wire when the CALLER \
         knows it is still setting the connection up"
    );
}

#[test]
fn test_classify_boxed_error_post_connect_decrypt_buried_in_chain() {
    #[derive(Debug)]
    struct Wrapper(rustls::Error);
    impl std::fmt::Display for Wrapper {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "outer wrapper: {}", self.0)
        }
    }
    impl std::error::Error for Wrapper {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.0)
        }
    }
    let wrapped = Wrapper(rustls::Error::DecryptError);
    let class = classify_boxed_error(&wrapped);
    assert_eq!(class, ErrorClass::ConnectionReset);
    assert!(ferrum_edge::retry::request_reached_wire(class));
}

#[test]
fn test_classify_reqwest_setup_phase_rustls_is_pre_wire_via_typed_kinds() {
    // In setup contexts (gRPC pool, H2 pool, reqwest is_connect() branch)
    // the classifier sees `phase_is_connect=true` and rustls errors map
    // to TlsError (pre-wire) — handshake failures predate any wire
    // commit, so retry_on_connect_failure can replay safely. Exercise
    // this via the gRPC TlsHandshake kind which threads through
    // `classify_grpc_proxy_error` with the setup-phase path.
    let err = GrpcProxyError::backend_unavailable(
        ferrum_edge::proxy::grpc_proxy::GrpcBackendUnavailableKind::TlsHandshake,
        "TLS handshake failed: certificate verify failed".into(),
    );
    let class = classify_grpc_proxy_error(&err);
    assert_eq!(class, ErrorClass::TlsError);
    assert!(
        !ferrum_edge::retry::request_reached_wire(class),
        "setup-phase TLS handshake failure must remain pre-wire so \
         retry_on_connect_failure can replay safely"
    );
}

#[test]
fn test_classify_boxed_setup_error_keeps_rustls_as_tls_error_pre_wire() {
    // The WSS backend dial path uses `classify_boxed_setup_error` because
    // every failure there is pre-wire (the gateway hasn't sent 101/200 to
    // the client yet). A tokio-tungstenite TLS handshake failure surfaces
    // through that path with a rustls::Error in the source chain — it
    // MUST classify as TlsError (pre-wire), NOT ConnectionReset (which
    // post-connect callers get from the same rustls error).
    let err: Box<dyn std::error::Error + Send + Sync> =
        Box::new(rustls::Error::HandshakeNotComplete);
    let class = classify_boxed_setup_error(&*err);
    assert_eq!(class, ErrorClass::TlsError);
    assert!(
        !ferrum_edge::retry::request_reached_wire(class),
        "setup-phase rustls error must be pre-wire"
    );
}

#[test]
fn test_connect_phase_io_reset_wrapping_rustls_is_tls_error_not_refused() {
    // tokio-rustls / reqwest wrap handshake failures as io::Error
    // (often ConnectionReset) with rustls::Error in get_ref(), not
    // source(). TCP connected; the failure is TLS. Must not take the
    // connect-phase RST → ConnectionRefused collapse.
    let io_err = std::io::Error::new(
        std::io::ErrorKind::ConnectionReset,
        rustls::Error::HandshakeNotComplete,
    );
    let err: Box<dyn std::error::Error + Send + Sync> = Box::new(io_err);
    let class = classify_boxed_setup_error(&*err);
    assert_eq!(class, ErrorClass::TlsError);
    assert!(
        !ferrum_edge::retry::request_reached_wire(class),
        "TLS handshake after TCP connect stays pre-wire; retry_on_connect_failure \
         is unchanged versus the previous ConnectionRefused label"
    );
}

#[test]
fn test_connect_phase_io_reset_without_rustls_still_collapses_to_refused() {
    let io_err = std::io::Error::new(
        std::io::ErrorKind::ConnectionReset,
        "connection reset by peer",
    );
    let err: Box<dyn std::error::Error + Send + Sync> = Box::new(io_err);
    let class = classify_boxed_setup_error(&*err);
    assert_eq!(class, ErrorClass::ConnectionRefused);
    assert!(!ferrum_edge::retry::request_reached_wire(class));
}

#[test]
fn test_post_connect_io_reset_without_rustls_is_connection_reset() {
    let io_err = std::io::Error::new(
        std::io::ErrorKind::ConnectionReset,
        "connection reset by peer",
    );
    let err: Box<dyn std::error::Error + Send + Sync> = Box::new(io_err);
    let class = classify_boxed_error(&*err);
    assert_eq!(class, ErrorClass::ConnectionReset);
    assert!(ferrum_edge::retry::request_reached_wire(class));
}

#[test]
fn test_post_connect_io_reset_wrapping_handshake_rustls_is_post_wire() {
    // Once the phase is ambiguous, rustls in get_ref() does not make a
    // peer-controlled alert safe to retry regardless of method.
    let io_err = std::io::Error::new(
        std::io::ErrorKind::ConnectionReset,
        rustls::Error::AlertReceived(rustls::AlertDescription::CertificateRequired),
    );
    let err: Box<dyn std::error::Error + Send + Sync> = Box::new(io_err);
    let class = classify_boxed_error(&*err);
    assert_eq!(class, ErrorClass::ConnectionReset);
    assert!(ferrum_edge::retry::request_reached_wire(class));
}

#[test]
fn test_post_connect_io_reset_wrapping_decrypt_rustls_is_connection_reset() {
    let io_err = std::io::Error::new(
        std::io::ErrorKind::ConnectionReset,
        rustls::Error::DecryptError,
    );
    let err: Box<dyn std::error::Error + Send + Sync> = Box::new(io_err);
    let class = classify_boxed_error(&*err);
    assert_eq!(class, ErrorClass::ConnectionReset);
    assert!(ferrum_edge::retry::request_reached_wire(class));
}

#[test]
fn test_post_connect_unexpected_eof_is_connection_closed() {
    let io_err = std::io::Error::new(
        std::io::ErrorKind::UnexpectedEof,
        "failed to fill whole buffer",
    );
    let err: Box<dyn std::error::Error + Send + Sync> = Box::new(io_err);
    let class = classify_boxed_error(&*err);
    assert_eq!(class, ErrorClass::ConnectionClosed);
    assert!(
        ferrum_edge::retry::request_reached_wire(class),
        "a truncated body is post-wire: retry_on_connect_failure must not \
         replay a non-idempotent request the backend may already have processed"
    );
}

#[test]
fn test_connect_phase_unexpected_eof_without_rustls_is_not_connection_closed() {
    // Connect-phase EOF without rustls is not a completed handshake and
    // must not become post-wire ConnectionClosed.
    let io_err = std::io::Error::new(
        std::io::ErrorKind::UnexpectedEof,
        "failed to fill whole buffer",
    );
    let err: Box<dyn std::error::Error + Send + Sync> = Box::new(io_err);
    let class = classify_boxed_setup_error(&*err);
    assert_ne!(class, ErrorClass::ConnectionClosed);
    assert_ne!(class, ErrorClass::TlsError);
}

#[test]
fn test_classify_body_error_unexpected_eof_is_connection_closed() {
    let io_err = std::io::Error::new(
        std::io::ErrorKind::UnexpectedEof,
        "failed to fill whole buffer",
    );
    let (class, disconnected) = classify_body_error(&io_err);
    assert_eq!(class, ErrorClass::ConnectionClosed);
    assert!(!disconnected);
}

#[test]
fn test_substring_fallback_matches_capitalized_os_wording() {
    // Some stream paths stringify io::Error before classifying (TCP
    // fast-path copy errors). The OS wording
    // from `io::Error::Display` is capitalized — `Connection reset by peer`,
    // `Broken pipe`, `Connection aborted`. The substring fallback must
    // recognize both lowercase application wording AND the capitalized
    // OS wording so stringified errors don't fall through to RequestError.
    for (msg, want) in [
        (
            "Connection reset by peer (os error 54)",
            ErrorClass::ConnectionReset,
        ),
        (
            "Connection reset by peer (os error 104)",
            ErrorClass::ConnectionReset,
        ),
        ("Broken pipe (os error 32)", ErrorClass::ConnectionClosed),
        (
            "Connection aborted (os error 53)",
            ErrorClass::ConnectionClosed,
        ),
    ] {
        let err: Box<dyn std::error::Error + Send + Sync> = msg.into();
        assert_eq!(
            classify_boxed_error(&*err),
            want,
            "stringified OS wording {msg:?} must classify as {want:?} via the substring fallback"
        );
    }
}

#[test]
fn test_classify_boxed_error_typed_io_error_takes_precedence_over_substrings() {
    // An io::Error with a Display string that would substring-match
    // something else. The typed walk must win.
    let err: Box<dyn std::error::Error + Send + Sync> = Box::new(std::io::Error::new(
        std::io::ErrorKind::ConnectionRefused,
        // Adversarial wording — would substring-match TLS via "tls handshake".
        "tls handshake didn't make it past the kernel",
    ));
    // Post-connect (issue #4536): still typed, still not the TLS substring —
    // but ECONNREFUSED outside a known dial is post-wire.
    assert_eq!(classify_boxed_error(&*err), ErrorClass::ConnectionReset);
    // Setup phase: the typed kind wins over the adversarial "tls handshake"
    // wording and stays the pre-wire connect class.
    assert_eq!(
        classify_boxed_setup_error(&*err),
        ErrorClass::ConnectionRefused
    );
}

#[test]
fn test_classify_boxed_setup_error_raw_io_broken_pipe_classes_are_pre_wire() {
    // Setup-phase raw IO errors happen before the backend request is committed.
    // They must classify as pre-wire so retry_on_connect_failure can replay
    // safely and the classifier's setup-phase contract stays aligned with
    // request_reached_wire().
    for kind in [
        std::io::ErrorKind::BrokenPipe,
        std::io::ErrorKind::ConnectionAborted,
    ] {
        let err: Box<dyn std::error::Error + Send + Sync> =
            Box::new(std::io::Error::new(kind, "setup failed before write"));
        let class = classify_boxed_setup_error(&*err);
        assert_eq!(
            class,
            ErrorClass::ConnectionRefused,
            "{kind:?} during setup must be grouped with pre-wire connect failures"
        );
        assert!(
            !ferrum_edge::retry::request_reached_wire(class),
            "{kind:?} during setup must not be considered post-wire"
        );
    }
}

#[test]
fn test_classify_boxed_error_raw_io_broken_pipe_classes_stay_post_wire() {
    // The normal boxed-error classifier is used by post-connect paths. The same
    // raw IO classes remain post-wire there, so non-idempotent requests do not
    // get replayed via retry_on_connect_failure.
    for kind in [
        std::io::ErrorKind::BrokenPipe,
        std::io::ErrorKind::ConnectionAborted,
    ] {
        let err: Box<dyn std::error::Error + Send + Sync> =
            Box::new(std::io::Error::new(kind, "backend closed midstream"));
        let class = classify_boxed_error(&*err);
        assert_eq!(class, ErrorClass::ConnectionClosed);
        assert!(
            ferrum_edge::retry::request_reached_wire(class),
            "{kind:?} after connect must stay post-wire"
        );
    }
}

// --- Substring-fallback anchoring regression tests ---

#[test]
fn test_substring_fallback_does_not_match_bare_tls_in_hostname() {
    // Regression: legacy classifier matched bare lowercase `"tls"` and
    // would mis-classify any unrelated error wording containing "tls" as
    // TlsError. Tightened anchors require a more specific token.
    let err: Box<dyn std::error::Error + Send + Sync> =
        "request to backend tls.example.com failed unexpectedly".into();
    // Without "TLS handshake" / "certificate" / "TlsError" / etc. anchors,
    // this falls through to RequestError.
    assert_eq!(classify_boxed_error(&*err), ErrorClass::RequestError);
}

#[test]
fn test_substring_fallback_does_not_match_bare_reset_in_unrelated_wording() {
    // Regression: legacy classifier matched bare `"reset"` which collided
    // with `stream_reset`, `reset_stream`, etc. The tightened anchor
    // requires `"connection reset"` (multi-word) or `"ConnectionReset"`
    // (PascalCase).
    let err: Box<dyn std::error::Error + Send + Sync> =
        "stream_reset received from upstream".into();
    assert_eq!(classify_boxed_error(&*err), ErrorClass::RequestError);
}

#[test]
fn test_substring_fallback_anchored_tls_handshake() {
    // Anchored multi-word phrase "tls handshake" does match — the previous
    // bare `"tls"` was the false-positive risk, not full phrases.
    let err: Box<dyn std::error::Error + Send + Sync> =
        "outbound request failed: tls handshake aborted by peer".into();
    assert_eq!(classify_boxed_setup_error(&*err), ErrorClass::TlsError);
    // Post-connect, the TLS token is not phase evidence (issue #7213).
    assert_eq!(classify_boxed_error(&*err), ErrorClass::ConnectionReset);
}

#[test]
fn test_direct_h2_send_request_error_response_maintains_wire_boundary() {
    // connection_error must equal !request_reached_wire(error_class) for every
    // class the direct-H2 send_request mapper can emit. Flattening everything
    // to ProtocolError with connection_error=true previously violated this.
    use ferrum_edge::_test_support::direct_h2_send_request_error_response_for_class_for_test;
    for class in [
        ErrorClass::ConnectionPoolError,
        ErrorClass::ConnectionRefused,
        ErrorClass::ConnectionTimeout,
        ErrorClass::ConnectionReset,
        ErrorClass::ConnectionClosed,
        ErrorClass::ProtocolError,
        ErrorClass::ReadWriteTimeout,
        ErrorClass::TlsError,
        ErrorClass::DnsLookupError,
        ErrorClass::RequestError,
        ErrorClass::BackendConnectionLimit,
    ] {
        let resp = direct_h2_send_request_error_response_for_class_for_test(
            class,
            Some("127.0.0.1".into()),
        );
        assert_eq!(resp.error_class, Some(class));
        assert_eq!(
            resp.connection_error,
            !ferrum_edge::retry::request_reached_wire(class),
            "{class:?}: connection_error must equal !request_reached_wire"
        );
        let expected_status = match class {
            // #6770: connect and read/write timeouts are both "the upstream did
            // not answer in time".
            ErrorClass::ReadWriteTimeout | ErrorClass::ConnectionTimeout => 504,
            // #6771: local maxConnections refusal before any dial.
            ErrorClass::BackendConnectionLimit => 503,
            _ => 502,
        };
        assert_eq!(
            resp.status_code, expected_status,
            "{class:?}: HTTP-family dispatch must map timeouts to 504, a local connection-limit refusal to 503 and everything else to 502"
        );
    }
}

#[test]
fn test_pooled_h2_send_request_classifier_is_public_for_dispatch_sites() {
    // Guard the public surface used by `direct_h2_send_request_error_response`
    // so a future refactor cannot re-privatize the canonical classifier.
    let src = include_str!("../../../src/proxy/http2_pool.rs");
    assert!(
        src.contains("pub fn classify_pooled_h2_send_request_error("),
        "direct-H2 send_request errors must classify through a public helper"
    );
    assert!(
        src.contains("if hyper_err.is_canceled()"),
        "pooled send_request classifier must treat hyper is_canceled as pre-wire"
    );
    assert!(
        src.contains("return normalize_pooled_h2_send_post_wire_class(cls);"),
        "typed source-chain errors must pass through the conservative post-wire boundary"
    );
    let mod_src = include_str!("../../../src/proxy/mod.rs");
    assert!(
        mod_src.contains("classify_pooled_h2_send_request_error"),
        "map_h2_err must use the canonical pooled-send classifier"
    );
    assert!(
        !mod_src.contains(
            "connection_error: true,\n                backend_resolved_ip: resolved_ip,\n                error_class: Some(retry::ErrorClass::ProtocolError)"
        ),
        "must not hard-code connection_error=true with ProtocolError"
    );
}

#[test]
fn test_pooled_h2_send_source_classes_fail_closed_as_post_wire() {
    use ferrum_edge::_test_support::normalize_pooled_h2_send_post_wire_class_for_test as normalize;
    use ferrum_edge::retry::request_reached_wire;

    for class in [
        ErrorClass::ConnectionRefused,
        ErrorClass::ConnectionTimeout,
        ErrorClass::DnsLookupError,
        ErrorClass::TlsError,
        ErrorClass::PortExhaustion,
        ErrorClass::ConnectionPoolError,
    ] {
        let mapped = normalize(class);
        assert_eq!(mapped, ErrorClass::ProtocolError, "{class:?}");
        assert!(request_reached_wire(mapped), "{class:?} -> {mapped:?}");
    }

    for class in [
        ErrorClass::ReadWriteTimeout,
        ErrorClass::ConnectionReset,
        ErrorClass::ConnectionClosed,
        ErrorClass::ProtocolError,
        ErrorClass::RequestError,
    ] {
        assert_eq!(normalize(class), class, "{class:?}");
    }
}

#[tokio::test]
async fn test_remaining_grpc_timeout_header_decrements_across_attempts() {
    use ferrum_edge::_test_support::apply_remaining_grpc_timeout_header_for_test;

    let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
    let mut headers = hyper::HeaderMap::new();
    headers.insert(
        "grpc-timeout",
        hyper::header::HeaderValue::from_static("500m"),
    );

    apply_remaining_grpc_timeout_header_for_test(&mut headers, deadline);
    let first = headers
        .get("grpc-timeout")
        .and_then(|v| v.to_str().ok())
        .expect("first remaining timeout")
        .to_string();
    assert!(
        first.ends_with('m'),
        "remaining budget should prefer millisecond units: {first}"
    );
    let first_ms: u64 = first.trim_end_matches('m').parse().expect("parse ms");
    assert!(
        (1..=500).contains(&first_ms),
        "first remaining must be within the original budget, got {first_ms}"
    );

    tokio::time::sleep(Duration::from_millis(80)).await;
    apply_remaining_grpc_timeout_header_for_test(&mut headers, deadline);
    let second = headers
        .get("grpc-timeout")
        .and_then(|v| v.to_str().ok())
        .expect("second remaining timeout")
        .to_string();
    let second_ms: u64 = second.trim_end_matches('m').parse().expect("parse ms");
    assert!(
        second_ms < first_ms,
        "second attempt must forward a strictly smaller remaining timeout \
         (first={first_ms}m second={second_ms}m) — never re-arm the original"
    );
}

#[test]
fn test_reqwest_grpc_timeout_forwarding_uses_remaining_deadline_on_every_attempt() {
    let src = include_str!("../../../src/proxy/mod.rs");
    assert_eq!(
        src.matches(".map(grpc_proxy::remaining_grpc_timeout_header_value)")
            .count(),
        3,
        "the reqwest initial and retry dispatches and the direct HTTP/1.1 dispatch must derive the outbound header from the absolute deadline"
    );
    assert_eq!(
        src.matches("\"grpc-timeout\" if remaining_grpc_timeout_header.is_some() => continue")
            .count(),
        3,
        "the reqwest initial and retry dispatches and the direct HTTP/1.1 dispatch must suppress the stale relative header"
    );
    assert_eq!(
        src.matches("req_builder = req_builder.header(\"grpc-timeout\", value);")
            .count(),
        2,
        "initial and retry reqwest dispatch must install one remaining-budget header"
    );
}

#[test]
fn test_eager_buffer_body_read_timeout_maps_to_504_read_write_timeout() {
    // #2953: the per-request `backend_read_timeout_ms` covers through body
    // completion in reqwest, so a read timeout during eager buffering lands in
    // `buffered_backend_response_from_body_read`. It must classify as
    // `read_write_timeout`/504 — the pair the direct-H2 arm already emits via
    // `HyperBodyCollectError::ReadTimeout` — instead of the hardcoded
    // `connection_reset`/502 that made one backend fault report two different
    // ways depending on which transport served the request.
    use ferrum_edge::_test_support::eager_buffer_body_read_status_and_class_for_test as classify;

    let (status, class) = classify(ErrorClass::ReadWriteTimeout);
    assert_eq!(status, 504);
    assert_eq!(class, ErrorClass::ReadWriteTimeout);
}

#[test]
fn test_eager_buffer_body_read_preserves_post_wire_classes_with_502() {
    // Every other post-wire class keeps the 502 and its own label, so the
    // reqwest arm no longer flattens reset / closed / protocol faults into one
    // bucket.
    use ferrum_edge::_test_support::eager_buffer_body_read_status_and_class_for_test as classify;

    for class in [
        ErrorClass::ConnectionReset,
        ErrorClass::ConnectionClosed,
        ErrorClass::ProtocolError,
        ErrorClass::GracefulRemoteClose,
        ErrorClass::ClientDisconnect,
        ErrorClass::RequestError,
    ] {
        let (status, mapped) = classify(class);
        assert_eq!(status, 502, "{class:?} keeps 502");
        assert_eq!(mapped, class, "{class:?} keeps its class");
    }
}

#[test]
fn test_eager_buffer_body_read_never_reports_a_pre_wire_class() {
    // Response headers have already arrived at every call site, so the caller
    // pins `connection_error: false`. A pre-wire class would then violate
    // `connection_error == !request_reached_wire(error_class)` and could let
    // `retry_on_connect_failure` replay a non-idempotent request whose body the
    // backend already processed. Pre-wire verdicts are coerced to the post-wire
    // `ConnectionReset`, and every emitted class must be post-wire.
    use ferrum_edge::_test_support::eager_buffer_body_read_status_and_class_for_test as classify;
    use ferrum_edge::retry::request_reached_wire;

    let coerced = ErrorClass::ConnectionReset;
    for class in [
        ErrorClass::ConnectionRefused,
        ErrorClass::ConnectionTimeout,
        ErrorClass::DnsLookupError,
        ErrorClass::TlsError,
        ErrorClass::PortExhaustion,
        ErrorClass::ConnectionPoolError,
    ] {
        let (status, mapped) = classify(class);
        assert_eq!(status, 502, "{class:?} must stay 502");
        assert_eq!(mapped, coerced, "{class:?} must be coerced");
    }
    for class in [
        ErrorClass::ReadWriteTimeout,
        ErrorClass::ConnectionReset,
        ErrorClass::ConnectionClosed,
        ErrorClass::ProtocolError,
        ErrorClass::RequestError,
        ErrorClass::ConnectionRefused,
        ErrorClass::ConnectionPoolError,
    ] {
        let (_, mapped) = classify(class);
        assert!(request_reached_wire(mapped), "{class:?} -> {mapped:?}");
    }
}

#[test]
fn test_http_backend_dispatch_maps_read_write_timeout_to_504_timeout_body() {
    // #3922: a live `backend_read_timeout_ms` / `backend_write_timeout_ms`
    // expiry classifies as `ReadWriteTimeout` (the log line already said
    // `error_kind=read_timeout`) but the reqwest dispatch path used to flatten
    // it to 502 / `backend_error` / `{"error":"Backend unavailable"}`. The
    // shared mapper is the single HTTP-family status+body boundary.
    use ferrum_edge::_test_support::http_backend_dispatch_error_response_for_test as map;
    use ferrum_edge::_test_support::http_backend_failure_status_and_body_for_test as status_body;
    use ferrum_edge::retry::request_reached_wire;

    let (status, body) = status_body(ErrorClass::ReadWriteTimeout);
    assert_eq!(status, 504);
    assert_eq!(body, r#"{"error":"Backend timeout"}"#);

    let resp = map(ErrorClass::ReadWriteTimeout, Some("127.0.0.1".into()));
    assert_eq!(resp.status_code, 504);
    assert_eq!(
        resp.body_bytes(),
        br#"{"error":"Backend timeout"}"#,
        "timeout body must be timeout-specific, not Backend unavailable"
    );
    assert!(
        !resp.connection_error,
        "post-wire read/write timeout must not look like a connect failure"
    );
    assert_eq!(resp.error_class, Some(ErrorClass::ReadWriteTimeout));
    assert!(request_reached_wire(ErrorClass::ReadWriteTimeout));
    assert_eq!(
        resp.connection_error,
        !request_reached_wire(ErrorClass::ReadWriteTimeout)
    );
}

#[test]
fn test_http_backend_dispatch_egress_refusal_is_pre_wire_connection_failure() {
    // #7645: a hostname that resolves to an address the backend egress policy
    // forbids while the connection is being set up is a gateway refusal before
    // any dial. It stays health-neutral and non-retryable (`connection_error`
    // false), but the outcome record must be pre-wire so the client reads
    // `X-Gateway-Error: connection_failure`, not `backend_error`.
    use ferrum_edge::_test_support::{
        http_backend_dispatch_error_response_for_test as map,
        record_backend_dispatch_outcome_for_test as record,
        response_policy_observability_for_test as observe,
    };
    use ferrum_edge::plugins::RequestContext;
    use ferrum_edge::retry::transport_failure_reached_wire;

    let resp = map(ErrorClass::DispatchPolicyRejected, None);
    assert_eq!(resp.status_code, 502);
    assert!(
        !resp.connection_error,
        "no connect-failure retry or breaker"
    );
    assert!(!resp.request_on_wire, "refused before any dial");
    assert!(!transport_failure_reached_wire(
        ErrorClass::DispatchPolicyRejected
    ));
    assert!(transport_failure_reached_wire(ErrorClass::ConnectionReset));

    let mut ctx = RequestContext::new("127.0.0.1".into(), "POST".into(), "/".into());
    record(&mut ctx, resp.error_class, resp.request_on_wire);
    assert_eq!(
        observe(&ctx, resp.status_code).1,
        Some("connection_failure")
    );

    // The same class after an attempt that did reach a backend stays
    // `backend_error`: something was dispatched.
    let mut ctx = RequestContext::new("127.0.0.1".into(), "POST".into(), "/".into());
    record(&mut ctx, Some(ErrorClass::ConnectionReset), true);
    record(&mut ctx, resp.error_class, resp.request_on_wire);
    assert_eq!(observe(&ctx, resp.status_code).1, Some("backend_error"));
}

#[test]
fn test_http_backend_dispatch_keeps_connect_refused_as_502_unavailable() {
    // Connection-refused / DNS / TLS stay 502 with the generic unavailable
    // body and `connection_error=true` so retry and
    // `X-Gateway-Error: connection_failure` keep their pre-wire meaning.
    // A connect TIMEOUT is 504 (#6770); see the dedicated test below.
    use ferrum_edge::_test_support::http_backend_dispatch_error_response_for_test as map;
    use ferrum_edge::retry::request_reached_wire;

    for class in [
        ErrorClass::ConnectionRefused,
        ErrorClass::DnsLookupError,
        ErrorClass::TlsError,
        ErrorClass::ConnectionPoolError,
        ErrorClass::PortExhaustion,
    ] {
        let resp = map(class, None);
        assert_eq!(resp.status_code, 502, "{class:?} stays 502");
        assert_eq!(
            resp.body_bytes(),
            br#"{"error":"Backend unavailable"}"#,
            "{class:?} keeps the generic unavailable body"
        );
        assert!(
            resp.connection_error,
            "{class:?} is pre-wire and must set connection_error"
        );
        assert_eq!(resp.error_class, Some(class));
        assert!(!request_reached_wire(class), "{class:?} is pre-wire");
    }
}

#[test]
fn test_http_backend_dispatch_maps_connect_timeout_to_504_but_keeps_connect_retry() {
    // #6770: a backend connect timeout is an upstream that did not answer in
    // time (RFC 9110 §15.6.5), so the client sees 504 with the timeout body —
    // but ONLY the status changes. It stays a pre-wire connection failure, so
    // `retry_on_connect_failure` (method-independent), target rotation, the
    // circuit-breaker connect path and `X-Gateway-Error: connection_failure`
    // keep their established meaning.
    use ferrum_edge::_test_support::http_backend_dispatch_error_response_for_test as map;
    use ferrum_edge::_test_support::http_backend_failure_status_and_body_for_test as status_body;
    use ferrum_edge::retry::{
        OBS_CONNECTION_FAILURE, http_observability_error_class, request_reached_wire,
    };

    assert_eq!(
        status_body(ErrorClass::ConnectionTimeout),
        (504, r#"{"error":"Backend timeout"}"#)
    );
    let resp = map(ErrorClass::ConnectionTimeout, None);
    assert_eq!(resp.status_code, 504);
    assert_eq!(resp.body_bytes(), br#"{"error":"Backend timeout"}"#);
    assert_eq!(resp.error_class, Some(ErrorClass::ConnectionTimeout));
    assert!(!request_reached_wire(ErrorClass::ConnectionTimeout));
    assert!(
        resp.connection_error,
        "a connect timeout must stay a pre-wire connection_error"
    );
    assert!(!resp.request_on_wire);
    assert_eq!(
        http_observability_error_class(resp.connection_error, resp.status_code),
        Some(OBS_CONNECTION_FAILURE),
        "X-Gateway-Error must keep reading connection_failure, not backend_timeout"
    );

    // Retry eligibility is decided by `connection_error`, never the 504:
    // a POST is still replayed under retry_on_connect_failure, and is still
    // NOT replayed when only status retries are configured for GET.
    let connect_retry = RetryConfig {
        max_retries: 2,
        retry_on_connect_failure: true,
        retryable_status_codes: vec![],
        ..RetryConfig::default()
    };
    assert!(should_retry(&connect_retry, "POST", &resp, 0));
    let status_only = RetryConfig {
        max_retries: 2,
        retry_on_connect_failure: false,
        retryable_status_codes: vec![504],
        retryable_methods: vec!["GET".to_string()],
        ..RetryConfig::default()
    };
    assert!(
        !should_retry(&status_only, "GET", &resp, 0),
        "a connect failure must not become status-retryable just because it is now 504"
    );
}

#[test]
fn test_http_backend_dispatch_maps_connection_limit_to_503_health_neutral() {
    // #6771: a DestinationRule `maxConnections` refusal is the gateway's own
    // local capacity decision before any dial, so every pooled transport
    // (direct H2, native H3, HBONE, sidecar mTLS) answers 503 with the same
    // body as the reqwest / Unix-socket / raw-TCP over-cap refusals instead of
    // a 502 that reads as an upstream failure. The class keeps its pre-wire,
    // rotate-to-another-target and health-neutral semantics.
    use ferrum_edge::_test_support::http_backend_dispatch_error_response_for_test as map;
    use ferrum_edge::_test_support::http_backend_failure_status_and_body_for_test as status_body;
    use ferrum_edge::_test_support::{
        error_class_is_backend_failure_for_test, error_class_is_health_neutral_for_test,
    };
    use ferrum_edge::retry::request_reached_wire;

    let body = r#"{"error":"Backend connection limit exceeded"}"#;
    assert_eq!(status_body(ErrorClass::BackendConnectionLimit), (503, body));
    let resp = map(ErrorClass::BackendConnectionLimit, None);
    assert_eq!(resp.status_code, 503);
    assert_eq!(resp.body_bytes(), body.as_bytes());
    assert_eq!(resp.error_class, Some(ErrorClass::BackendConnectionLimit));
    assert!(!request_reached_wire(ErrorClass::BackendConnectionLimit));
    assert!(resp.connection_error);
    assert!(error_class_is_health_neutral_for_test(
        ErrorClass::BackendConnectionLimit
    ));
    assert!(!error_class_is_backend_failure_for_test(
        ErrorClass::BackendConnectionLimit
    ));
    let connect_retry = RetryConfig {
        max_retries: 1,
        retry_on_connect_failure: true,
        ..RetryConfig::default()
    };
    assert!(
        should_retry(&connect_retry, "POST", &resp, 0),
        "an over-cap refusal stays replayable on another target"
    );

    // The reqwest admission refusal answers with the same shared body.
    let proxy = include_str!("../../../src/proxy/mod.rs");
    assert_eq!(
        proxy
            .matches("BACKEND_CONNECTION_LIMIT_ERROR_BODY.as_bytes().to_vec()")
            .count(),
        2,
        "initial and retry reqwest maxConnections refusals must share the 503 body"
    );
}

#[test]
fn test_h1_h2_frontend_to_native_h3_failures_follow_shared_mapper() {
    // Review of #6770/#6771: the H1/H2-frontend → native-H3 arms hard-coded
    // 502. They now take the shared status (and its body for 503/504) while
    // keeping the pool's typed `connection_error` / `request_on_wire`.
    use ferrum_edge::_test_support::h3_pool_failure_backend_response_for_test as h3;

    let timeout = h3(ErrorClass::ConnectionTimeout, true, false);
    assert_eq!(timeout.status_code, 504);
    assert_eq!(timeout.body_bytes(), br#"{"error":"Backend timeout"}"#);
    assert!(timeout.connection_error && !timeout.request_on_wire);

    let capped = h3(ErrorClass::BackendConnectionLimit, true, false);
    assert_eq!(capped.status_code, 503);
    assert_eq!(
        capped.body_bytes(),
        br#"{"error":"Backend connection limit exceeded"}"#
    );

    let reset = h3(ErrorClass::ConnectionReset, false, true);
    assert_eq!(reset.status_code, 502);
    assert_eq!(
        reset.body_bytes(),
        br#"{"error":"HTTP/3 backend request failed"}"#
    );
    assert!(!reset.connection_error && reset.request_on_wire);

    // A post-wire QUIC idle timeout reads 504 but stays post-wire, so only an
    // explicit status-retry policy for an idempotent method replays it.
    let idle = h3(ErrorClass::ConnectionTimeout, false, true);
    assert_eq!(idle.status_code, 504);
    assert!(!idle.connection_error);
    let status_retry = RetryConfig {
        max_retries: 1,
        retry_on_connect_failure: true,
        retryable_status_codes: vec![504],
        retryable_methods: vec!["GET".to_string()],
        ..RetryConfig::default()
    };
    assert!(should_retry(&status_retry, "GET", &idle, 0));
    assert!(!should_retry(&status_retry, "POST", &idle, 0));

    // The HTTP/3 wording now lives only in the shared helper.
    let proxy = include_str!("../../../src/proxy/mod.rs");
    assert_eq!(
        proxy
            .matches(r##"r#"{"error":"HTTP/3 backend request failed"}"#"##)
            .count(),
        1,
        "no H1/H2 → H3 arm may hard-code the 502 any more"
    );
}

#[test]
fn test_http_backend_dispatch_maps_request_header_too_large_to_431_health_neutral_non_retryable() {
    use ferrum_edge::_test_support::{
        error_class_is_backend_failure_for_test, error_class_is_health_neutral_for_test,
        h3_pool_failure_backend_response_for_test as h3,
        http_backend_dispatch_error_response_for_test as map,
        http_backend_failure_status_and_body_for_test as status_body,
    };
    use ferrum_edge::retry::{
        http_observability_error_class, request_reached_wire, transport_failure_reached_wire,
    };

    let body = r#"{"error":"Request header fields too large"}"#;
    assert_eq!(status_body(ErrorClass::RequestHeaderTooLarge), (431, body));

    for (resp, expected_on_wire) in [
        (map(ErrorClass::RequestHeaderTooLarge, None), false),
        (h3(ErrorClass::RequestHeaderTooLarge, false, false), false),
        (h3(ErrorClass::RequestHeaderTooLarge, false, true), true),
    ] {
        assert_eq!(resp.status_code, 431);
        assert_eq!(resp.body_bytes(), body.as_bytes());
        assert_eq!(resp.error_class, Some(ErrorClass::RequestHeaderTooLarge));
        assert!(!resp.connection_error);
        assert_eq!(resp.request_on_wire, expected_on_wire);
        assert_eq!(
            http_observability_error_class(resp.connection_error, resp.status_code),
            None,
            "431 client refusal must not stamp X-Gateway-Error"
        );

        let retry_all = RetryConfig {
            max_retries: 2,
            retry_on_connect_failure: true,
            retryable_status_codes: vec![431, 502, 503, 504],
            retryable_methods: vec!["GET".to_string(), "POST".to_string()],
            ..RetryConfig::default()
        };
        assert!(
            !should_retry(&retry_all, "GET", &resp, 0),
            "RequestHeaderTooLarge must never retry on GET (request_on_wire={expected_on_wire})"
        );
        assert!(
            !should_retry(&retry_all, "POST", &resp, 0),
            "RequestHeaderTooLarge must never retry on POST (request_on_wire={expected_on_wire})"
        );
    }

    assert!(request_reached_wire(ErrorClass::RequestHeaderTooLarge));
    assert!(!transport_failure_reached_wire(
        ErrorClass::RequestHeaderTooLarge
    ));
    assert!(error_class_is_health_neutral_for_test(
        ErrorClass::RequestHeaderTooLarge
    ));
    assert!(!error_class_is_backend_failure_for_test(
        ErrorClass::RequestHeaderTooLarge
    ));

    // A local 431 refusal (including after retry rotation from another target)
    // must never mint or rebind a sticky-session cookie on either HTTP/1-2 or
    // HTTP/3 response paths.
    let proxy = include_str!("../../../src/proxy/mod.rs");
    assert!(
        proxy.contains(
            "if backend_resp.error_class == Some(retry::ErrorClass::RequestHeaderTooLarge)"
        ),
        "H1/H2 response path must suppress sticky-session binding on RequestHeaderTooLarge"
    );
    let h3_server = include_str!("../../../src/http3/server.rs");
    assert!(
        h3_server
            .contains("if h3_error_class == Some(crate::retry::ErrorClass::RequestHeaderTooLarge)"),
        "H3 buffered response path must suppress sticky-session binding on RequestHeaderTooLarge"
    );
}

#[test]
fn test_websocket_backend_failure_status_follows_shared_mapper() {
    use ferrum_edge::_test_support::websocket_backend_failure_status_and_body_for_test as ws;
    assert_eq!(
        ws(ErrorClass::ConnectionTimeout),
        (
            hyper::StatusCode::GATEWAY_TIMEOUT,
            r#"{"error":"Backend timeout"}"#
        )
    );
    assert_eq!(
        ws(ErrorClass::ConnectionRefused),
        (
            hyper::StatusCode::BAD_GATEWAY,
            r#"{"error":"Backend WebSocket connection failed"}"#
        )
    );
    // Both WebSocket frontends feed the one class-derived status into the
    // wire response, metrics, the summary and the breaker.
    let proxy = include_str!("../../../src/proxy/mod.rs");
    assert!(proxy.contains("websocket_backend_failure_status_and_body(ws_error_class)"));
    assert!(!proxy.contains("cb.record_failure(502, ws_is_pre_wire"));
    let h3_ws = include_str!("../../../src/http3/websocket.rs");
    assert!(h3_ws.contains("websocket_backend_failure_status_and_body(ws_error_class)"));
    assert!(!h3_ws.contains("cb.record_failure(502, ws_is_pre_wire"));
    // ...and both stamp the authoritative X-Gateway-Error for the failure.
    assert_eq!(
        proxy
            .matches("Ok(build_websocket_backend_failure_response(")
            .count(),
        2
    );
    assert!(h3_ws.contains("send_h3_backend_failure_body(\n"));
    // An inbound HBONE kernel ETIMEDOUT is the same cause as the gateway's own
    // connect timer, so it is 504 too.
    let hbone = include_str!("../../../src/proxy/hbone_proxy.rs");
    assert!(hbone.contains("if class == retry::ErrorClass::ConnectionTimeout {"));
}

#[test]
fn test_mesh_transport_pool_failures_follow_shared_mapper() {
    // HBONE and sidecar-mTLS pool failures (connect timeout, maxConnections)
    // go through the shared mapper; only the generic 502 keeps the transport
    // wording.
    let proxy = include_str!("../../../src/proxy/mod.rs");
    let start = proxy
        .find("fn mesh_transport_pool_error_response(")
        .expect("mesh transport pool mapper present");
    let end = start
        + proxy[start..]
            .find("\n}\n")
            .expect("mesh transport pool mapper body ends");
    let body = &proxy[start..end];
    assert!(body.contains("http_backend_failure_status_and_body(error_class)"));
    assert!(!body.contains("status_code: 502,"));
}

#[test]
fn test_native_h3_failure_status_follows_shared_mapper() {
    // The native-H3 dispatch mapper used to coerce every non-504 status from
    // the shared mapper to 502, which would silently turn the 503
    // `maxConnections` refusal back into 502 on HTTP/3 only.
    let h3 = include_str!("../../../src/http3/server.rs");
    assert!(
        h3.contains("StatusCode::from_u16(status_code).unwrap_or(StatusCode::BAD_GATEWAY)"),
        "native-H3 must keep the shared mapper's status, not collapse it to 502"
    );
}

#[test]
fn test_http_backend_dispatch_keeps_other_post_wire_failures_as_502() {
    use ferrum_edge::_test_support::http_backend_dispatch_error_response_for_test as map;
    use ferrum_edge::retry::request_reached_wire;

    for class in [
        ErrorClass::ConnectionReset,
        ErrorClass::ConnectionClosed,
        ErrorClass::ProtocolError,
        ErrorClass::RequestError,
        ErrorClass::GracefulRemoteClose,
    ] {
        let resp = map(class, None);
        assert_eq!(resp.status_code, 502, "{class:?} stays 502");
        assert_eq!(
            resp.body_bytes(),
            br#"{"error":"Backend unavailable"}"#,
            "{class:?} keeps the generic unavailable body"
        );
        assert!(
            !resp.connection_error,
            "{class:?} is post-wire and must not set connection_error"
        );
        assert!(request_reached_wire(class), "{class:?} is post-wire");
    }
}

#[test]
fn test_http_family_dispatch_sites_use_shared_timeout_mapper() {
    // #3922: the live reqwest send-error arms (initial + retry) and the H3
    // cross-protocol reqwest bridge must not hard-code 502 / "Backend
    // unavailable" after classifying a timeout. They funnel through the
    // shared mapper so a future edit cannot reintroduce a one-off status.
    let proxy = include_str!("../../../src/proxy/mod.rs");
    assert!(
        proxy.contains(
            "http1_dispatch_error_response(transport_class, error_class, resolved_ip.clone())"
        ),
        "reqwest dispatch error arms must build the client response via the shared mapper"
    );
    assert_eq!(
        proxy
            .matches(
                "http1_dispatch_error_response(transport_class, error_class, resolved_ip.clone())"
            )
            .count(),
        2,
        "initial and retry reqwest send failures must both use the shared mapper"
    );
    let cross = include_str!("../../../src/http3/cross_protocol.rs");
    assert!(
        cross.contains("crate::proxy::http_backend_failure_status_and_body(error_class)"),
        "H3→HTTP reqwest bridge dispatch failures must use the shared status/body mapper"
    );
    assert!(
        cross.contains("crate::proxy::eager_buffer_body_read_status_and_class("),
        "H3→HTTP buffered body-read failures must reuse the eager-buffer 504 mapping"
    );
    let h3 = include_str!("../../../src/http3/server.rs");
    assert!(
        h3.contains("crate::proxy::http_backend_failure_status_and_body(classify_h3_error(e))"),
        "native-H3 dispatch failures must use the shared mapper after typed classification"
    );
}

/// Issue #2949 — the retry loop's response-streaming decision must not be
/// attempt-positional.
///
/// `should_retry` (above) consults only `status_code`, `connection_error`,
/// `error_class`, and the method — every one of which is known from the
/// response headers, before a single body byte is read. So a retry attempt can
/// safely be dispatched with the caller's streaming intent: an attempt that
/// turns out retryable just drops its undrained response, exactly as the
/// initial attempt (always dispatched with `should_stream`) already does.
///
/// Gating on `attempt >= max_retries` instead forced a healthy
/// `text/event-stream` that succeeded on an earlier attempt through the
/// buffered arm, which has no streaming-content-type exemption (unbounded when
/// `max_response_body_size_bytes` is `0`). Hosted acceptance coverage is
/// `functional_retry_test::retry_streams_sse_that_succeeds_before_the_final_attempt`;
/// this guard pins the wiring at every retry dispatch arm (mesh, native-H3,
/// and reqwest).
#[test]
fn retry_dispatch_arms_pass_the_streaming_decision_on_every_attempt() {
    let proxy_src = include_str!("../../../src/proxy/mod.rs");
    let dispatch = proxy_src
        .split("// Replay the original request body on retry.")
        .nth(1)
        .expect("retry-loop attempt dispatch block")
        .split("final_upstream_target = current_target.clone();")
        .next()
        .expect("bounded attempt dispatch block");

    assert!(
        dispatch.contains("proxy_to_backend_mesh_retry(")
            && dispatch.contains("proxy_to_backend_http3_retry(")
            && dispatch.contains("proxy_to_backend_retry("),
        "the bounded block must cover mesh, native-H3, and reqwest retry dispatch arms"
    );
    assert!(
        !dispatch.contains("is_last_attempt")
            && !dispatch.contains("attempt >= retry_config.max_retries"),
        "no retry dispatch arm may gate the response-streaming decision on the attempt index"
    );
    assert_eq!(
        dispatch.matches("should_stream,").count(),
        3,
        "mesh, native-H3, and reqwest retry arms must each forward `should_stream` unchanged"
    );
}

/// STRUCTURAL CONTRACT (issue #3290): a DestinationRule
/// `connectionPool.tcp.maxConnections` refusal is the ONE class that must be
/// pre-wire and backend-health-neutral at the same time, on EVERY pooled
/// transport that can emit it.
///
/// * pre-wire — no socket was opened, so `connection_error` is true and
///   `retry_on_connect_failure` may rotate to another load-balanced target with
///   its own admission lane. That is what the raw-TCP over-cap path does.
/// * health-neutral — the ceiling is the operator's own gateway-side policy,
///   not evidence about the backend. Classifying it as the generic
///   `ConnectionPoolError` (which IS a backend-health signal) made every
///   over-cap refusal record a circuit-breaker failure, a passive-health
///   failure, a load-balancer penalty sample, and an adaptive-concurrency
///   shrink — so saturating a configured cap would eject a perfectly healthy
///   destination. The raw-TCP path records `cb.record_neutral()` for exactly
///   this reason.
#[test]
fn max_connections_refusal_is_pre_wire_and_health_neutral_on_every_transport() {
    use ferrum_edge::_test_support::{
        error_class_is_backend_failure_for_test, error_class_is_health_neutral_for_test,
    };
    use ferrum_edge::backend_conn_limit::BackendConnectionLimitExceeded;
    use ferrum_edge::proxy::grpc_proxy::GrpcBackendUnavailableKind;
    use ferrum_edge::proxy::hbone_pool::HbonePoolError;
    use ferrum_edge::proxy::http2_pool::{Http2PoolError, classify_http2_pool_error};

    let grpc_err = GrpcProxyError::backend_unavailable(
        GrpcBackendUnavailableKind::MaxConnections,
        "gRPC pool over cap".to_string(),
    );
    let grpc = classify_grpc_proxy_error(&grpc_err);

    let h2_err = Http2PoolError::MaxConnectionsExceeded {
        message: "direct HTTP/2 pool over cap".to_string(),
    };
    let direct_h2 = classify_http2_pool_error(&h2_err);

    let hbone_err = HbonePoolError::MaxConnectionsExceeded {
        host: "b".to_string(),
        port: 8080,
        current: 1,
        cap: 1,
    };
    let hbone = hbone_err.error_class();

    // The native-H3 / reqwest-connector surface has no typed enum — the refusal
    // travels as the marker error itself, recognized structurally by the shared
    // boxed-setup classifier.
    let refusal = BackendConnectionLimitExceeded { current: 1, cap: 1 };
    let boxed = classify_boxed_setup_error(&refusal);

    for (transport, class) in [
        ("gRPC", grpc),
        ("direct H2", direct_h2),
        ("HBONE / mesh-mTLS", hbone),
        ("native H3 / boxed setup", boxed),
    ] {
        assert_eq!(
            class,
            ErrorClass::BackendConnectionLimit,
            "{transport}: an over-cap refusal must carry the dedicated class"
        );
        assert!(
            !ferrum_edge::retry::request_reached_wire(class),
            "{transport}: nothing was dialed, so the refusal must stay pre-wire \
             and remain replayable on another target"
        );
        assert!(
            error_class_is_health_neutral_for_test(class),
            "{transport}: a gateway-side ceiling must not trip the circuit \
             breaker, ding passive health, penalize the load balancer, or \
             shrink the adaptive-concurrency permit"
        );
        assert!(
            !error_class_is_backend_failure_for_test(class),
            "{transport}: an over-cap refusal is not a post-wire backend failure"
        );
    }
}

/// The retry loop settles the circuit breaker for every INTERMEDIATE attempt
/// with a direct `record_failure`. Until `BackendConnectionLimit` existed, every
/// retryable class was a genuine backend failure, so that was sound. It is not
/// any more: this pins the neutral branch so an over-cap refusal that rotates
/// targets cannot open the breaker on a healthy destination.
#[test]
fn retry_loop_settles_health_neutral_intermediate_attempts_neutrally() {
    let proxy_src = include_str!("../../../src/proxy/mod.rs");
    let loop_body = proxy_src
        .split("// Record the failed attempt against the current target's circuit breaker")
        .nth(1)
        .expect("retry-loop intermediate circuit-breaker record")
        .split("let delay = retry::retry_delay(retry_config, attempt);")
        .next()
        .expect("bounded intermediate circuit-breaker block");

    assert!(
        loop_body.contains("client_side_no_backend_signal(result.error_class)")
            && loop_body.contains("cb.settle(retry_probe_slot, BreakerOutcome::Neutral)"),
        "an intermediate attempt whose class carries no backend signal must \
         settle the breaker neutrally rather than as a failure"
    );
}

/// A gateway-to-mesh transport refused by a trust withdrawal (issue #3859) is
/// the SAME shape as an over-cap refusal: pre-wire AND backend-health neutral.
///
/// Pre-wire, because nothing was queued on the transport — the accepted
/// generation is already published when the refusal is raised, so a redial
/// builds from the new verifier and succeeds. Health-neutral, because
/// withdrawing a trust root is the operator's own gateway policy, not evidence
/// about the destination workload. Classifying it as the generic
/// `ConnectionPoolError` would record a circuit-breaker failure, a
/// passive-health ding, a load-balancer penalty sample and an
/// adaptive-concurrency shrink for every mesh destination the gateway happened
/// to be talking to at the instant of a revocation — turning a
/// millisecond-scale trust rotation into a breaker-length outage for workloads
/// that did nothing wrong.
#[test]
fn trust_withdrawal_refusal_is_pre_wire_and_health_neutral_on_every_mesh_transport() {
    use ferrum_edge::_test_support::{
        error_class_is_backend_failure_for_test, error_class_is_health_neutral_for_test,
    };
    use ferrum_edge::proxy::grpc_proxy::GrpcBackendUnavailableKind;
    use ferrum_edge::proxy::hbone_pool::HbonePoolError;

    // Both mesh pools raise the one shared pool error.
    let pool = HbonePoolError::TrustWithdrawn.error_class();
    // Native gRPC over either mesh transport carries its own typed kind.
    let grpc = classify_grpc_proxy_error(&GrpcProxyError::backend_unavailable(
        GrpcBackendUnavailableKind::TrustWithdrawn,
        "mesh transport retired by trust withdrawal".to_string(),
    ));

    for (transport, class) in [("HBONE / mesh-mTLS", pool), ("native gRPC", grpc)] {
        assert_eq!(
            class,
            ErrorClass::TrustWithdrawn,
            "{transport}: a trust-withdrawal refusal must carry the dedicated class"
        );
        assert!(
            !ferrum_edge::retry::request_reached_wire(class),
            "{transport}: the refusal is pre-wire, so a retry must be able to \
             re-dial under the freshly published trust generation"
        );
        assert!(
            error_class_is_health_neutral_for_test(class),
            "{transport}: a gateway-side trust withdrawal must not trip the \
             circuit breaker, ding passive health, penalize the load balancer, \
             or shrink the adaptive-concurrency permit"
        );
        assert!(
            !error_class_is_backend_failure_for_test(class),
            "{transport}: a trust-withdrawal refusal is not a post-wire backend failure"
        );
    }

    // The refusal must stay distinguishable from the generic pool error, which
    // IS a backend-health signal.
    assert!(!error_class_is_health_neutral_for_test(
        ErrorClass::ConnectionPoolError
    ));
}

/// A backend `508 Loop Detected` is the deterministic proxy-hop-limit refusal
/// of a downstream gateway (issue #6109): it is never retried, even when an
/// operator lists it, so a looped request cannot multiply at every hop.
#[test]
fn backend_loop_detected_is_never_retried_even_when_listed() {
    let mut config = default_config();
    config.retryable_status_codes = vec![502, 508];
    assert_eq!(ferrum_edge::retry::LOOP_DETECTED_STATUS, 508);
    assert!(should_retry(&config, "GET", &http_response(502), 0));
    for attempt in 0..config.max_retries {
        assert!(
            !should_retry(&config, "GET", &http_response(508), attempt),
            "attempt {attempt}: a backend 508 must not be retried"
        );
    }
}

/// Issue #7160: a native-H3 retry attempt screens the effective `dns_override`
/// exactly as the first attempt does, refusing a denied override before any
/// pool call with the health-neutral egress-policy `502`, instead of relying
/// on the DNS layer's later error.
#[tokio::test]
async fn native_h3_retry_screens_a_denied_dns_override_before_dialing() {
    use ferrum_edge::config::types::{GatewayConfig, Proxy};
    use ferrum_edge::config::{BackendAllowIps, BackendEgressPolicy, EnvConfig};
    use ferrum_edge::proxy::ProxyState;

    let proxy: Proxy = serde_json::from_value(serde_json::json!({
        "id": "h3-retry-dns-override",
        "listen_path": "/retry",
        "backend_scheme": "https",
        "backend_host": "backend.example.test",
        "backend_port": 443,
        "dns_override": "169.254.169.254",
    }))
    .expect("proxy fixture");
    let mut config = GatewayConfig {
        proxies: vec![proxy],
        ..GatewayConfig::default()
    };
    config.normalize_fields();
    let proxy = config.proxies[0].clone();
    assert_eq!(proxy.dns_override.as_deref(), Some("169.254.169.254"));

    let env_config = EnvConfig {
        backend_allow_ips: BackendEgressPolicy::from_allow_ips(BackendAllowIps::Public),
        ..EnvConfig::default()
    };
    let dns_cache = ferrum_edge::dns::DnsCache::new(ferrum_edge::dns::DnsConfig::default());
    let (state, _) = ProxyState::new(GatewayConfig::default(), dns_cache, env_config, None, None)
        .expect("test proxy state should build");

    let response = ferrum_edge::_test_support::proxy_to_backend_http3_retry_for_test(
        &state,
        &proxy,
        "https://backend.example.test/retry",
    )
    .await;

    assert_eq!(response.status_code, 502);
    assert_eq!(
        response.error_class,
        Some(ErrorClass::DispatchPolicyRejected),
        "a denied dns_override is a dispatch-policy refusal, not a backend failure"
    );
    assert!(!response.connection_error);
    assert!(!response.request_on_wire);
    let ResponseBody::Buffered(body) = &response.body else {
        panic!("the egress refusal is a buffered gateway body");
    };
    assert_eq!(
        String::from_utf8_lossy(body),
        r#"{"error":"backend address blocked by egress policy"}"#
    );
}

/// Issue #7158: the open-breaker rejection phase has one spelling on every
/// frontend (`circuit_breaker_open`, as `docs/error_classification.md`
/// documents), so the metrics token interner accepts only that spelling.
#[test]
fn open_breaker_rejection_phase_has_one_spelling() {
    use ferrum_edge::retry::{OBS_CIRCUIT_BREAKER_OPEN, token_for_rejection_phase};

    assert_eq!(
        token_for_rejection_phase("circuit_breaker_open"),
        Some(OBS_CIRCUIT_BREAKER_OPEN)
    );
    assert_eq!(token_for_rejection_phase("circuit_breaker"), None);
}

/// Issue #7159: a transaction summary logs the address of the LB-selected
/// target that served the request, never the route's template `backend_host`
/// (a placeholder when `upstream_id` is set). A cross-cluster HBONE target's
/// synthetic host is not resolvable and is skipped.
#[tokio::test]
async fn summary_backend_ip_resolves_the_target_that_served_the_request() {
    use ferrum_edge::config::EnvConfig;
    use ferrum_edge::config::types::{GatewayConfig, Proxy, UpstreamTarget};
    use ferrum_edge::proxy::ProxyState;

    let proxy: Proxy = serde_json::from_value(serde_json::json!({
        "id": "summary-ip",
        "listen_path": "/summary",
        "backend_scheme": "http",
        "backend_host": "203.0.113.7",
        "backend_port": 8080,
    }))
    .expect("proxy fixture");
    let target = |host: &str| -> UpstreamTarget {
        serde_json::from_value(serde_json::json!({"host": host, "port": 9090}))
            .expect("target fixture")
    };
    let dns_cache = ferrum_edge::dns::DnsCache::new(ferrum_edge::dns::DnsConfig::default());
    let (state, _) = ProxyState::new(
        GatewayConfig::default(),
        dns_cache,
        EnvConfig::default(),
        None,
        None,
    )
    .expect("test proxy state should build");

    let selected = target("198.51.100.4");
    assert_eq!(
        ferrum_edge::_test_support::resolve_summary_backend_ip_for_test(
            &state,
            &proxy,
            Some(&selected),
        )
        .await
        .as_deref(),
        Some("198.51.100.4"),
        "the selected target's address, not the template host"
    );
    assert_eq!(
        ferrum_edge::_test_support::resolve_summary_backend_ip_for_test(&state, &proxy, None)
            .await
            .as_deref(),
        Some("203.0.113.7"),
        "a route without an upstream logs its own backend host"
    );
    let synthetic = target(&format!(
        "{}east|reviews",
        ferrum_edge::proxy::hbone_pool::HBONE_CROSS_CLUSTER_SYNTHETIC_HOST_PREFIX
    ));
    assert_eq!(
        ferrum_edge::_test_support::resolve_summary_backend_ip_for_test(
            &state,
            &proxy,
            Some(&synthetic),
        )
        .await,
        None
    );
}

/// Issue #7159: after a retry rotates targets, every attribution the summary
/// carries follows the attempt that answered. H1/H2 stamps mesh metadata from
/// the record of the final attempt; the H3 buffered loop
/// carries its final URL out (restored with the target when an open breaker
/// refuses the rotation) and logs it, with the final target's address.
#[test]
fn retry_rotation_attributes_mesh_metadata_and_h3_summary_to_the_final_attempt() {
    let proxy = include_str!("../../../src/proxy/mod.rs");
    let squeeze = |text: &str| -> String { text.split_whitespace().collect() };
    let proxy_squeezed = squeeze(proxy);
    assert!(
        proxy_squeezed
            .contains("ctx.end_mesh_attempt();annotate_mesh_attempt(&mutctx,&final_mesh_attempt);"),
        "mesh metadata must name the final attempt"
    );
    let loop_start = proxy
        .find("while retry::should_retry(retry_config, &method, &result, attempt)")
        .expect("HTTP retry loop");
    let loop_tail = &proxy[loop_start..];
    let loop_body = &loop_tail[..loop_tail
        .find("(result, current_cb_target_key, final_upstream_target)")
        .expect("HTTP retry loop end")];
    assert_eq!(
        loop_body
            .matches("final_mesh_attempt = ctx.begin_mesh_attempt(current_target.as_ref());")
            .count(),
        1,
        "every retry records its own attempt"
    );
    let dispatched = loop_body
        .rfind("final_backend_url = Some(current_url.clone());")
        .expect("dispatched attempt attribution");
    let recorded = loop_body
        .find("final_mesh_attempt = ctx.begin_mesh_attempt(")
        .expect("attempt record");
    assert!(recorded < dispatched);

    let server = include_str!("../../../src/http3/server.rs");
    let server_squeezed = squeeze(server);
    assert!(
        server_squeezed
            .contains("pre_rotation_url=Some(std::mem::replace(&mutcurrent_url,next_url));")
    );
    assert!(server_squeezed.contains(
        "current_target=pre_rotation_target;current_cb_target_key=pre_rotation_cb_target_key;ifletSome(url)=pre_rotation_url{current_url=url;}break;"
    ));
    assert!(server_squeezed.contains("current_cb_target_key,current_target,Some(current_url),)"));
    assert!(server_squeezed.contains("letfinal_backend_url=final_url.unwrap_or(backend_url);"));
    assert!(
        server_squeezed
            .contains("backend_target:Some(strip_query_params(&final_backend_url).to_string()),")
    );
    assert!(server_squeezed.contains("crate::proxy::boxed_resolve_summary_backend_ip("));
}

/// Issue #7742: every HTTP-family retry loop reports a failed attempt it
/// retries to passive health and least-latency (breaker skipped, it is settled
/// beside it), and the terminal record never reports that attempt a second
/// time. The plain H1/H2 path is also covered end to end by the functional
/// test `test_retried_failures_reach_passive_health`.
#[test]
fn retried_failed_attempts_reach_passive_health_exactly_once() {
    fn compact(source: &str) -> String {
        source.chars().filter(|c| !c.is_whitespace()).collect()
    }
    let proxy = compact(include_str!("../../../src/proxy/mod.rs"));
    let server = compact(include_str!("../../../src/http3/server.rs"));
    let cross = compact(include_str!("../../../src/http3/cross_protocol.rs"));

    // H1/H2: reported at the intermediate site, skipped by the post-loop and
    // deferred-streaming records for an attempt the loop already reported.
    assert_eq!(
        proxy
            .matches(
                "backend_dispatch::record_backend_outcome_no_conn_end(&state,&proxy,&epoch.load_balancer,upstream_balancer.as_ref(),current_target.as_deref(),current_cb_target_key.as_deref(),result.status_code,result.connection_error,result.error_class,BreakerSettlement::none(),true,backend_admission_started_at.elapsed(),);"
            )
            .count(),
        1
    );
    assert!(proxy.contains(
        "letfinal_health_target=iflast_attempt_recorded{None}else{final_upstream_target.as_deref()};"
    ));
    assert_eq!(
        proxy
            .matches("&&!last_attempt_recorded&&streaming_dispatch_should_defer(")
            .count(),
        2
    );

    // Native H3 loop.
    assert!(server.contains(
        "crate::proxy::backend_dispatch::record_backend_outcome_no_conn_end(&state,&proxy,&epoch.load_balancer,upstream_balancer.as_ref(),current_target.as_deref(),current_cb_target_key.as_deref(),result.status,h3_connection_error(result.handoff.request_on_wire(),result.error_class),result.error_class,crate::proxy::BreakerSettlement::none(),true,backend_admission_start.elapsed(),);"
    ));
    assert!(server.contains(
        "letfinal_health_target=iflast_attempt_recorded{None}else{final_target.as_deref()};"
    ));

    // H3 cross-protocol bridge: reported once the attempt is known not to be
    // served (next attempt admitted, backoff expiry, refused rotated target),
    // so an open next-target breaker that serves it leaves the terminal
    // record as its only report. Three plain loops, each at two sites.
    assert_eq!(
        cross.matches("record_unserved_attempt_health();").count(),
        6
    );
    // The helper, the three plain-loop closures, and three gRPC-loop sites.
    assert_eq!(
        cross
            .matches("record_cross_protocol_unserved_attempt_health(")
            .count(),
        7
    );
}
