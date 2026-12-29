use ferrum_edge::_test_support::take_buffered_response_capacity_refusal_pending_for_test;
use ferrum_edge::config::file_loader::load_config_from_file;
use ferrum_edge::plugins::grpc_web::{GRPC_WEB_CONFIG_KEYS, GrpcWebPlugin};
use ferrum_edge::plugins::security_headers::SecurityHeaders;
use ferrum_edge::plugins::{
    BufferedInitialResponseHeaderPolicyState, HTTP_GRPC_PROTOCOLS, Plugin, PluginFailurePolicy,
    PluginResult, create_plugin, plugin_failure_policy, priority, validate_plugin_config,
};
use ferrum_edge::proxy::grpc_proxy;
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;
use tempfile::TempDir;

use super::plugin_utils::create_test_context;
use ferrum_edge::time_compat::UtcTimestamp;

fn create_grpc_web_context(content_type: &str) -> ferrum_edge::plugins::RequestContext {
    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.path = "/my.Service/MyMethod".to_string();
    ctx.headers
        .insert("content-type".to_string(), content_type.to_string());
    ctx
}

fn create_plugin_default() -> std::sync::Arc<dyn Plugin> {
    create_plugin("grpc_web", &json!({})).unwrap().unwrap()
}

/// The gRPC-Web request media type that selects `mode` (`text` or `binary`).
fn grpc_web_request_content_type(mode: &str) -> &'static str {
    match mode {
        "text" => "application/grpc-web-text",
        "binary" => "application/grpc-web",
        other => panic!("unknown gRPC-Web mode {other}"),
    }
}

/// Run the production request-header hooks (`on_request_received`, then
/// `before_proxy`) for one request and return the context together with the
/// outgoing header map `before_proxy` produced. For a gRPC-Web media type the
/// context then names this instance as translation owner, which is what the
/// owner-scoped body hooks require.
async fn claimed_grpc_web_request(
    plugin: &Arc<dyn Plugin>,
    content_type: &str,
) -> (
    ferrum_edge::plugins::RequestContext,
    HashMap<String, String>,
) {
    let mut ctx = create_grpc_web_context(content_type);
    assert!(matches!(
        plugin.on_request_received(&mut ctx).await,
        PluginResult::Continue
    ));
    let mut headers = ctx.headers.clone();
    assert!(matches!(
        plugin.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    (ctx, headers)
}

/// Translate one backend response body the way the owning instance does in
/// production: a fresh request claimed with the gRPC-Web media type the
/// response is labelled with, then `transform_response_body_with_context`.
async fn translate_owned_response_body(
    plugin: &Arc<dyn Plugin>,
    body: &[u8],
    content_type: Option<&str>,
    response_headers: &HashMap<String, String>,
) -> Option<Vec<u8>> {
    let request_content_type = response_headers
        .get("content-type")
        .map(String::as_str)
        .filter(|ct| ct.starts_with("application/grpc-web"))
        .unwrap_or("application/grpc-web");
    let mut ctx = create_grpc_web_context(request_content_type);
    assert!(matches!(
        plugin.on_request_received(&mut ctx).await,
        PluginResult::Continue
    ));
    plugin
        .transform_response_body_with_context(&mut ctx, body, content_type, response_headers)
        .await
}

fn grpc_web_trailer_payload(body: &[u8]) -> String {
    assert!(
        body.len() >= 5,
        "gRPC-Web trailer frame must include header"
    );
    assert_eq!(body[0], ferrum_edge::_test_support::GRPC_FRAME_TRAILER);
    let len = u32::from_be_bytes([body[1], body[2], body[3], body[4]]) as usize;
    assert_eq!(body.len(), 5 + len);
    String::from_utf8(body[5..].to_vec()).unwrap()
}

fn trailing_grpc_web_trailer_payload(body: &[u8]) -> String {
    let flag_pos = body
        .iter()
        .rposition(|byte| *byte == ferrum_edge::_test_support::GRPC_FRAME_TRAILER)
        .expect("trailing gRPC-Web trailer frame");
    grpc_web_trailer_payload(&body[flag_pos..])
}

// ── Plugin creation ──

#[test]
fn test_plugin_creation_default() {
    let plugin = create_plugin_default();
    assert_eq!(plugin.name(), "grpc_web");
    assert_eq!(plugin.priority(), priority::GRPC_WEB);
    assert!(!plugin.is_auth_plugin());
}

#[test]
fn test_plugin_creation_with_expose_headers() {
    let config = json!({
        "expose_headers": ["custom-header-bin", "x-request-id"]
    });
    let plugin = create_plugin("grpc_web", &config).unwrap().unwrap();
    assert_eq!(plugin.name(), "grpc_web");
}

#[test]
fn test_invalid_expose_headers_rejected() {
    for config in [
        json!({"expose_headers": "x-request-id"}),
        json!({"expose_headers": [42]}),
        json!({"expose_headers": [""]}),
        json!({"expose_headers": ["bad header"]}),
    ] {
        let err = create_plugin("grpc_web", &config)
            .err()
            .expect("invalid expose_headers config must be rejected");
        assert!(err.contains("expose_headers"), "got: {err}");
    }
}

#[test]
fn test_config_must_be_an_object_for_every_json_value_class() {
    // Explicit null is rejected (not an alias for {}). Build-out policy prefers
    // a strict object contract over silent defaulting.
    for config in [
        json!(null),
        json!([]),
        json!("expose_headers: [x-request-id]"),
        json!(42),
        json!(3.5),
        json!(true),
        json!(false),
    ] {
        let err = GrpcWebPlugin::new(&config)
            .err()
            .unwrap_or_else(|| panic!("non-object must be rejected: {config}"));
        assert_eq!(err, "grpc_web: config must be an object", "got: {err}");
        let shared = validate_plugin_config("grpc_web", &config)
            .expect_err("shared admission must reject the same non-object");
        assert_eq!(shared, "grpc_web: config must be an object");
    }
}

#[test]
fn test_valid_empty_and_full_objects_are_accepted() {
    GrpcWebPlugin::new(&json!({})).expect("empty object must preserve default expose list");
    GrpcWebPlugin::new(&json!({
        "expose_headers": ["custom-header-bin", "x-request-id"]
    }))
    .expect("full object must be accepted");
    validate_plugin_config("grpc_web", &json!({})).expect("shared admission accepts {}");
    validate_plugin_config("grpc_web", &json!({"expose_headers": ["x-request-id"]}))
        .expect("shared admission accepts a full object");
    assert_eq!(
        plugin_failure_policy("grpc_web"),
        Some(PluginFailurePolicy::KeepLastKnownGood)
    );
}

#[test]
fn test_unknown_keys_rejected_with_path_qualified_suggestions() {
    let err = GrpcWebPlugin::new(&json!({"expose_header": ["x-request-id"]}))
        .err()
        .expect("singular/plural typo must be rejected");
    assert_eq!(
        err,
        "grpc_web: `config`: unknown configuration key(s): \"config.expose_header\" (did you mean `expose_headers`?)"
    );

    let err = GrpcWebPlugin::new(&json!({
        "z_unknown": true,
        "expose_headers": ["x-request-id"],
        "a_unknown": false,
        "expose_headerz": []
    }))
    .err()
    .expect("multiple unknown keys must be rejected deterministically");
    assert_eq!(
        err,
        "grpc_web: `config`: unknown configuration key(s): \"config.a_unknown\", \"config.expose_headerz\" (did you mean `expose_headers`?), \"config.z_unknown\""
    );
    assert_eq!(GRPC_WEB_CONFIG_KEYS, &["expose_headers"]);
}

#[test]
fn test_shared_admin_file_and_snapshot_admission_reject_invalid_shapes() {
    let typo = json!({"expose_header": ["x-request-id"]});
    let shared = validate_plugin_config("grpc_web", &typo)
        .expect_err("shared validate_plugin_config must reject typos");
    assert!(shared.contains("config.expose_header"), "got: {shared}");
    assert!(
        shared.contains("did you mean `expose_headers`"),
        "got: {shared}"
    );

    let now = UtcTimestamp::now();
    let plugin_config = ferrum_edge::config::types::PluginConfig {
        labels: Default::default(),
        id: "grpc-web-admin".to_string(),
        plugin_name: "grpc_web".to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        config: typo.clone(),
        scope: ferrum_edge::config::types::PluginScope::Global,
        proxy_id: None,
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: now,
        updated_at: now,
    };
    let admin = ferrum_edge::_test_support::validate_admin_plugin_config_for_test(&plugin_config)
        .expect_err("admin validation must reject unknown keys");
    assert!(admin.contains("config.expose_header"), "got: {admin}");

    let directory = TempDir::new().unwrap();
    let config_path = directory.path().join("grpc-web-bad.json");
    let file_config = json!({
        "version": "1",
        "proxies": [{
            "id": "grpc",
            "listen_path": "/",
            "backend_host": "127.0.0.1",
            "backend_port": 9000
        }],
        "consumers": [],
        "plugin_configs": [{
            "id": "grpc-web",
            "plugin_name": "grpc_web",
            "config": typo,
            "scope": "global",
            "enabled": true
        }]
    });
    std::fs::write(&config_path, serde_json::to_vec(&file_config).unwrap()).unwrap();
    let file_err = load_config_from_file(
        config_path.to_str().expect("utf-8 temp path"),
        30,
        &ferrum_edge::config::BackendEgressPolicy::unrestricted(),
        "ferrum",
    )
    .expect_err("file mode must reject unknown grpc_web keys");
    assert!(
        file_err.to_string().contains("1 plugin config error(s)"),
        "got: {file_err}"
    );

    // Database / CP / DP snapshot admission all call validate_plugin_config
    // through the shared constructor — pin that surface for non-object null too.
    let null_err = validate_plugin_config("grpc_web", &json!(null))
        .expect_err("CP-DP/database snapshot admission must reject null");
    assert_eq!(null_err, "grpc_web: config must be an object");
}

// ── on_request_received — detection and header rewriting ──

#[tokio::test]
async fn test_detects_grpc_web_binary() {
    let plugin = create_plugin_default();
    let mut ctx = create_grpc_web_context("application/grpc-web");

    let result = plugin.on_request_received(&mut ctx).await;
    assert!(matches!(result, PluginResult::Continue));

    assert_eq!(ctx.metadata.get("grpc_web_mode").unwrap(), "binary");
    assert_eq!(
        ctx.metadata.get("grpc_web_original_ct").unwrap(),
        "application/grpc-web"
    );
    assert_eq!(ctx.headers.get("content-type").unwrap(), "application/grpc");
}

#[tokio::test]
async fn test_request_decode_mode_is_independent_from_accept_response_mode() {
    let plugin = create_plugin_default();

    let mut binary_request = create_grpc_web_context("application/grpc-web+proto");
    binary_request.headers.insert(
        "accept".to_string(),
        "application/grpc-web-text; charset=utf-8".to_string(),
    );
    assert!(matches!(
        plugin.on_request_received(&mut binary_request).await,
        PluginResult::Continue
    ));
    assert_eq!(
        binary_request
            .metadata
            .get("grpc_web_mode")
            .map(String::as_str),
        Some("binary")
    );
    assert_eq!(
        binary_request
            .metadata
            .get("grpc_web_original_ct")
            .map(String::as_str),
        Some("application/grpc-web-text+proto")
    );

    let mut text_request = create_grpc_web_context("application/grpc-web-text+json");
    text_request.headers.insert(
        "accept".to_string(),
        "Application/Grpc-Web; Q=1".to_string(),
    );
    assert!(matches!(
        plugin.on_request_received(&mut text_request).await,
        PluginResult::Continue
    ));
    assert_eq!(
        text_request
            .metadata
            .get("grpc_web_mode")
            .map(String::as_str),
        Some("text")
    );
    assert_eq!(
        text_request
            .metadata
            .get("grpc_web_original_ct")
            .map(String::as_str),
        Some("application/grpc-web+json")
    );
}

#[tokio::test]
async fn test_accept_rejection_stays_http_406_and_internal_marker_is_consumed() {
    let plugin = create_plugin_default();
    for accept in [
        "text/html",
        "application/grpc-web;q=bogus",
        "application/grpc-web;q=broken",
        "application/grpc-web;q=0, application/grpc-web-text;q=0",
        "application/grpc-web-text; note=\"unterminated",
    ] {
        let mut ctx = create_grpc_web_context("application/grpc-web+proto");
        ctx.headers.insert("accept".to_string(), accept.to_string());
        let PluginResult::Reject {
            status_code,
            body,
            headers,
        } = plugin.on_request_received(&mut ctx).await
        else {
            panic!("invalid or unacceptable Accept must reject: {accept}");
        };
        assert_eq!(status_code, 406);
        assert!(!plugin.should_buffer_response_body(&ctx));
        assert!(!plugin.may_modify_response_content_type(&ctx, Some("application/grpc")));
        let mut response_headers = HashMap::from([
            ("content-type".to_string(), "application/json".to_string()),
            ("vary".to_string(), "Accept".to_string()),
        ]);
        assert!(matches!(
            plugin
                .after_proxy(&mut ctx, status_code, &mut response_headers)
                .await,
            PluginResult::Continue
        ));
        assert_eq!(
            response_headers.get("content-type").map(String::as_str),
            Some("application/json")
        );
        assert!(!response_headers.contains_key("x-grpc-web"));
        assert!(
            ferrum_edge::plugins::grpc_web::translated_error_response(&ctx, 14, "blocked")
                .is_none()
        );
        let normalized = ferrum_edge::_test_support::normalize_reject_response(
            http::StatusCode::from_u16(status_code).expect("status"),
            body.as_bytes(),
            &headers,
            true,
        );
        assert_eq!(normalized.http_status, http::StatusCode::NOT_ACCEPTABLE);
        assert_eq!(normalized.body, body.as_bytes());
        assert!(normalized.grpc_status.is_none());
        assert_eq!(
            normalized.headers.get("vary").map(String::as_str),
            Some("Accept")
        );
        assert!(
            !normalized
                .headers
                .contains_key("x-ferrum-grpc-web-accept-rejected")
        );
    }
}

#[tokio::test]
async fn test_may_modify_response_content_type_tracks_grpc_web_request() {
    let plugin = create_plugin_default();

    // A gRPC-Web request records its original content-type in
    // on_request_received; after_proxy relabels the response back to the
    // gRPC-Web variant, so an independently buffered response must be
    // inspected against the final representation rather than trusting the
    // backend's application/grpc header.
    let mut ctx = create_grpc_web_context("application/grpc-web");
    let _ = plugin.on_request_received(&mut ctx).await;
    // The marker is the precise signal; the backend response type is irrelevant
    // (the relabel keys off the recorded request content-type).
    assert!(plugin.may_modify_response_content_type(&ctx, Some("application/grpc")));

    // A non-gRPC-Web request records no marker, so no relabel will occur.
    let plain = create_test_context();
    assert!(!plugin.may_modify_response_content_type(&plain, Some("application/grpc")));
}

#[tokio::test]
async fn test_grpc_web_response_translation_does_not_vote_for_buffering() {
    let plugin = create_plugin_default();

    let native = create_grpc_web_context("application/grpc");
    assert!(!plugin.should_buffer_response_body(&native));

    let http = create_grpc_web_context("application/json");
    assert!(!plugin.should_buffer_response_body(&http));

    let mut grpc_web = create_grpc_web_context("application/grpc-web");
    let result = plugin.on_request_received(&mut grpc_web).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(!plugin.should_buffer_response_body(&grpc_web));

    let mut grpc_web_text = create_grpc_web_context("application/grpc-web-text");
    let result = plugin.on_request_received(&mut grpc_web_text).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(!plugin.should_buffer_response_body(&grpc_web_text));
}

#[test]
fn streaming_trailers_only_excludes_gateway_authored_initial_headers() {
    let pristine_names = std::collections::HashSet::from([
        "content-type".to_string(),
        "grpc-status".to_string(),
        "grpc-message".to_string(),
        "x-backend-terminal".to_string(),
    ]);
    let mut headers = HashMap::from([
        (
            "content-type".to_string(),
            "application/grpc-web+proto".to_string(),
        ),
        ("grpc-status".to_string(), "7".to_string()),
        ("grpc-message".to_string(), "denied".to_string()),
        ("x-backend-terminal".to_string(), "kept".to_string()),
        (
            "x-security-policy".to_string(),
            "gateway-enforced".to_string(),
        ),
    ]);

    let terminal = ferrum_edge::_test_support::take_streaming_initial_terminal_metadata_for_test(
        &mut headers,
        true,
        &pristine_names,
    );

    assert_eq!(terminal.get("grpc-status").map(String::as_str), Some("7"));
    assert_eq!(
        terminal.get("x-backend-terminal").map(String::as_str),
        Some("kept")
    );
    assert!(!terminal.contains_key("x-security-policy"));
    assert!(!headers.contains_key("grpc-status"));
    assert!(!headers.contains_key("x-backend-terminal"));
    assert_eq!(
        headers.get("content-type").map(String::as_str),
        Some("application/grpc-web+proto")
    );
    assert_eq!(
        headers.get("x-security-policy").map(String::as_str),
        Some("gateway-enforced")
    );
}

#[tokio::test]
async fn test_translated_error_response_binary_uses_grpc_web_trailer_frame() {
    let plugin = create_plugin_default();
    let mut ctx = create_grpc_web_context("application/grpc-web+proto");
    plugin.on_request_received(&mut ctx).await;

    let response =
        ferrum_edge::plugins::grpc_web::translated_error_response(&ctx, 14, "blocked").unwrap();

    assert_eq!(
        response.headers.get("content-type").map(String::as_str),
        Some("application/grpc-web+proto")
    );
    assert_eq!(
        response.headers.get("x-grpc-web").map(String::as_str),
        Some("1")
    );
    assert!(!response.headers.contains_key("grpc-status"));
    assert!(!response.headers.contains_key("grpc-message"));
    assert_eq!(
        response
            .headers
            .get("access-control-expose-headers")
            .map(String::as_str),
        Some("grpc-status, grpc-message, grpc-status-details-bin")
    );
    let payload = grpc_web_trailer_payload(&response.body);
    assert!(payload.contains("grpc-status: 14\r\n"));
    assert!(payload.contains("grpc-message: blocked\r\n"));
}

#[tokio::test]
async fn test_translated_error_response_text_base64_encodes_trailer_frame() {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;

    let plugin = create_plugin_default();
    let mut ctx = create_grpc_web_context("application/grpc-web-text");
    plugin.on_request_received(&mut ctx).await;

    let response =
        ferrum_edge::plugins::grpc_web::translated_error_response(&ctx, 14, "blocked").unwrap();

    assert_eq!(
        response.headers.get("content-type").map(String::as_str),
        Some("application/grpc-web-text")
    );
    assert_eq!(
        response.headers.get("x-grpc-web").map(String::as_str),
        Some("1")
    );
    assert!(!response.headers.contains_key("grpc-status"));
    assert!(!response.headers.contains_key("grpc-message"));
    let decoded = BASE64.decode(&response.body).unwrap();
    let payload = grpc_web_trailer_payload(&decoded);
    assert!(payload.contains("grpc-status: 14\r\n"));
    assert!(payload.contains("grpc-message: blocked\r\n"));
}

#[test]
fn test_error_response_for_content_type_text_base64_encodes_trailer_frame() {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;

    let response = ferrum_edge::plugins::grpc_web::error_response_for_content_type(
        "application/grpc-web-text",
        14,
        "blocked",
    );

    assert_eq!(
        response.headers.get("content-type").map(String::as_str),
        Some("application/grpc-web-text")
    );
    assert_eq!(
        response.headers.get("x-grpc-web").map(String::as_str),
        Some("1")
    );
    assert!(!response.headers.contains_key("grpc-status"));
    assert!(!response.headers.contains_key("grpc-message"));
    let decoded = BASE64.decode(&response.body).unwrap();
    let payload = grpc_web_trailer_payload(&decoded);
    assert!(payload.contains("grpc-status: 14\r\n"));
    assert!(payload.contains("grpc-message: blocked\r\n"));
}

#[tokio::test]
async fn test_detects_grpc_web_binary_proto() {
    let plugin = create_plugin_default();
    let mut ctx = create_grpc_web_context("application/grpc-web+proto");

    let result = plugin.on_request_received(&mut ctx).await;
    assert!(matches!(result, PluginResult::Continue));

    assert_eq!(ctx.metadata.get("grpc_web_mode").unwrap(), "binary");
    assert_eq!(ctx.headers.get("content-type").unwrap(), "application/grpc");
}

#[tokio::test]
async fn test_detects_grpc_web_text() {
    let plugin = create_plugin_default();
    let mut ctx = create_grpc_web_context("application/grpc-web-text");

    let result = plugin.on_request_received(&mut ctx).await;
    assert!(matches!(result, PluginResult::Continue));

    assert_eq!(ctx.metadata.get("grpc_web_mode").unwrap(), "text");
    assert_eq!(ctx.headers.get("content-type").unwrap(), "application/grpc");
}

#[tokio::test]
async fn test_detects_grpc_web_text_proto() {
    let plugin = create_plugin_default();
    let mut ctx = create_grpc_web_context("application/grpc-web-text+proto");

    let result = plugin.on_request_received(&mut ctx).await;
    assert!(matches!(result, PluginResult::Continue));

    assert_eq!(ctx.metadata.get("grpc_web_mode").unwrap(), "text");
}

#[tokio::test]
async fn test_ignores_native_grpc() {
    let plugin = create_plugin_default();
    let mut ctx = create_grpc_web_context("application/grpc");

    let result = plugin.on_request_received(&mut ctx).await;
    assert!(matches!(result, PluginResult::Continue));

    // Should NOT be marked as gRPC-Web
    assert!(!ctx.metadata.contains_key("grpc_web_mode"));
    // Content-type should remain unchanged
    assert_eq!(ctx.headers.get("content-type").unwrap(), "application/grpc");
}

#[tokio::test]
async fn test_ignores_non_grpc() {
    let plugin = create_plugin_default();
    let mut ctx = create_grpc_web_context("application/json");

    let result = plugin.on_request_received(&mut ctx).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(!ctx.metadata.contains_key("grpc_web_mode"));
}

#[tokio::test]
async fn test_ignores_missing_content_type() {
    let plugin = create_plugin_default();
    let mut ctx = create_test_context();
    ctx.headers.remove("content-type");

    let result = plugin.on_request_received(&mut ctx).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(!ctx.metadata.contains_key("grpc_web_mode"));
}

// Regression: a client could spoof the internal `x-grpc-web-mode` header to
// trigger base64 decoding of a non-gRPC-Web request body. The plugin must
// strip the inbound header unconditionally; only `before_proxy` may inject
// it after a content-type-based detection.
#[tokio::test]
async fn test_strips_client_supplied_x_grpc_web_mode_for_non_grpc_web() {
    let plugin = create_plugin_default();
    let mut ctx = create_grpc_web_context("application/json");
    ctx.headers
        .insert("x-grpc-web-mode".to_string(), "text".to_string());
    ctx.headers
        .insert("x_grpc_web_mode".to_string(), "text".to_string());

    let result = plugin.on_request_received(&mut ctx).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(
        !ctx.headers.contains_key("x-grpc-web-mode")
            && !ctx.headers.contains_key("x_grpc_web_mode"),
        "client-supplied x-grpc-web-mode must be removed before backend dispatch"
    );
    assert!(
        !ctx.metadata.contains_key("grpc_web_mode"),
        "non-grpc-web request must not be flagged as grpc-web"
    );
}

// Regression: end-to-end verification that a spoofed `x-grpc-web-mode: text`
// on a non-gRPC-Web content-type does NOT trigger base64-decoding of the
// request body. The strip in `on_request_received` keeps the reserved header
// out of every later phase, and the body hook decodes only for a request this
// instance claimed from its content type.
#[tokio::test]
async fn test_spoofed_x_grpc_web_mode_does_not_base64_decode_non_grpc_web_body() {
    use base64::Engine;
    let plugin = create_plugin_default();

    // A valid-looking base64 JSON body the attacker wants decoded
    let json_body = br#"{"user":"alice","action":"delete"}"#;
    let base64_body = base64::engine::general_purpose::STANDARD.encode(json_body);

    let mut ctx = create_grpc_web_context("application/json");
    ctx.headers
        .insert("x-grpc-web-mode".to_string(), "text".to_string());

    // on_request_received must strip the spoofed header and NOT mark the
    // request as gRPC-Web, since the content-type is JSON.
    plugin.on_request_received(&mut ctx).await;
    assert!(!ctx.headers.contains_key("x-grpc-web-mode"));
    assert!(!ctx.metadata.contains_key("grpc_web_mode"));

    let mut outgoing = ctx.headers.clone();
    plugin.before_proxy(&mut ctx, &mut outgoing).await;
    assert!(!outgoing.contains_key("x-grpc-web-mode"));

    // The unclaimed request must reach the backend undecoded, and the final
    // hook must not judge it as gRPC-Web framing.
    let decoded = plugin
        .transform_request_body_with_context(
            &mut ctx,
            base64_body.as_bytes(),
            Some("application/json"),
            &outgoing,
        )
        .await;
    assert!(
        decoded.is_none(),
        "the body hook must leave non-gRPC-Web bodies untouched, got: {decoded:?}"
    );
    assert!(matches!(
        plugin
            .on_final_request_body_with_context(&mut ctx, &outgoing, base64_body.as_bytes())
            .await,
        PluginResult::Continue
    ));
}

#[tokio::test]
async fn test_strips_client_supplied_x_grpc_web_mode_then_redetects() {
    // Client sends a real grpc-web-text request AND a misleading marker — plugin
    // should drop the client's marker, detect via content-type, and keep the
    // mode in owner-scoped metadata only.
    let plugin = create_plugin_default();
    let mut ctx = create_grpc_web_context("application/grpc-web-text");
    ctx.headers
        .insert("x-grpc-web-mode".to_string(), "binary".to_string());

    plugin.on_request_received(&mut ctx).await;
    // Content-type-based detection wins
    assert_eq!(ctx.metadata.get("grpc_web_mode").unwrap(), "text");

    let mut headers = ctx.headers.clone();
    plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(!headers.contains_key("x-grpc-web-mode"));
    assert_eq!(headers.get("content-type").unwrap(), "application/grpc");
}

// ── before_proxy — outgoing header rewriting ──

#[tokio::test]
async fn test_before_proxy_rewrites_headers() {
    let plugin = create_plugin_default();
    let mut ctx = create_grpc_web_context("application/grpc-web");
    plugin.on_request_received(&mut ctx).await;

    let mut headers = HashMap::new();
    headers.insert(
        "content-type".to_string(),
        "application/grpc-web".to_string(),
    );
    headers.insert("x-grpc-web".to_string(), "1".to_string());
    headers.insert("x_grpc_web".to_string(), "1".to_string());

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(headers.get("content-type").unwrap(), "application/grpc");
    // x-grpc-web request header stripped, in every spelling a backend reads as it
    assert!(!headers.contains_key("x-grpc-web"));
    assert!(!headers.contains_key("x_grpc_web"));
    // The mode stays in owner-scoped metadata; no wire marker is planted.
    assert!(!headers.contains_key("x-grpc-web-mode"));
    assert_eq!(ctx.metadata.get("grpc_web_mode").unwrap(), "binary");
}

#[tokio::test]
async fn test_before_proxy_keeps_text_mode_out_of_backend_headers() {
    let plugin = create_plugin_default();
    let mut ctx = create_grpc_web_context("application/grpc-web-text");
    plugin.on_request_received(&mut ctx).await;

    let mut headers = HashMap::new();
    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(!headers.contains_key("x-grpc-web-mode"));
    assert_eq!(ctx.metadata.get("grpc_web_mode").unwrap(), "text");
}

#[tokio::test]
async fn test_before_proxy_noop_for_non_grpc_web() {
    let plugin = create_plugin_default();
    let mut ctx = create_grpc_web_context("application/grpc");
    // Don't call on_request_received — metadata not set

    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/grpc".to_string());

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(headers.get("content-type").unwrap(), "application/grpc");
    // No mode marker should be injected
    assert!(!headers.contains_key("x-grpc-web-mode"));
}

// ── should_buffer_request_body ──

#[tokio::test]
async fn test_buffer_request_body_text_mode() {
    let plugin = create_plugin_default();
    let mut ctx = create_grpc_web_context("application/grpc-web-text");

    assert!(matches!(
        plugin.on_request_received(&mut ctx).await,
        PluginResult::Continue
    ));
    assert!(plugin.should_buffer_request_body(&ctx));
}

#[tokio::test]
async fn test_buffer_request_body_binary_mode_for_complete_validation() {
    let plugin = create_plugin_default();
    let mut ctx = create_grpc_web_context("application/grpc-web");

    assert!(matches!(
        plugin.on_request_received(&mut ctx).await,
        PluginResult::Continue
    ));
    assert!(plugin.should_buffer_request_body(&ctx));
}

#[test]
fn test_forged_grpc_web_mode_metadata_cannot_trigger_translation_or_buffering() {
    use ferrum_edge::plugins::grpc_web::request_is_grpc_web_translated;

    let plugin = create_plugin_default();
    for mode in ["binary", "text"] {
        let mut ctx = create_grpc_web_context("application/grpc");
        ctx.metadata
            .insert("grpc_web_mode".to_string(), mode.to_string());
        assert!(
            !request_is_grpc_web_translated(&ctx),
            "plugin-writable grpc_web_mode={mode:?} alone must not mark a request translated (#7811)"
        );
        assert!(
            !plugin.should_buffer_request_body(&ctx),
            "plugin-writable grpc_web_mode={mode:?} alone must not force request buffering (#7811)"
        );
    }
}

#[tokio::test]
async fn test_removing_informational_grpc_web_mode_metadata_keeps_typed_translation_state() {
    use ferrum_edge::plugins::grpc_web::request_is_grpc_web_translated;

    let plugin = create_plugin_default();
    let mut ctx = create_grpc_web_context("application/grpc-web-text");
    assert!(matches!(
        plugin.on_request_received(&mut ctx).await,
        PluginResult::Continue
    ));
    // Metadata stays populated as an informational value for logging.
    assert_eq!(
        ctx.metadata.get("grpc_web_mode").map(String::as_str),
        Some("text")
    );
    // Clearing that metadata does not clear the typed translation state.
    ctx.metadata.remove("grpc_web_mode");
    assert!(request_is_grpc_web_translated(&ctx));
    assert!(plugin.should_buffer_request_body(&ctx));
}

#[tokio::test]
async fn test_clearing_all_metadata_after_claim_keeps_owner_hooks_failing_closed() {
    use ferrum_edge::plugins::grpc_web::request_is_grpc_web_translated;

    let plugin = create_plugin_default();
    let mut ctx = create_grpc_web_context("application/grpc-web-text");
    assert!(matches!(
        plugin.on_request_received(&mut ctx).await,
        PluginResult::Continue
    ));
    assert!(request_is_grpc_web_translated(&ctx));

    // Simulate a subsequent custom plugin wiping `ctx.metadata` (including
    // `grpc_web.owner` and `grpc_web_mode`). Typed ownership must survive so
    // the owner's `before_proxy` and `on_final_request_body_with_context`
    // hooks still run and fail closed instead of skipping an undecoded body.
    ctx.metadata.clear();
    assert!(request_is_grpc_web_translated(&ctx));
    assert!(plugin.should_buffer_request_body(&ctx));

    let mut headers = ctx.headers.clone();
    assert!(
        matches!(
            plugin.before_proxy(&mut ctx, &mut headers).await,
            PluginResult::Reject {
                status_code: 400,
                ..
            }
        ),
        "before_proxy must still fail closed when metadata was wiped after claim"
    );
    assert!(
        matches!(
            plugin
                .on_final_request_body_with_context(&mut ctx, &headers, b"undecoded-base64")
                .await,
            PluginResult::Reject {
                status_code: 400,
                ..
            }
        ),
        "on_final_request_body_with_context must still fail closed when metadata was wiped"
    );
}

#[test]
fn test_no_buffer_request_body_no_metadata() {
    let plugin = create_plugin_default();
    let ctx = create_grpc_web_context("application/grpc");

    assert!(!plugin.should_buffer_request_body(&ctx));
}

// ── transform_request_body_with_context — base64 decoding ──

#[tokio::test]
async fn test_transform_request_body_base64_decode() {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;

    let plugin = create_plugin_default();

    // Build a valid gRPC frame: flag=0x00, length=5, payload="hello"
    let mut grpc_frame = vec![0x00u8];
    grpc_frame.extend_from_slice(&5u32.to_be_bytes());
    grpc_frame.extend_from_slice(b"hello");

    // Base64-encode it (simulating gRPC-Web text mode)
    let encoded = BASE64.encode(&grpc_frame);

    let (mut ctx, headers) = claimed_grpc_web_request(&plugin, "application/grpc-web-text").await;
    let result = plugin
        .transform_request_body_with_context(
            &mut ctx,
            encoded.as_bytes(),
            Some("application/grpc"),
            &headers,
        )
        .await;

    assert_eq!(result.expect("text mode must decode"), grpc_frame);
}

#[tokio::test]
async fn test_transform_request_body_binary_passthrough() {
    let plugin = create_plugin_default();

    // Binary gRPC frame — should not be transformed (mode is "binary")
    let mut grpc_frame = vec![0x00u8];
    grpc_frame.extend_from_slice(&5u32.to_be_bytes());
    grpc_frame.extend_from_slice(b"hello");

    let (mut ctx, headers) = claimed_grpc_web_request(&plugin, "application/grpc-web").await;
    let result = plugin
        .transform_request_body_with_context(
            &mut ctx,
            &grpc_frame,
            Some("application/grpc"),
            &headers,
        )
        .await;

    // Binary mode: no transformation
    assert!(result.is_none());
}

#[tokio::test]
async fn test_transform_request_body_unclaimed_request() {
    let plugin = create_plugin_default();

    // Native gRPC: no instance claims translation.
    let (mut ctx, headers) = claimed_grpc_web_request(&plugin, "application/grpc").await;
    let result = plugin
        .transform_request_body_with_context(
            &mut ctx,
            b"some data",
            Some("application/grpc"),
            &headers,
        )
        .await;

    // Not a gRPC-Web request — no transformation
    assert!(result.is_none());
}

#[tokio::test]
async fn test_transform_request_body_invalid_base64_is_rejected_by_the_final_hook() {
    let plugin = create_plugin_default();

    // Invalid base64 data in text mode
    let body = b"not!!!valid===base64";
    let (mut ctx, headers) = claimed_grpc_web_request(&plugin, "application/grpc-web-text").await;

    let result = plugin
        .transform_request_body_with_context(&mut ctx, body, Some("application/grpc"), &headers)
        .await;
    assert!(result.is_none());

    // The decode failure is latched, so the final hook rejects the raw body.
    assert_grpc_web_request_rejected(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, body)
            .await,
        "undecodable text body",
    );
}

#[tokio::test]
async fn test_transform_request_body_empty() {
    let plugin = create_plugin_default();
    let (mut ctx, headers) = claimed_grpc_web_request(&plugin, "application/grpc-web-text").await;

    let result = plugin
        .transform_request_body_with_context(&mut ctx, &[], Some("application/grpc"), &headers)
        .await;

    assert!(result.is_none());
}

// ── on_final_request_body — validation ──

fn request_frame(flag: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.push(flag);
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn assert_grpc_web_request_rejected(result: PluginResult, case: &str) {
    match result {
        PluginResult::Reject {
            status_code,
            body,
            headers,
        } => {
            assert_eq!(status_code, 400, "{case}");
            assert!(body.contains("Invalid gRPC-Web request"), "{case}: {body}");
            assert_eq!(
                headers.get("content-type").map(String::as_str),
                Some("application/grpc"),
                "{case}"
            );
        }
        other => panic!("{case}: expected rejection, got {other:?}"),
    }
}

#[tokio::test]
async fn test_final_request_body_accepts_complete_single_and_multiple_frames_in_both_modes() {
    let plugin = create_plugin_default();
    let single = request_frame(0x00, b"hello");
    let mut multiple = request_frame(0x00, b"one");
    multiple.extend_from_slice(&request_frame(0x00, b"two"));

    for mode in ["text", "binary"] {
        let (mut ctx, headers) =
            claimed_grpc_web_request(&plugin, grpc_web_request_content_type(mode)).await;
        for body in [&single, &multiple] {
            assert!(matches!(
                plugin
                    .on_final_request_body_with_context(&mut ctx, &headers, body)
                    .await,
                PluginResult::Continue
            ));
        }
    }
}

#[tokio::test]
async fn test_final_request_body_compressed_flag_requires_declared_non_identity_encoding() {
    let plugin = create_plugin_default();
    let body = request_frame(0x01, b"compressed-payload");

    for mode in ["text", "binary"] {
        let (mut ctx, claimed_headers) =
            claimed_grpc_web_request(&plugin, grpc_web_request_content_type(mode)).await;
        let mut valid = claimed_headers.clone();
        valid.insert("Grpc-Encoding".to_string(), "gzip".to_string());
        assert!(matches!(
            plugin
                .on_final_request_body_with_context(&mut ctx, &valid, &body)
                .await,
            PluginResult::Continue
        ));

        for (case, encoding) in [
            ("missing", None),
            ("empty", Some("")),
            ("identity", Some("identity")),
            ("list", Some("gzip, br")),
            ("invalid token", Some("gzip br")),
        ] {
            let mut invalid = claimed_headers.clone();
            if let Some(encoding) = encoding {
                invalid.insert("grpc-encoding".to_string(), encoding.to_string());
            }
            assert_grpc_web_request_rejected(
                plugin
                    .on_final_request_body_with_context(&mut ctx, &invalid, &body)
                    .await,
                case,
            );
        }

        let mut duplicate = claimed_headers.clone();
        duplicate.insert("grpc-encoding".to_string(), "gzip".to_string());
        duplicate.insert("Grpc-Encoding".to_string(), "br".to_string());
        assert_grpc_web_request_rejected(
            plugin
                .on_final_request_body_with_context(&mut ctx, &duplicate, &body)
                .await,
            "duplicate grpc-encoding",
        );
    }
}

#[tokio::test]
async fn test_final_request_body_rejects_every_malformed_envelope_boundary() {
    let plugin = create_plugin_default();
    let complete = request_frame(0x00, b"ok");
    let mut invalid_later_flag = complete.clone();
    invalid_later_flag.extend_from_slice(&request_frame(0x42, b"later"));
    let mut data_then_trailer = complete.clone();
    data_then_trailer.extend_from_slice(&request_frame(0x80, b"grpc-status: 0\r\n"));
    let mut trailer_then_data = request_frame(0x80, b"grpc-status: 0\r\n");
    trailer_then_data.extend_from_slice(&complete);
    let mut trailing_byte = complete.clone();
    trailing_byte.push(0);

    let mut cases = vec![
        ("empty", Vec::new()),
        ("invalid first flag", request_frame(0x42, b"bad")),
        ("invalid later flag", invalid_later_flag),
        (
            "request trailer",
            request_frame(0x80, b"grpc-status: 0\r\n"),
        ),
        (
            "compressed request trailer",
            request_frame(0x81, b"trailers"),
        ),
        ("data then trailer", data_then_trailer),
        ("trailer then data", trailer_then_data),
        ("trailing byte", trailing_byte),
        (
            "u32 max declared length",
            vec![0x00, 0xff, 0xff, 0xff, 0xff],
        ),
    ];
    for header_len in 1..5 {
        cases.push(("truncated first header", vec![0; header_len]));
        let mut later = complete.clone();
        later.extend_from_slice(&[0; 4][..header_len]);
        cases.push(("truncated later header", later));
    }
    for present in 0..5 {
        let mut truncated = vec![0x00];
        truncated.extend_from_slice(&5u32.to_be_bytes());
        truncated.extend_from_slice(&b"hello"[..present]);
        cases.push(("truncated payload", truncated));
    }

    for mode in ["text", "binary"] {
        let (mut ctx, headers) =
            claimed_grpc_web_request(&plugin, grpc_web_request_content_type(mode)).await;
        for (case, body) in &cases {
            assert_grpc_web_request_rejected(
                plugin
                    .on_final_request_body_with_context(&mut ctx, &headers, body)
                    .await,
                case,
            );
        }
    }
}

// ── Request-side trailer frames (issue #3291) ──

/// Drive the owner-scoped request-body pipeline for one gRPC-Web request and
/// report `(backend-bound body, staged trailers, final-hook outcome)`.
async fn run_grpc_web_request_pipeline(
    content_type: &str,
    wire_body: &[u8],
) -> (Vec<u8>, Option<Vec<(String, String)>>, PluginResult) {
    let plugin = create_plugin_default();
    let mut ctx = create_grpc_web_context(content_type);
    assert!(matches!(
        plugin.on_request_received(&mut ctx).await,
        PluginResult::Continue
    ));

    let mut headers = ctx.headers.clone();
    assert!(matches!(
        plugin.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));

    let transformed = plugin
        .transform_request_body_with_context(&mut ctx, wire_body, None, &headers)
        .await
        .unwrap_or_else(|| wire_body.to_vec());
    let staged = ferrum_edge::_test_support::staged_grpc_web_request_trailers(&ctx);
    let outcome = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &transformed)
        .await;
    (transformed, staged, outcome)
}

fn grpc_web_text_body(binary: &[u8]) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .encode(binary)
        .into_bytes()
}

fn segmented_grpc_web_text_body(message: &[u8], trailer: &[u8]) -> Vec<u8> {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;

    let mut wire = STANDARD.encode(message);
    wire.push_str(&STANDARD.encode(trailer));
    wire.into_bytes()
}

#[test]
fn split_request_trailer_frame_reports_data_boundary_and_metadata() {
    let mut body = request_frame(0x00, b"hello");
    let data_end = body.len();
    body.extend_from_slice(&request_frame(
        0x80,
        b"x-app-id: 42\r\nX-Trace-Bin: AAEC\r\nx-app-id: 43\r\n",
    ));

    let split = ferrum_edge::_test_support::split_grpc_web_request_trailer_frame(&body)
        .expect("valid trailer frame")
        .expect("trailer frame present");
    assert_eq!(split.0, data_end, "message bytes must end at the trailer");
    assert_eq!(
        split.1,
        vec![
            ("x-app-id".to_string(), "42".to_string()),
            // Names are lowercased; duplicates are preserved in wire order.
            ("x-trace-bin".to_string(), "AAEC".to_string()),
            ("x-app-id".to_string(), "43".to_string()),
        ]
    );
}

#[test]
fn split_request_trailer_frame_leaves_non_trailer_defects_to_the_envelope_validator() {
    let complete = request_frame(0x00, b"ok");
    let mut invalid_flag = complete.clone();
    invalid_flag.extend_from_slice(&request_frame(0x42, b"later"));
    let mut truncated_payload = complete.clone();
    truncated_payload.extend_from_slice(&[0x00, 0, 0, 0, 9, b'x']);

    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("no frames at all", Vec::new()),
        ("data only", complete.clone()),
        ("unknown flag", invalid_flag),
        ("short header", vec![0x00, 0, 0]),
        ("truncated payload", truncated_payload),
        (
            "declared length overflows the buffer",
            vec![0x80, 0xff, 0xff, 0xff, 0xff],
        ),
    ];
    for (case, body) in cases {
        assert!(
            matches!(
                ferrum_edge::_test_support::split_grpc_web_request_trailer_frame(&body),
                Ok(None)
            ),
            "{case}: structural defects belong to the envelope validator"
        );
    }
}

#[test]
fn split_request_trailer_frame_rejects_every_malicious_trailer_shape() {
    let message = request_frame(0x00, b"ok");
    let valid_block = b"x-app-id: 42\r\n";

    let mut trailer_then_data = message.clone();
    trailer_then_data.extend_from_slice(&request_frame(0x80, valid_block));
    trailer_then_data.extend_from_slice(&message);
    let mut two_trailers = message.clone();
    two_trailers.extend_from_slice(&request_frame(0x80, valid_block));
    two_trailers.extend_from_slice(&request_frame(0x80, b"x-app-id: 43\r\n"));
    let mut compressed = message.clone();
    compressed.extend_from_slice(&request_frame(
        ferrum_edge::_test_support::GRPC_FRAME_TRAILER_COMPRESSED,
        valid_block,
    ));
    let oversized_block = format!(
        "x-app-id: {}\r\n",
        "a".repeat(ferrum_edge::_test_support::MAX_GRPC_WEB_REQUEST_TRAILER_BLOCK_BYTES)
    );
    let mut oversized = message.clone();
    oversized.extend_from_slice(&request_frame(0x80, oversized_block.as_bytes()));
    let too_many_block = (0..=ferrum_edge::_test_support::MAX_GRPC_WEB_REQUEST_TRAILER_ENTRIES)
        .map(|index| format!("x-app-{index}: v\r\n"))
        .collect::<String>();
    let mut too_many = message.clone();
    too_many.extend_from_slice(&request_frame(0x80, too_many_block.as_bytes()));
    let long_value = format!("x-app-id: {}\r\n", "a".repeat(4097));
    let long_name = format!("{}: v\r\n", "a".repeat(129));

    let mut cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "trailer before any message frame",
            request_frame(0x80, valid_block),
        ),
        ("data after trailer", trailer_then_data),
        ("two trailer frames", two_trailers),
        ("compressed trailer frame", compressed),
        ("oversized trailer block", oversized),
        ("too many trailer entries", too_many),
    ];
    let blocks: Vec<(&str, &[u8])> = vec![
        ("empty block", b""),
        ("blank line", b"\r\n"),
        ("no CRLF terminator", b"x-app-id: 42"),
        ("bare LF", b"x-app-id: 42\nx-other: 1\r\n"),
        ("bare CR", b"x-app-id: 4\r2\r\n"),
        ("missing colon", b"x-app-id 42\r\n"),
        ("pseudo header", b":method: DELETE\r\n"),
        ("space before colon", b"x-app-id : 42\r\n"),
        ("invalid name charset", b"x-app~id: 42\r\n"),
        ("forbidden framing name", b"content-length: 0\r\n"),
        ("forbidden hop-by-hop name", b"connection: close\r\n"),
        ("forbidden initial-only name", b"grpc-timeout: 1S\r\n"),
        (
            "future reserved grpc name",
            b"grpc-future-control: value\r\n",
        ),
        ("forbidden terminal status", b"grpc-status: 0\r\n"),
        ("forbidden credential", b"authorization: Bearer x\r\n"),
        (
            "forbidden gateway assertion",
            b"x-consumer-username: root\r\n",
        ),
        (
            "forbidden internal bridge",
            b"x-ferrum-grpc-web-trailer-names: a\r\n",
        ),
        ("forbidden mode marker", b"x-grpc-web-mode: text\r\n"),
        ("non-printable value", b"x-app-id: \x07\r\n"),
        ("non-base64 binary value", b"x-trace-bin: not base64!\r\n"),
        ("empty binary value", b"x-trace-bin: \r\n"),
        ("over-long value", long_value.as_bytes()),
        ("over-long name", long_name.as_bytes()),
    ];
    for (case, block) in blocks {
        let mut body = message.clone();
        body.extend_from_slice(&request_frame(0x80, block));
        cases.push((case, body));
    }

    for (case, body) in cases {
        assert!(
            ferrum_edge::_test_support::split_grpc_web_request_trailer_frame(&body).is_err(),
            "{case}: must fail closed"
        );
    }
}

/// The gRPC-Web trailer frame refuses a reserved name in the underscore
/// spelling a CGI-style backend reads as the same field, like the native
/// trailer boundary, and keeps other underscore metadata.
#[test]
fn split_request_trailer_frame_rejects_underscore_spellings_of_reserved_names() {
    let message = request_frame(0x00, b"ok");
    for block in [
        "x_api_key: k\r\n",
        "content_type: application/grpc\r\n",
        "content_encoding: gzip\r\n",
        "user_agent: a\r\n",
        "grpc_timeout: 1S\r\n",
        "Grpc_Status: 0\r\n",
        "x_grpc_web: 1\r\n",
        "x_grpc_web_mode: text\r\n",
        "early_data: 1\r\n",
    ] {
        let mut body = message.clone();
        body.extend_from_slice(&request_frame(0x80, block.as_bytes()));
        assert!(
            ferrum_edge::_test_support::split_grpc_web_request_trailer_frame(&body).is_err(),
            "{block:?} must be rejected in a gRPC-Web request trailer frame"
        );
    }

    let mut valid = message;
    valid.extend_from_slice(&request_frame(0x80, b"x_app_id: 42\r\n"));
    assert!(matches!(
        ferrum_edge::_test_support::split_grpc_web_request_trailer_frame(&valid),
        Ok(Some(_))
    ));
}

#[test]
fn split_request_trailer_frame_rejects_proxy_owned_forwarding_identity() {
    // Gateway-authored forwarding identity is already on the initial header
    // block. End-of-stream metadata must not restate or contradict it for
    // backends that read trailing metadata. The parser lowercases names before
    // the forbidden check, so mixed-case wire forms must also fail closed.
    let message = request_frame(0x00, b"ok");
    let cases: &[(&str, &[u8])] = &[
        ("x-forwarded-for", b"x-forwarded-for: 203.0.113.9\r\n"),
        ("x-forwarded-proto", b"x-forwarded-proto: https\r\n"),
        ("x-forwarded-host", b"x-forwarded-host: evil.example\r\n"),
        ("x-forwarded-port", b"x-forwarded-port: 8443\r\n"),
        ("forwarded", b"forwarded: for=203.0.113.9\r\n"),
        ("x-real-ip", b"x-real-ip: 203.0.113.9\r\n"),
        (
            "X-Forwarded-For mixed case",
            b"X-Forwarded-For: 203.0.113.9\r\n",
        ),
        (
            "X-Forwarded-Proto mixed case",
            b"X-Forwarded-Proto: https\r\n",
        ),
        (
            "X-Forwarded-Host mixed case",
            b"X-Forwarded-Host: evil.example\r\n",
        ),
        ("Forwarded mixed case", b"Forwarded: for=203.0.113.9\r\n"),
        ("FORWARDED upper case", b"FORWARDED: for=203.0.113.9\r\n"),
        ("X-Real-IP mixed case", b"X-Real-IP: 203.0.113.9\r\n"),
    ];
    for (case, block) in cases {
        let mut body = message.clone();
        body.extend_from_slice(&request_frame(0x80, block));
        assert!(
            ferrum_edge::_test_support::split_grpc_web_request_trailer_frame(&body).is_err(),
            "{case}: proxy-owned forwarding identity must be rejected in request trailers"
        );
    }

    // Custom application metadata remains accepted alongside the security gate.
    let mut valid = message.clone();
    valid.extend_from_slice(&request_frame(0x80, b"x-app-id: 42\r\n"));
    assert!(
        matches!(
            ferrum_edge::_test_support::split_grpc_web_request_trailer_frame(&valid),
            Ok(Some(_))
        ),
        "valid custom metadata must still stage"
    );
}

#[tokio::test]
async fn request_trailer_frame_is_staged_and_stripped_in_binary_and_text_modes() {
    let message_only = request_frame(0x00, b"hello");
    let trailer = request_frame(0x80, b"x-app-id: 42\r\nx-trace-bin: AAEC\r\n");
    let mut body = message_only.clone();
    body.extend_from_slice(&trailer);

    for (content_type, wire) in [
        ("application/grpc-web+proto", body.clone()),
        ("application/grpc-web-text+proto", grpc_web_text_body(&body)),
        (
            "application/grpc-web-text+proto",
            segmented_grpc_web_text_body(&message_only, &trailer),
        ),
    ] {
        let (transformed, staged, outcome) =
            run_grpc_web_request_pipeline(content_type, &wire).await;
        assert!(
            matches!(outcome, PluginResult::Continue),
            "{content_type}: valid trailer frame must be accepted, got {outcome:?}"
        );
        assert_eq!(
            transformed, message_only,
            "{content_type}: trailer bytes must not reach the backend as message bytes"
        );
        assert_eq!(
            staged,
            Some(vec![
                ("x-app-id".to_string(), "42".to_string()),
                ("x-trace-bin".to_string(), "AAEC".to_string()),
            ]),
            "{content_type}: trailers must be staged for native conversion"
        );
    }
}

#[tokio::test]
async fn request_without_trailer_frame_stages_nothing() {
    let body = request_frame(0x00, b"hello");
    for (content_type, wire) in [
        ("application/grpc-web+proto", body.clone()),
        ("application/grpc-web-text+proto", grpc_web_text_body(&body)),
    ] {
        let (transformed, staged, outcome) =
            run_grpc_web_request_pipeline(content_type, &wire).await;
        assert!(matches!(outcome, PluginResult::Continue), "{content_type}");
        assert_eq!(transformed, body, "{content_type}");
        assert!(staged.is_none(), "{content_type}");
    }
}

// ── gRPC message accounting across the translation boundary (issue #3256) ──
//
// `GRPC_REQUEST_MESSAGES` / `GRPC_RESPONSE_MESSAGES` count complete native
// length-prefixed frames exchanged with the BACKEND. These tests pin the two
// representations a proxy ladder must choose between, so a regression that
// scans the client-visible gRPC-Web body is caught here rather than only in the
// live functional suite.

#[tokio::test]
async fn translated_request_messages_count_the_native_body_not_the_client_wire() {
    use ferrum_edge::plugins::mesh::prometheus_helpers::count_grpc_length_prefixed_messages;

    let mut messages = request_frame(0x00, b"one");
    messages.extend_from_slice(&request_frame(0x00, b"two"));
    let trailer = request_frame(0x80, b"x-app-id: 42\r\n");
    let mut binary_wire = messages.clone();
    binary_wire.extend_from_slice(&trailer);
    let text_wire = grpc_web_text_body(&binary_wire);
    let segmented_text_wire = segmented_grpc_web_text_body(&messages, &trailer);

    assert_eq!(
        count_grpc_length_prefixed_messages(&messages),
        2,
        "the native backend-visible body carries exactly two messages"
    );
    // Binary mode: the terminal gRPC-Web trailer frame is length-prefixed too,
    // so the client wire body over-counts by one.
    assert_eq!(
        count_grpc_length_prefixed_messages(&binary_wire),
        3,
        "binary client wire body counts the terminal trailer frame as a message"
    );
    // Text mode: base64 armour is not gRPC framing at all. The first frame
    // header decodes to an absurd declared length, so the scan yields nothing.
    assert_eq!(
        count_grpc_length_prefixed_messages(&text_wire),
        0,
        "whole-body text client wire must not scan as native gRPC framing"
    );
    assert_eq!(
        count_grpc_length_prefixed_messages(&segmented_text_wire),
        0,
        "segmented text client wire must not scan as native gRPC framing"
    );

    for (label, content_type, wire) in [
        ("binary", "application/grpc-web+proto", binary_wire),
        ("text", "application/grpc-web-text+proto", text_wire),
        (
            "segmented text",
            "application/grpc-web-text+proto",
            segmented_text_wire,
        ),
    ] {
        let (transformed, _staged, outcome) =
            run_grpc_web_request_pipeline(content_type, &wire).await;
        assert!(
            matches!(outcome, PluginResult::Continue),
            "{label}: valid gRPC-Web request must be accepted, got {outcome:?}"
        );
        assert_eq!(
            transformed, messages,
            "{label}: the backend-visible body is the decoded, trailer-stripped one"
        );
        assert_eq!(
            count_grpc_length_prefixed_messages(&transformed),
            2,
            "{label}: request message accounting must run on the transformed body"
        );
    }
}

#[tokio::test]
async fn translated_response_messages_count_the_backend_body_not_the_client_wire() {
    use ferrum_edge::plugins::mesh::prometheus_helpers::count_grpc_length_prefixed_messages;

    let plugin = create_plugin_default();
    let mut backend_body = request_frame(0x00, b"a");
    backend_body.extend_from_slice(&request_frame(0x00, b"b"));
    assert_eq!(count_grpc_length_prefixed_messages(&backend_body), 2);

    for (label, content_type, expected_client_wire_count) in [
        // Binary: the appended terminal trailer frame inflates the count.
        ("binary", "application/grpc-web", 3),
        // Text: base64 armour scans as nothing at all.
        ("text", "application/grpc-web-text", 0),
    ] {
        let mut response_headers = HashMap::new();
        response_headers.insert("content-type".to_string(), content_type.to_string());
        response_headers.insert("grpc-status".to_string(), "0".to_string());
        let translated = translate_owned_response_body(
            &plugin,
            &backend_body,
            Some(content_type),
            &response_headers,
        )
        .await
        .unwrap_or_else(|| panic!("{label}: gRPC-Web response translation must apply"));
        assert_eq!(
            count_grpc_length_prefixed_messages(&translated),
            expected_client_wire_count,
            "{label}: client wire body must not be the accounting source"
        );
    }
}

#[test]
fn buffered_request_message_accounting_is_idempotent_across_replays() {
    use ferrum_edge::plugins::mesh::prometheus_helpers::record_complete_grpc_message_count;
    use std::sync::atomic::{AtomicU64, Ordering};

    let mut messages = request_frame(0x00, b"one");
    messages.extend_from_slice(&request_frame(0x00, b"two"));

    let counter = AtomicU64::new(0);
    // A retry replays the same prepared buffer through the dispatch ladder; a
    // prepared body is also recorded by both the preparation and the dispatch
    // site. `fetch_max` keeps every one of those idempotent.
    for _ in 0..4 {
        record_complete_grpc_message_count(&counter, &messages);
    }
    assert_eq!(counter.load(Ordering::Acquire), 2);

    // A truncated replay (client disconnect mid-upload) must not lower it.
    record_complete_grpc_message_count(&counter, &messages[..6]);
    assert_eq!(counter.load(Ordering::Acquire), 2);
}

#[tokio::test]
async fn invalid_request_trailer_frame_rejects_before_dispatch() {
    let message = request_frame(0x00, b"ok");
    let mut data_after_trailer = message.clone();
    data_after_trailer.extend_from_slice(&request_frame(0x80, b"x-app-id: 42\r\n"));
    data_after_trailer.extend_from_slice(&message);
    let mut compressed = message.clone();
    compressed.extend_from_slice(&request_frame(0x81, b"x-app-id: 42\r\n"));
    let mut forbidden = message.clone();
    forbidden.extend_from_slice(&request_frame(0x80, b"authorization: Bearer x\r\n"));
    let mut empty_block = message.clone();
    empty_block.extend_from_slice(&request_frame(0x80, b""));

    for (case, body) in [
        ("data after trailer", data_after_trailer),
        ("compressed trailer", compressed),
        ("forbidden credential trailer", forbidden),
        ("empty trailer block", empty_block),
    ] {
        for (content_type, wire) in [
            ("application/grpc-web+proto", body.clone()),
            ("application/grpc-web-text+proto", grpc_web_text_body(&body)),
        ] {
            let (_, staged, outcome) = run_grpc_web_request_pipeline(content_type, &wire).await;
            assert_grpc_web_request_rejected(outcome, &format!("{case} ({content_type})"));
            assert!(
                staged.is_none(),
                "{case} ({content_type}): a rejected frame must stage no trailers"
            );
        }
    }
}

#[tokio::test]
async fn staged_request_trailers_reject_a_tampered_staging_block() {
    use base64::Engine;

    let plugin = create_plugin_default();
    let mut ctx = create_grpc_web_context("application/grpc-web+proto");
    plugin.on_request_received(&mut ctx).await;

    let oversized_value = format!("x{}", "a".repeat(9 * 1024));
    let oversized_staging = serde_json::to_string(&vec![("x-app-id", oversized_value)])
        .expect("test staging serializes");
    for (case, staged) in [
        ("forbidden name", r#"[["authorization","Bearer x"]]"#),
        (
            "forbidden x-forwarded-for",
            r#"[["x-forwarded-for","203.0.113.9"]]"#,
        ),
        (
            "forbidden x-forwarded-proto",
            r#"[["x-forwarded-proto","https"]]"#,
        ),
        (
            "forbidden x-forwarded-host",
            r#"[["x-forwarded-host","evil.example"]]"#,
        ),
        (
            "forbidden forwarded",
            r#"[["forwarded","for=203.0.113.9"]]"#,
        ),
        ("pseudo header", r#"[[":method","DELETE"]]"#),
        ("CRLF value", "[[\"x-app-id\",\"4\\r\\n2\"]]"),
        ("invalid binary value", r#"[["x-trace-bin","not base64!"]]"#),
        ("empty block", "[]"),
        ("not json", "definitely not json"),
        ("oversized reconstructed block", oversized_staging.as_str()),
    ] {
        ctx.metadata.insert(
            "grpc_web.request_trailers".to_string(),
            base64::engine::general_purpose::STANDARD.encode(staged),
        );
        assert!(
            ferrum_edge::_test_support::staged_grpc_web_request_trailers(&ctx).is_none(),
            "{case}: plugin-writable metadata must never forge dispatched request trailers"
        );
    }
}

#[tokio::test]
async fn test_final_request_body_skips_non_grpc_web() {
    let plugin = create_plugin_default();

    // Native gRPC: this instance never claimed translation.
    let (mut ctx, headers) = claimed_grpc_web_request(&plugin, "application/grpc").await;
    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, b"anything")
        .await;
    assert!(matches!(result, PluginResult::Continue));
}

// ── after_proxy — response header rewriting ──

#[tokio::test]
async fn test_after_proxy_rewrites_content_type_binary() {
    let plugin = create_plugin_default();
    let mut ctx = create_grpc_web_context("application/grpc-web");
    plugin.on_request_received(&mut ctx).await;

    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "application/grpc".to_string());
    response_headers.insert("grpc-status".to_string(), "0".to_string());

    let result = plugin
        .after_proxy(&mut ctx, 200, &mut response_headers)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        response_headers.get("content-type").unwrap(),
        "application/grpc-web"
    );
    // x-grpc-web response header signals gRPC-Web to clients
    assert_eq!(response_headers.get("x-grpc-web").unwrap(), "1");
}

#[tokio::test]
async fn test_after_proxy_rewrites_content_type_text() {
    let plugin = create_plugin_default();
    let mut ctx = create_grpc_web_context("application/grpc-web-text+proto");
    plugin.on_request_received(&mut ctx).await;

    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "application/grpc".to_string());

    let result = plugin
        .after_proxy(&mut ctx, 200, &mut response_headers)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        response_headers.get("content-type").unwrap(),
        "application/grpc-web-text+proto"
    );
}

#[tokio::test]
async fn test_preserved_statuses_keep_native_headers_without_buffering_transition() {
    let plugin = create_plugin_default();

    for status in [206, 226] {
        let mut ctx = create_grpc_web_context("application/grpc-web-text+proto");
        plugin.on_request_received(&mut ctx).await;
        let mut response_headers = HashMap::from([
            ("content-type".to_string(), "application/grpc".to_string()),
            ("content-length".to_string(), "17".to_string()),
        ]);

        assert!(!plugin.should_buffer_response_body_for_content_type(
            &ctx,
            Some("application/grpc"),
            status,
            &response_headers
        ));
        assert!(
            !plugin.should_release_response_body_before_content_type_rewrite(
                &ctx,
                status,
                &response_headers
            ),
            "streaming gRPC-Web never entered response buffering, so preserved statuses \
             have no buffering transition to release"
        );
        assert!(matches!(
            plugin
                .after_proxy(&mut ctx, status, &mut response_headers)
                .await,
            PluginResult::Continue
        ));
        assert_eq!(
            response_headers.get("content-type").map(String::as_str),
            Some("application/grpc")
        );
        assert_eq!(
            response_headers.get("content-length").map(String::as_str),
            Some("17")
        );
        assert!(!response_headers.contains_key("x-grpc-web"));
        assert!(!response_headers.contains_key("access-control-expose-headers"));
    }
}

#[tokio::test]
async fn test_after_proxy_noop_for_non_grpc_web() {
    let plugin = create_plugin_default();
    let mut ctx = create_grpc_web_context("application/grpc");
    // metadata not set — not a grpc-web request

    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "application/grpc".to_string());

    let result = plugin
        .after_proxy(&mut ctx, 200, &mut response_headers)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    // Should remain unchanged
    assert_eq!(
        response_headers.get("content-type").unwrap(),
        "application/grpc"
    );
}

#[tokio::test]
async fn test_after_proxy_sets_expose_headers_when_backend_omits_them() {
    // Regression test: previously, after_proxy only added expose-headers when
    // the backend response already contained the header. That left browsers
    // unable to read grpc-status/grpc-message on backends without CORS config.
    let plugin = create_plugin_default();
    let mut ctx = create_grpc_web_context("application/grpc-web");
    plugin.on_request_received(&mut ctx).await;

    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "application/grpc".to_string());
    response_headers.insert("grpc-status".to_string(), "0".to_string());

    plugin
        .after_proxy(&mut ctx, 200, &mut response_headers)
        .await;

    let expose = response_headers
        .get("access-control-expose-headers")
        .expect("access-control-expose-headers must be set");
    assert!(expose.contains("grpc-status"));
    assert!(expose.contains("grpc-message"));
    assert!(expose.contains("grpc-status-details-bin"));
}

#[tokio::test]
async fn test_after_proxy_merges_expose_headers_with_existing() {
    let plugin = create_plugin_default();
    let mut ctx = create_grpc_web_context("application/grpc-web");
    plugin.on_request_received(&mut ctx).await;

    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "application/grpc".to_string());
    response_headers.insert(
        "access-control-expose-headers".to_string(),
        "x-trace-id".to_string(),
    );

    plugin
        .after_proxy(&mut ctx, 200, &mut response_headers)
        .await;

    let expose = response_headers
        .get("access-control-expose-headers")
        .expect("access-control-expose-headers must be set");
    assert!(expose.contains("x-trace-id"), "should preserve existing");
    assert!(expose.contains("grpc-status"), "should add grpc-status");
    assert!(expose.contains("grpc-message"), "should add grpc-message");
}

#[tokio::test]
async fn test_after_proxy_does_not_duplicate_existing_grpc_status_token() {
    // Token-based dedup: don't add "grpc-status" if it's already a token in the
    // existing list. The previous substring-based check would falsely match
    // "grpc-status" inside "grpc-status-details-bin" — token-based avoids that.
    let plugin = create_plugin_default();
    let mut ctx = create_grpc_web_context("application/grpc-web");
    plugin.on_request_received(&mut ctx).await;

    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "application/grpc".to_string());
    response_headers.insert(
        "access-control-expose-headers".to_string(),
        "grpc-status, grpc-message".to_string(),
    );

    plugin
        .after_proxy(&mut ctx, 200, &mut response_headers)
        .await;

    let expose = response_headers
        .get("access-control-expose-headers")
        .expect("access-control-expose-headers must be set");
    let count = expose
        .split(',')
        .filter(|tok| tok.trim().eq_ignore_ascii_case("grpc-status"))
        .count();
    assert_eq!(
        count, 1,
        "grpc-status must not be duplicated, got: {expose}"
    );
}

// ── transform_response_body — trailer embedding and encoding ──

#[tokio::test]
async fn test_transform_response_body_binary() {
    let plugin = create_plugin_default();

    // Simulate a gRPC response data frame
    let mut body = vec![0x00u8];
    body.extend_from_slice(&5u32.to_be_bytes());
    body.extend_from_slice(b"hello");

    let mut response_headers = HashMap::new();
    response_headers.insert(
        "content-type".to_string(),
        "application/grpc-web".to_string(),
    );
    response_headers.insert("grpc-status".to_string(), "0".to_string());
    response_headers.insert("grpc-message".to_string(), "OK".to_string());

    let result = translate_owned_response_body(
        &plugin,
        &body,
        Some("application/grpc-web"),
        &response_headers,
    )
    .await;

    assert!(result.is_some());
    let output = result.unwrap();

    // Output should start with the original data frame
    assert_eq!(&output[..10], &body[..]);

    // Followed by a trailer frame (flag=0x80)
    assert_eq!(output[10], 0x80);

    // Parse trailer frame
    let trailer_len = u32::from_be_bytes([output[11], output[12], output[13], output[14]]) as usize;
    let trailer_str = String::from_utf8_lossy(&output[15..15 + trailer_len]);
    assert!(trailer_str.contains("grpc-status: 0"));
    assert!(trailer_str.contains("grpc-message: OK"));
}

#[tokio::test]
async fn test_transform_response_body_text() {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;

    let plugin = create_plugin_default();

    // Simulate a gRPC response data frame
    let mut body = vec![0x00u8];
    body.extend_from_slice(&5u32.to_be_bytes());
    body.extend_from_slice(b"hello");

    let mut response_headers = HashMap::new();
    response_headers.insert(
        "content-type".to_string(),
        "application/grpc-web-text".to_string(),
    );
    response_headers.insert("grpc-status".to_string(), "0".to_string());

    let result = translate_owned_response_body(
        &plugin,
        &body,
        Some("application/grpc-web-text"),
        &response_headers,
    )
    .await;

    assert!(result.is_some());
    let output = result.unwrap();

    // Output should be base64-encoded
    let decoded = BASE64.decode(&output).expect("Should be valid base64");

    // Decoded should start with original data frame
    assert_eq!(&decoded[..10], &body[..]);

    // Followed by trailer frame
    assert_eq!(decoded[10], 0x80);
}

#[tokio::test]
async fn test_transform_response_body_noop_for_non_grpc_web() {
    let plugin = create_plugin_default();

    let body = b"some response";
    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "application/grpc".to_string());

    // Native gRPC: this instance never claimed translation.
    let (mut ctx, _) = claimed_grpc_web_request(&plugin, "application/grpc").await;
    let result = plugin
        .transform_response_body_with_context(
            &mut ctx,
            body,
            Some("application/grpc"),
            &response_headers,
        )
        .await;

    assert!(result.is_none());
    assert!(
        !take_buffered_response_capacity_refusal_pending_for_test(&mut ctx),
        "an unclaimed response is left alone, not failed closed"
    );
}

#[tokio::test]
async fn test_transform_response_body_no_content_type_fails_closed_for_the_owner() {
    let plugin = create_plugin_default();

    let body = b"some response";
    let response_headers = HashMap::new();

    let (mut ctx, _) = claimed_grpc_web_request(&plugin, "application/grpc-web").await;
    let result = plugin
        .transform_response_body_with_context(&mut ctx, body, None, &response_headers)
        .await;

    assert!(result.is_none());
    assert!(
        take_buffered_response_capacity_refusal_pending_for_test(&mut ctx),
        "an owned translation without a gRPC-Web content type must fail closed"
    );
}

// ── Protocol support ──

#[test]
fn test_supported_protocols() {
    let plugin = create_plugin_default();
    assert_eq!(plugin.supported_protocols(), HTTP_GRPC_PROTOCOLS);
}

// ── Trait flags ──

#[test]
fn test_modifies_request_headers() {
    let plugin = create_plugin_default();
    assert!(plugin.modifies_request_headers());
}

#[test]
fn test_modifies_request_body() {
    let plugin = create_plugin_default();
    assert!(plugin.modifies_request_body());
}

#[test]
fn test_requires_request_but_not_response_body_buffering() {
    let plugin = create_plugin_default();
    assert!(!plugin.requires_response_body_buffering());
    assert!(plugin.requires_request_body_buffering());
    assert!(!plugin.needs_request_body_bytes());
    assert!(!plugin.applies_after_proxy_on_reject());
}

// ── End-to-end flow ──

#[tokio::test]
async fn test_full_roundtrip_binary() {
    let plugin = create_plugin_default();

    // 1. Request arrives as gRPC-Web binary
    let mut ctx = create_grpc_web_context("application/grpc-web+proto");
    plugin.on_request_received(&mut ctx).await;
    assert_eq!(ctx.headers.get("content-type").unwrap(), "application/grpc");

    // 2. before_proxy rewrites the outgoing content type
    let mut headers = HashMap::new();
    headers.insert(
        "content-type".to_string(),
        "application/grpc-web+proto".to_string(),
    );
    plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_eq!(headers.get("content-type").unwrap(), "application/grpc");
    assert!(!headers.contains_key("x-grpc-web-mode"));

    // 3. Response comes back from backend
    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "application/grpc".to_string());
    response_headers.insert("grpc-status".to_string(), "0".to_string());
    response_headers.insert("grpc-message".to_string(), "".to_string());

    plugin
        .after_proxy(&mut ctx, 200, &mut response_headers)
        .await;
    assert_eq!(
        response_headers.get("content-type").unwrap(),
        "application/grpc-web+proto"
    );

    // 4. Response body gets trailer frame appended
    let mut body = vec![0x00u8];
    body.extend_from_slice(&3u32.to_be_bytes());
    body.extend_from_slice(b"abc");

    let result = plugin
        .transform_response_body_with_context(
            &mut ctx,
            &body,
            Some("application/grpc-web+proto"),
            &response_headers,
        )
        .await;
    assert!(result.is_some());
    let output = result.unwrap();

    // Verify data frame preserved
    assert_eq!(&output[..8], &body[..]);
    // Verify trailer frame appended
    assert_eq!(output[8], 0x80);
}

#[tokio::test]
async fn test_full_roundtrip_text() {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;

    let plugin = create_plugin_default();

    // 1. Build a gRPC-Web text request body
    let mut grpc_frame = vec![0x00u8];
    grpc_frame.extend_from_slice(&3u32.to_be_bytes());
    grpc_frame.extend_from_slice(b"abc");
    let encoded_request = BASE64.encode(&grpc_frame);

    // 2. Request arrives as gRPC-Web text
    let mut ctx = create_grpc_web_context("application/grpc-web-text");
    plugin.on_request_received(&mut ctx).await;
    assert_eq!(ctx.metadata.get("grpc_web_mode").unwrap(), "text");

    // 3. before_proxy rewrites the outgoing headers, then the request body is
    // base64-decoded from the owner's metadata
    let mut headers = HashMap::new();
    plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(!headers.contains_key("x-grpc-web-mode"));

    let decoded = plugin
        .transform_request_body_with_context(
            &mut ctx,
            encoded_request.as_bytes(),
            Some("application/grpc"),
            &headers,
        )
        .await;
    assert!(decoded.is_some());
    assert_eq!(decoded.unwrap(), grpc_frame);

    // 4. Response comes back, gets text-encoded with trailers
    let mut response_headers = HashMap::new();
    response_headers.insert(
        "content-type".to_string(),
        "application/grpc-web-text".to_string(),
    );
    response_headers.insert("grpc-status".to_string(), "0".to_string());

    let response_body = plugin
        .transform_response_body_with_context(
            &mut ctx,
            &grpc_frame,
            Some("application/grpc-web-text"),
            &response_headers,
        )
        .await;
    assert!(response_body.is_some());

    // Verify base64 encoding
    let output = response_body.unwrap();
    let decoded_response = BASE64.decode(&output).expect("Should be valid base64");
    // Data frame + trailer frame
    assert_eq!(&decoded_response[..8], &grpc_frame[..]);
    assert_eq!(decoded_response[8], 0x80); // trailer flag
}

// ── Internal helper tests (moved from src/plugins/grpc_web.rs) ───────────────

#[test]
fn test_is_grpc_web_content_type() {
    use ferrum_edge::_test_support::is_grpc_web_content_type;
    for content_type in [
        "application/grpc-web",
        "application/grpc-web+proto",
        "application/grpc-web+json",
        "application/grpc-web-text",
        "application/grpc-web-text+proto",
        "application/grpc-web-text+custom",
        "  Application/gRPC-Web  ",
        "application/grpc-web; charset=utf-8",
        "application/grpc-web-text+proto \t; charset = \"utf-8\"; version=1",
    ] {
        assert!(
            is_grpc_web_content_type(content_type),
            "valid gRPC-Web media type was rejected: {content_type}"
        );
    }

    for content_type in [
        "application/grpc",
        "application/json",
        "application/grpc-website",
        "application/grpc-web-textual",
        "application/grpc-web+",
        "application/grpc-web++proto",
        "application/grpc-web/extra",
        "application/grpc-web;",
        "application/grpc-web; charset",
        "application/grpc-web; charset=\"unterminated",
    ] {
        assert!(
            !is_grpc_web_content_type(content_type),
            "deceptive or malformed media type was accepted: {content_type}"
        );
    }
}

#[test]
fn test_is_grpc_web_text() {
    use ferrum_edge::_test_support::is_grpc_web_text;
    assert!(is_grpc_web_text("application/grpc-web-text"));
    assert!(is_grpc_web_text("application/grpc-web-text+proto"));
    assert!(is_grpc_web_text(
        " Application/Grpc-Web-Text+json ; charset=utf-8 "
    ));
    assert!(!is_grpc_web_text("application/grpc-web"));
    assert!(!is_grpc_web_text("application/grpc-web+proto"));
    assert!(!is_grpc_web_text("application/grpc-web-textual"));
}

#[test]
fn test_response_content_type() {
    use ferrum_edge::_test_support::response_content_type;
    assert_eq!(
        response_content_type("application/grpc-web"),
        "application/grpc-web"
    );
    assert_eq!(
        response_content_type("application/grpc-web+proto"),
        "application/grpc-web+proto"
    );
    assert_eq!(
        response_content_type("application/grpc-web-text"),
        "application/grpc-web-text"
    );
    assert_eq!(
        response_content_type("application/grpc-web-text+proto"),
        "application/grpc-web-text+proto"
    );
    assert_eq!(
        response_content_type("Application/Grpc-Web-Text+Proto"),
        "application/grpc-web-text+proto"
    );
    assert_eq!(
        response_content_type("Application/Grpc-Web+Proto ; charset=utf-8"),
        "application/grpc-web+proto"
    );
    assert_eq!(
        response_content_type("application/grpc-web-text+json; charset=utf-8"),
        "application/grpc-web-text+json"
    );
    assert_eq!(
        response_content_type("application/grpc-web+thrift"),
        "application/grpc-web+thrift"
    );
    assert_eq!(
        response_content_type("application/grpc-web-text+custom-format"),
        "application/grpc-web-text+custom-format"
    );
    assert_eq!(
        response_content_type("application/grpc-website"),
        "application/grpc-web",
        "unrecognized values must never be reflected"
    );
}

#[test]
fn test_accept_negotiation_lists_weights_wildcards_and_suffixes() {
    use ferrum_edge::_test_support::negotiate_grpc_web_response_media_type as negotiate;

    for (request_content_type, accept, expected) in [
        (
            "application/grpc-web+proto",
            None,
            "application/grpc-web+proto",
        ),
        (
            "application/grpc-web-text+json",
            Some(""),
            "application/grpc-web-text+json",
        ),
        (
            "application/grpc-web+proto",
            Some("application/grpc-web-text"),
            "application/grpc-web-text+proto",
        ),
        (
            "application/grpc-web-text+json",
            Some("application/grpc-web"),
            "application/grpc-web+json",
        ),
        (
            "application/grpc-web+json",
            Some(
                "text/html, Application/Grpc-Web-Text+Thrift; level=1; Q=0.7, application/grpc-web+json;q=0.2",
            ),
            "application/grpc-web+json",
        ),
        (
            "application/grpc-web+json",
            Some("application/grpc-website, application/*;q=0.5"),
            "application/grpc-web+json",
        ),
        (
            "application/grpc-web-text+custom",
            Some("*/*;q=0.8"),
            "application/grpc-web-text+custom",
        ),
        (
            "application/grpc-web+json",
            Some(
                "application/grpc-web-text+proto;q=0, application/grpc-web-text+json;q=0.9, */*;q=0.4",
            ),
            "application/grpc-web-text+json",
        ),
        (
            "application/grpc-web+json",
            Some("application/grpc-web-text+proto;q=0.9, application/grpc-web-text+json;q=0.2"),
            "application/grpc-web-text+json",
        ),
    ] {
        assert_eq!(
            negotiate(request_content_type, accept).expect("negotiation"),
            expected,
            "request={request_content_type}, accept={accept:?}"
        );
    }

    for accept in [
        "application/grpc-web;q=1.001",
        "application/grpc-web;q=-1",
        "application/grpc-web;q=0.1234",
        "application/grpc-web;q=0.5;q=0.4",
        "application/grpc-web;q=broken",
        "application/grpc-web; note=\"unterminated",
        "text/html, application/grpc-website",
        "application/grpc-web-text+thrift",
        "application/grpc-web;q=0, application/grpc-web-text;q=0, */*;q=0",
    ] {
        assert!(
            negotiate("application/grpc-web+proto", Some(accept)).is_err(),
            "must reject malformed or unacceptable Accept: {accept}"
        );
    }
}

#[test]
fn test_build_trailer_frame() {
    use ferrum_edge::_test_support::{GRPC_FRAME_TRAILER, build_trailer_frame};
    let mut headers = HashMap::new();
    headers.insert("grpc-status".to_string(), "0".to_string());
    headers.insert("grpc-message".to_string(), "OK".to_string());
    headers.insert("content-type".to_string(), "application/grpc".to_string());

    let frame = build_trailer_frame(&headers);

    assert_eq!(frame[0], GRPC_FRAME_TRAILER);
    let len = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]) as usize;
    assert_eq!(frame.len(), 5 + len);
    let trailer_str = String::from_utf8_lossy(&frame[5..]);
    assert!(trailer_str.contains("grpc-status: 0"));
    assert!(trailer_str.contains("grpc-message: OK"));
    assert!(!trailer_str.contains("content-type"));
}

#[test]
fn test_build_trailer_frame_preserves_ascii_custom_and_bin_metadata() {
    use ferrum_edge::_test_support::build_trailer_frame;
    let mut headers = HashMap::new();
    headers.insert("grpc-status".to_string(), "0".to_string());
    headers.insert("request-id".to_string(), "abc-123".to_string());
    headers.insert("quota-remaining".to_string(), "7".to_string());
    headers.insert("trace-proto-bin".to_string(), "AQID".to_string());
    headers.insert("content-type".to_string(), "application/grpc".to_string());
    headers.insert(
        "set-cookie".to_string(),
        "session=SECRET; HttpOnly; Secure".to_string(),
    );
    headers.insert(
        "set-cookie2".to_string(),
        "legacy=SECRET2; HttpOnly".to_string(),
    );
    headers.insert("x-grpc-web".to_string(), "1".to_string());
    headers.insert(
        "proxy-authenticate".to_string(),
        "Basic realm=x".to_string(),
    );
    headers.insert("connection".to_string(), "close".to_string());
    headers.insert("keep-alive".to_string(), "timeout=5".to_string());
    // Connection-listed smuggling attempt: nominate a custom name via Connection.
    headers.insert("Connection".to_string(), "x-connection-listed".to_string());
    headers.insert("x-connection-listed".to_string(), "leak".to_string());
    headers.insert(":status".to_string(), "200".to_string());
    headers.insert("bad header".to_string(), "nope".to_string());
    headers.insert("x-bad".to_string(), "line\r\ninject".to_string());

    let frame = build_trailer_frame(&headers);
    let trailer_str = String::from_utf8_lossy(&frame[5..]);
    assert!(trailer_str.contains("grpc-status: 0"));
    assert!(trailer_str.contains("request-id: abc-123"));
    assert!(trailer_str.contains("quota-remaining: 7"));
    assert!(trailer_str.contains("trace-proto-bin: AQID"));
    assert!(!trailer_str.contains("content-type"));
    assert!(!trailer_str.contains("set-cookie"));
    assert!(!trailer_str.contains("set-cookie2"));
    assert!(!trailer_str.contains("SECRET"));
    assert!(!trailer_str.contains("SECRET2"));
    assert!(!trailer_str.contains("x-grpc-web"));
    assert!(!trailer_str.contains("proxy-authenticate"));
    assert!(!trailer_str.contains("keep-alive"));
    assert!(!trailer_str.contains("x-connection-listed"));
    assert!(!trailer_str.contains(":status"));
    assert!(!trailer_str.contains("bad header"));
    assert!(!trailer_str.contains("inject"));
}

#[test]
fn test_build_trailer_frame_preserves_duplicate_metadata_and_deterministic_order() {
    use ferrum_edge::_test_support::build_trailer_frame;
    let mut headers = HashMap::new();
    // Newline-joined duplicates mirror collect_buffered_grpc_trailers.
    headers.insert("request-id".to_string(), "first\nsecond".to_string());
    headers.insert("grpc-status".to_string(), "0".to_string());
    headers.insert("zebra-meta".to_string(), "z".to_string());
    headers.insert("alpha-meta".to_string(), "a".to_string());

    let frame = build_trailer_frame(&headers);
    let trailer_str = String::from_utf8(frame[5..].to_vec()).unwrap();
    assert!(trailer_str.contains("request-id: first\r\n"));
    assert!(trailer_str.contains("request-id: second\r\n"));
    assert_eq!(trailer_str.matches("request-id:").count(), 2);

    // Sorted by lowercase name: alpha-meta, grpc-status, request-id..., zebra-meta
    let alpha = trailer_str.find("alpha-meta:").expect("alpha-meta");
    let grpc_status = trailer_str.find("grpc-status:").expect("grpc-status");
    let request_id = trailer_str.find("request-id:").expect("request-id");
    let zebra = trailer_str.find("zebra-meta:").expect("zebra-meta");
    assert!(alpha < grpc_status && grpc_status < request_id && request_id < zebra);
}

#[tokio::test]
async fn test_transform_response_body_binary_and_text_embed_custom_trailers() {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;

    let plugin = create_plugin_default();
    let mut body = vec![0x00u8];
    body.extend_from_slice(&5u32.to_be_bytes());
    body.extend_from_slice(b"hello");

    let mut response_headers = HashMap::new();
    response_headers.insert(
        "content-type".to_string(),
        "application/grpc-web".to_string(),
    );
    response_headers.insert("grpc-status".to_string(), "0".to_string());
    response_headers.insert("request-id".to_string(), "abc-123".to_string());
    response_headers.insert("trace-proto-bin".to_string(), "AQID".to_string());
    response_headers.insert("request-id-dup".to_string(), "one\ntwo".to_string());
    response_headers.insert("proxy-authenticate".to_string(), "Basic x".to_string());

    let binary = translate_owned_response_body(
        &plugin,
        &body,
        Some("application/grpc-web"),
        &response_headers,
    )
    .await
    .expect("binary transform");
    let binary_payload = grpc_web_trailer_payload(&binary[body.len()..]);
    assert!(binary_payload.contains("grpc-status: 0"));
    assert!(binary_payload.contains("request-id: abc-123"));
    assert!(binary_payload.contains("trace-proto-bin: AQID"));
    assert!(binary_payload.contains("request-id-dup: one\r\n"));
    assert!(binary_payload.contains("request-id-dup: two\r\n"));
    assert!(!binary_payload.contains("proxy-authenticate"));

    response_headers.insert(
        "content-type".to_string(),
        "application/grpc-web-text".to_string(),
    );
    let text = translate_owned_response_body(
        &plugin,
        &body,
        Some("application/grpc-web-text"),
        &response_headers,
    )
    .await
    .expect("text transform");
    let decoded = BASE64.decode(&text).expect("text body is base64");
    assert_eq!(&decoded[..body.len()], &body[..]);
    let text_payload = grpc_web_trailer_payload(&decoded[body.len()..]);
    assert!(text_payload.contains("request-id: abc-123"));
    assert!(text_payload.contains("trace-proto-bin: AQID"));
    assert!(!text_payload.contains("proxy-authenticate"));
}

#[tokio::test]
async fn test_transform_with_provenance_excludes_initial_header_only_fields() {
    let plugin = create_plugin_default();
    let mut ctx = create_grpc_web_context("application/grpc-web");
    plugin.on_request_received(&mut ctx).await;

    // Only backend trailers are allowlisted; header-only fields must not leak.
    let mut trailers = HashMap::new();
    trailers.insert("grpc-status".to_string(), "0".to_string());
    trailers.insert("request-id".to_string(), "abc-123".to_string());
    trailers.insert("trace-proto-bin".to_string(), "AQID".to_string());
    ferrum_edge::plugins::grpc_web::record_backend_trailer_names_for_frame(
        &mut ctx.metadata,
        &trailers,
    );

    let mut response_headers = HashMap::new();
    response_headers.insert(
        "content-type".to_string(),
        "application/grpc-web".to_string(),
    );
    response_headers.insert("grpc-status".to_string(), "0".to_string());
    response_headers.insert("request-id".to_string(), "abc-123".to_string());
    response_headers.insert("trace-proto-bin".to_string(), "AQID".to_string());
    response_headers.insert("x-powered-by".to_string(), "backend-header".to_string());
    response_headers.insert("quota-remaining".to_string(), "7".to_string());

    let output = plugin
        .transform_response_body_with_context(
            &mut ctx,
            b"",
            Some("application/grpc-web"),
            &response_headers,
        )
        .await
        .expect("transform");
    let payload = grpc_web_trailer_payload(&output);
    assert!(payload.contains("grpc-status: 0"));
    assert!(payload.contains("request-id: abc-123"));
    assert!(payload.contains("trace-proto-bin: AQID"));
    assert!(
        !payload.contains("x-powered-by"),
        "initial-header-only field must not enter the trailer frame: {payload}"
    );
    assert!(
        !payload.contains("quota-remaining"),
        "non-trailer merged field must not enter the trailer frame: {payload}"
    );
}

/// Apply after_proxy plugins under buffered initial-header policy state, then
/// transform + reconcile + sync so the body trailer frame matches native H2/H3.
async fn grpc_web_body_frame_after_policy_hooks(
    backend_headers: HashMap<String, String>,
    backend_trailers: HashMap<String, String>,
    hooks: &[Arc<dyn Plugin>],
) -> String {
    let plugin = create_plugin_default();
    let mut ctx = create_grpc_web_context("application/grpc-web");
    plugin.on_request_received(&mut ctx).await;
    ferrum_edge::plugins::grpc_web::record_backend_trailer_provenance_for_frame(
        &mut ctx.metadata,
        &backend_headers,
        &backend_trailers,
    );
    let (mut plugin_view, shadowed) =
        grpc_proxy::build_grpc_plugin_header_view(&backend_headers, &backend_trailers);
    plugin_view.insert(
        "content-type".to_string(),
        "application/grpc-web".to_string(),
    );

    let policy_names = hooks
        .iter()
        .find(|hook| hook.is_initial_response_header_policy())
        .map(|hook| Arc::new(hook.initial_response_header_policy_names().to_vec()))
        .unwrap_or_else(|| Arc::new(Vec::new()));
    let mut policy_state = BufferedInitialResponseHeaderPolicyState::new(
        Arc::clone(&policy_names),
        &backend_headers,
        &plugin_view,
    );
    ferrum_edge::_test_support::begin_buffered_initial_response_header_policy_for_test(
        &mut ctx,
        Arc::clone(&policy_names),
        &backend_headers,
        &plugin_view,
    );
    for hook in hooks {
        let _ = hook.after_proxy(&mut ctx, 200, &mut plugin_view).await;
        if let Some(state) = policy_state.as_mut() {
            state.record_after_proxy_plugin(hook.as_ref(), &mut plugin_view);
        }
        ferrum_edge::_test_support::record_buffered_initial_response_header_plugin_for_test(
            &mut ctx,
            hook.as_ref(),
            &mut plugin_view,
        );
    }

    let mut body = plugin
        .transform_response_body_with_context(
            &mut ctx,
            b"",
            Some("application/grpc-web"),
            &plugin_view,
        )
        .await
        .expect("transform");
    let mut wire_trailers = backend_trailers;
    grpc_proxy::reconcile_grpc_trailers_from_view(
        &mut wire_trailers,
        &plugin_view,
        &backend_headers,
        &shadowed,
        policy_state.as_ref(),
    );
    assert!(
        ferrum_edge::_test_support::sync_translated_body_trailer_frame_from_trailers(
            &mut body,
            Some("application/grpc-web"),
            &wire_trailers,
            Some(200),
        )
    );
    grpc_web_trailer_payload(&body)
}

#[test]
fn test_sync_trailer_frame_refuses_malformed_draft_body() {
    // An incomplete data frame followed by a syntactically complete trailer
    // must not gain another trailer. Production always supplies a complete
    // transform-phase draft, so failure to prove that shape is fail-closed.
    let mut body = vec![0x00, 0x00, 0x00, 0x00, 0x20, 0x01];
    body.extend(ferrum_edge::_test_support::build_trailer_frame(
        &HashMap::from([("grpc-status".to_string(), "0".to_string())]),
    ));
    let original = body.clone();

    assert!(
        !ferrum_edge::_test_support::sync_translated_body_trailer_frame_from_trailers(
            &mut body,
            Some("application/grpc-web"),
            &HashMap::from([("grpc-status".to_string(), "13".to_string())]),
            Some(200),
        )
    );
    assert_eq!(body, original);
}

/// H1/H2/H3 buffered gRPC-Web must sync the body trailer frame from the
/// reconciled wire trailer map *before* retiring application trailers.
///
/// A properly framed DATA+TRAILER draft (the H3→H2 bridge shape) makes sync
/// succeed; discarding first would leave only `grpc-status` and rebuild a
/// sparse frame. Unframed backend bytes accidentally mask that ordering bug
/// because truncate-then-sync fails closed and keeps the transform draft.
#[test]
fn test_sync_before_discard_preserves_custom_trailers_on_framed_body() {
    let backend_headers =
        HashMap::from([("content-type".to_string(), "application/grpc".to_string())]);
    let backend_trailers = HashMap::from([
        ("grpc-status".to_string(), "0".to_string()),
        ("request-id".to_string(), "abc-123\nabc-456".to_string()),
        ("trace-proto-bin".to_string(), "AQID".to_string()),
    ]);
    let (mut plugin_view, shadowed) =
        grpc_proxy::build_grpc_plugin_header_view(&backend_headers, &backend_trailers);
    plugin_view.insert(
        "content-type".to_string(),
        "application/grpc-web".to_string(),
    );

    // Proper length-prefixed DATA frame + transform-phase trailer draft.
    let mut body = vec![0x00, 0x00, 0x00, 0x00, 0x04];
    body.extend_from_slice(b"pong");
    body.extend(ferrum_edge::_test_support::build_trailer_frame(
        &plugin_view,
    ));

    let mut wire_trailers = backend_trailers.clone();
    grpc_proxy::reconcile_grpc_trailers_from_view(
        &mut wire_trailers,
        &plugin_view,
        &backend_headers,
        &shadowed,
        None,
    );
    assert!(
        ferrum_edge::_test_support::sync_translated_body_trailer_frame_from_trailers(
            &mut body,
            Some("application/grpc-web"),
            &wire_trailers,
            Some(200),
        ),
        "framed DATA+TRAILER draft must sync from reconciled trailers"
    );
    ferrum_edge::_test_support::discard_grpc_application_trailers_after_body_rewrite_for_test(
        &mut plugin_view,
        &mut wire_trailers,
        &[],
    );
    assert_eq!(
        wire_trailers.get("grpc-status").map(String::as_str),
        Some("0")
    );
    assert!(!wire_trailers.contains_key("request-id"));

    let payload = trailing_grpc_web_trailer_payload(&body);
    assert!(
        payload.contains("request-id: abc-123\r\n"),
        "sync-before-discard must keep ASCII custom trailers: {payload}"
    );
    assert!(
        payload.contains("request-id: abc-456\r\n"),
        "sync-before-discard must keep duplicate ASCII trailers: {payload}"
    );
    assert!(
        payload.contains("trace-proto-bin: AQID\r\n"),
        "sync-before-discard must keep binary trailers: {payload}"
    );
}

#[test]
fn test_truncate_trailing_trailer_frames_suffix_and_malformed() {
    use ferrum_edge::_test_support::{
        GRPC_FRAME_TRAILER, build_trailer_frame, truncate_trailing_trailer_frames_for_test,
    };

    let data_frame = {
        let mut frame = vec![0x00, 0x00, 0x00, 0x00, 0x04];
        frame.extend_from_slice(b"pong");
        frame
    };
    let t1 = build_trailer_frame(&HashMap::from([(
        "grpc-status".to_string(),
        "0".to_string(),
    )]));
    let t2 = build_trailer_frame(&HashMap::from([
        ("grpc-status".to_string(), "0".to_string()),
        ("request-id".to_string(), "a".to_string()),
    ]));

    // Multiple contiguous trailer frames at EOS truncate once to the data prefix.
    let mut body = data_frame.clone();
    body.extend_from_slice(&t1);
    body.extend_from_slice(&t2);
    assert!(truncate_trailing_trailer_frames_for_test(&mut body));
    assert_eq!(body, data_frame);

    // Trailer interspersed before a final data frame is not a trailer suffix.
    let mut body = t1.clone();
    body.extend_from_slice(&data_frame);
    let original = body.clone();
    assert!(!truncate_trailing_trailer_frames_for_test(&mut body));
    assert_eq!(body, original);

    // data + trailer + data: no contiguous trailer suffix at EOS.
    let mut body = data_frame.clone();
    body.extend_from_slice(&t1);
    body.extend_from_slice(&data_frame);
    let original = body.clone();
    assert!(!truncate_trailing_trailer_frames_for_test(&mut body));
    assert_eq!(body, original);

    // Malformed: declared length overruns the buffer — leave bytes untouched.
    let mut body = vec![GRPC_FRAME_TRAILER, 0x00, 0x00, 0x00, 0x10, 0x01];
    let original = body.clone();
    assert!(!truncate_trailing_trailer_frames_for_test(&mut body));
    assert_eq!(body, original);

    // Large synthetic sequence: many data frames then two trailer frames.
    let mut body = Vec::new();
    for i in 0..64u8 {
        body.push(0x00);
        body.extend_from_slice(&1u32.to_be_bytes());
        body.push(i);
    }
    let prefix_len = body.len();
    body.extend_from_slice(&t1);
    body.extend_from_slice(&t2);
    assert!(truncate_trailing_trailer_frames_for_test(&mut body));
    assert_eq!(body.len(), prefix_len);
}

#[test]
fn test_sync_trailer_frame_short_circuits_when_already_identical() {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use ferrum_edge::_test_support::build_trailer_frame;

    let trailers = HashMap::from([
        ("grpc-status".to_string(), "0".to_string()),
        ("request-id".to_string(), "abc".to_string()),
    ]);
    let mut binary = vec![0x00, 0x00, 0x00, 0x00, 0x04];
    binary.extend_from_slice(b"pong");
    binary.extend(build_trailer_frame(&trailers));

    // Text mode: unchanged trailer suffix must keep the original base64 bytes.
    let mut text_body = BASE64.encode(&binary).into_bytes();
    let original_text = text_body.clone();
    assert!(
        ferrum_edge::_test_support::sync_translated_body_trailer_frame_from_trailers(
            &mut text_body,
            Some("application/grpc-web-text"),
            &trailers,
            Some(200),
        )
    );
    assert_eq!(
        text_body, original_text,
        "identical trailer suffix must short-circuit without re-encoding"
    );

    // Changed metadata must rebuild (and re-encode in text mode).
    let mut changed = trailers.clone();
    changed.insert("request-id".to_string(), "mutated".to_string());
    assert!(
        ferrum_edge::_test_support::sync_translated_body_trailer_frame_from_trailers(
            &mut text_body,
            Some("application/grpc-web-text"),
            &changed,
            Some(200),
        )
    );
    assert_ne!(text_body, original_text);
    let decoded = BASE64.decode(&text_body).expect("valid text body");
    let payload = trailing_grpc_web_trailer_payload(&decoded);
    assert!(payload.contains("request-id: mutated\r\n"));
}

/// Final reconciliation must rebuild binary and text trailer suffixes through a
/// ceiling-bounded sink without materialising a decoded/encoded body beside it
/// (GHSA-pwcm-6rh8-f2gh root finding on the final reframe).
#[test]
fn final_trailer_reconciliation_is_bounded_for_binary_and_text() {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use ferrum_edge::_test_support::{
        GRPC_WEB_RETAINED_RESPONSE_CONTENT_TYPE_METADATA_KEY, RESPONSE_BUFFER_OVERLOAD_GRPC_STATUS,
        build_trailer_frame, store_charged_grpc_web_reframed_body_for_test,
        sync_translated_body_trailer_frame_into_for_test,
    };

    let original_trailers = HashMap::from([
        ("grpc-status".to_string(), "0".to_string()),
        ("request-id".to_string(), "abc".to_string()),
    ]);
    let mutated = HashMap::from([
        ("grpc-status".to_string(), "0".to_string()),
        ("request-id".to_string(), "mutated".to_string()),
    ]);

    let mut binary = vec![0x00, 0x00, 0x00, 0x00, 0x04];
    binary.extend_from_slice(b"pong");
    binary.extend(build_trailer_frame(&original_trailers));

    // Valid binary replacement under a covering ceiling.
    let replaced = sync_translated_body_trailer_frame_into_for_test(
        &binary,
        Some("application/grpc-web"),
        &mutated,
        Some(200),
        binary.len() + 64,
        true,
    )
    .expect("in-ceiling binary rebuild")
    .expect("must rebuild when trailers changed");
    let payload = trailing_grpc_web_trailer_payload(&replaced);
    assert!(payload.contains("request-id: mutated\r\n"), "{payload}");

    // Exact-ceiling refusal: one byte short of the rebuilt body.
    let one_byte_short = replaced.len().saturating_sub(1);
    let err = sync_translated_body_trailer_frame_into_for_test(
        &binary,
        Some("application/grpc-web"),
        &mutated,
        Some(200),
        one_byte_short,
        true,
    )
    .expect_err("over-ceiling binary rebuild must overflow");
    assert!(err, "overflow is distinct from malformed");

    // Malformed binary draft fails closed without rewriting.
    let mut malformed = vec![0x00, 0x00, 0x00, 0x00, 0x20, 0x01];
    malformed.extend(build_trailer_frame(&original_trailers));
    let malformed_err = sync_translated_body_trailer_frame_into_for_test(
        &malformed,
        Some("application/grpc-web"),
        &mutated,
        Some(200),
        4096,
        true,
    )
    .expect_err("malformed draft must refuse");
    assert!(!malformed_err, "malformed is not an overflow");

    // Text mode: valid replacement + identity short-circuit + corrupt armouring.
    let text = BASE64.encode(&binary).into_bytes();
    let text_replaced = sync_translated_body_trailer_frame_into_for_test(
        &text,
        Some("application/grpc-web-text"),
        &mutated,
        Some(200),
        text.len() + 128,
        true,
    )
    .expect("in-ceiling text rebuild")
    .expect("must rebuild when trailers changed");
    let decoded = BASE64.decode(&text_replaced).expect("valid text rebuild");
    let text_payload = trailing_grpc_web_trailer_payload(&decoded);
    assert!(
        text_payload.contains("request-id: mutated\r\n"),
        "{text_payload}"
    );

    assert!(
        sync_translated_body_trailer_frame_into_for_test(
            &text,
            Some("application/grpc-web-text"),
            &original_trailers,
            Some(200),
            text.len(),
            false,
        )
        .expect("identical text suffix")
        .is_none(),
        "identical trailer suffix must leave the charged original in place"
    );

    let corrupt = b"!!!!";
    let corrupt_err = sync_translated_body_trailer_frame_into_for_test(
        corrupt,
        Some("application/grpc-web-text"),
        &mutated,
        Some(200),
        64,
        false,
    )
    .expect_err("corrupt text armouring must refuse");
    assert!(!corrupt_err);

    let admission_err = sync_translated_body_trailer_frame_into_for_test(
        &binary,
        Some("application/grpc-web"),
        &mutated,
        Some(200),
        binary.len() + 64,
        false,
    )
    .expect_err("a required replacement must fail when no covering window is admitted");
    assert!(admission_err, "replacement admission is a capacity refusal");

    // Publication seam: body already above the retained ceiling installs the
    // neutral, body-framed gRPC-Web capacity terminal and releases the
    // oversized payload.
    let mut refusal_ctx = create_grpc_web_context("application/grpc-web");
    refusal_ctx.metadata.insert(
        GRPC_WEB_RETAINED_RESPONSE_CONTENT_TYPE_METADATA_KEY.to_string(),
        "application/grpc-web".to_string(),
    );
    let mut refusal_status = 200u16;
    let mut oversized = bytes::Bytes::from(vec![0u8; 128]);
    let mut headers = HashMap::from([(
        "content-type".to_string(),
        "application/grpc-web".to_string(),
    )]);
    assert!(
        store_charged_grpc_web_reframed_body_for_test(
            &mut refusal_ctx,
            &mut refusal_status,
            &mut oversized,
            &mut headers,
            64,
            Some("application/grpc-web"),
            &mutated,
            Some(200),
        )
        .is_none()
    );
    assert_eq!(refusal_status, 200);
    assert_eq!(oversized.first(), Some(&0x80));
    let refusal_payload = String::from_utf8_lossy(&oversized);
    assert!(
        refusal_payload.contains(&format!(
            "grpc-status: {RESPONSE_BUFFER_OVERLOAD_GRPC_STATUS}"
        )),
        "capacity status must ride the gRPC-Web trailer frame: {refusal_payload:?}"
    );
    assert!(!headers.contains_key("grpc-status"));
    assert_eq!(
        headers
            .get("content-length")
            .and_then(|value| value.parse::<usize>().ok()),
        Some(oversized.len())
    );

    // In-ceiling publication of a binary rebuild keeps content replaceable and
    // reports the stored length for content-length updates.
    let mut live_ctx = create_grpc_web_context("application/grpc-web");
    live_ctx.metadata.insert(
        GRPC_WEB_RETAINED_RESPONSE_CONTENT_TYPE_METADATA_KEY.to_string(),
        "application/grpc-web".to_string(),
    );
    let mut live_status = 200u16;
    let mut live = bytes::Bytes::from(binary.clone());
    let mut live_headers = HashMap::from([(
        "content-type".to_string(),
        "application/grpc-web".to_string(),
    )]);
    let (stored_len, reframed) = store_charged_grpc_web_reframed_body_for_test(
        &mut live_ctx,
        &mut live_status,
        &mut live,
        &mut live_headers,
        4096,
        Some("application/grpc-web"),
        &mutated,
        Some(200),
    )
    .expect("in-ceiling publication");
    assert!(reframed);
    assert_eq!(stored_len, live.len());
    let live_payload = trailing_grpc_web_trailer_payload(live.as_ref());
    assert!(live_payload.contains("request-id: mutated\r\n"));
}

/// #8060: the mesh-mTLS translated gRPC-Web reframe records the status its
/// rebuilt trailer frame carries, as the direct gRPC and H3 bridge buffered
/// reframes do (#7811). Before the fix the mesh path built the frame but
/// recorded nothing, so logs and gRPC status metrics had no `grpc_status`.
#[test]
fn mesh_translated_reframe_records_the_trailer_frame_grpc_status() {
    use ferrum_edge::_test_support::{
        build_trailer_frame, reconcile_mesh_translated_grpc_web_body_for_test,
    };
    use ferrum_edge::plugins::grpc_web::{
        bridge_backend_trailer_provenance_for_frame, capture_bridged_trailer_split_for_policy,
        promote_bridged_trailer_provenance,
    };

    let backend_trailers = HashMap::from([
        ("grpc-status".to_string(), "5".to_string()),
        ("grpc-message".to_string(), "missing".to_string()),
    ]);
    // What the sidecar mesh-mTLS dispatch hands back: trailer provenance on the
    // internal bridge headers and the trailers folded into the header map.
    let mut response_headers = HashMap::from([(
        "content-type".to_string(),
        "application/grpc-web".to_string(),
    )]);
    bridge_backend_trailer_provenance_for_frame(&mut response_headers, &backend_trailers);
    response_headers.extend(backend_trailers.clone());
    let split =
        capture_bridged_trailer_split_for_policy(&response_headers).expect("bridged trailer split");

    let mut ctx = create_grpc_web_context("application/grpc-web");
    promote_bridged_trailer_provenance(&mut ctx.metadata, &mut response_headers);
    assert!(!ctx.metadata.contains_key("grpc_status"));

    // A body whose trailer frame does not match the reconciled trailers yet.
    let mut body = vec![0x00, 0x00, 0x00, 0x00, 0x04];
    body.extend_from_slice(b"pong");
    body.extend(build_trailer_frame(&HashMap::from([(
        "grpc-status".to_string(),
        "0".to_string(),
    )])));
    let mut body = bytes::Bytes::from(body);
    let mut response_status = 200u16;

    let refused = reconcile_mesh_translated_grpc_web_body_for_test(
        &mut ctx,
        &mut response_status,
        &mut body,
        &mut response_headers,
        split,
    );
    assert!(!refused, "an in-ceiling reframe is not a capacity terminal");
    let payload = trailing_grpc_web_trailer_payload(&body);
    assert!(
        payload.contains("grpc-status: 5\r\n"),
        "the client receives the backend status: {payload:?}"
    );
    assert_eq!(
        ctx.metadata.get("grpc_status").map(String::as_str),
        Some("5"),
        "the recorded status must be the one in the client-visible trailer frame"
    );
    assert_eq!(
        ctx.metadata.get("grpc_message").map(String::as_str),
        Some("missing"),
        "the recorded message must match the client-visible trailer frame (#8099)"
    );
    assert_eq!(
        response_headers
            .get("content-length")
            .and_then(|value| value.parse::<usize>().ok()),
        Some(body.len())
    );
}

/// A response-phase plugin rejection replaces a response whose status the
/// reframe already recorded (#8060): logs and metrics take the rejection's own
/// status, never the replaced response's.
#[tokio::test]
async fn response_rejection_replaces_a_recorded_grpc_status() {
    use ferrum_edge::_test_support::{
        build_trailer_frame, finalize_plugin_rejection_parts_for_test,
    };

    // A gRPC-Web error document: the status rides in the body's trailer frame.
    let mut ctx = create_grpc_web_context("application/grpc-web");
    ctx.metadata
        .insert("grpc_status".to_string(), "0".to_string());
    let frame = build_trailer_frame(&HashMap::from([
        ("grpc-status".to_string(), "7".to_string()),
        ("grpc-message".to_string(), "denied".to_string()),
    ]));
    let headers = HashMap::from([(
        "content-type".to_string(),
        "application/grpc-web+proto".to_string(),
    )]);
    finalize_plugin_rejection_parts_for_test(&[], &mut ctx, 200, frame, headers).await;
    assert_eq!(
        ctx.metadata.get("grpc_status").map(String::as_str),
        Some("7")
    );
    assert_eq!(
        ctx.metadata.get("grpc_message").map(String::as_str),
        Some("denied")
    );

    // The gRPC-Web writer strips a `grpc-status` header, so the body trailer
    // frame the client receives wins over a header claiming success.
    let mut ctx = create_grpc_web_context("application/grpc-web");
    let frame = build_trailer_frame(&HashMap::from([(
        "grpc-status".to_string(),
        "7".to_string(),
    )]));
    let headers = HashMap::from([
        (
            "content-type".to_string(),
            "application/grpc-web+proto".to_string(),
        ),
        ("grpc-status".to_string(), "0".to_string()),
    ]);
    finalize_plugin_rejection_parts_for_test(&[], &mut ctx, 200, frame, headers).await;
    assert_eq!(
        ctx.metadata.get("grpc_status").map(String::as_str),
        Some("7")
    );
    assert!(!ctx.metadata.contains_key("grpc_message"));

    // A trailers-only rejection carries the status in its headers.
    let mut ctx = create_grpc_web_context("application/grpc-web");
    ctx.metadata
        .insert("grpc_status".to_string(), "0".to_string());
    let headers = HashMap::from([
        ("content-type".to_string(), "application/grpc".to_string()),
        ("grpc-status".to_string(), "16".to_string()),
        ("grpc-message".to_string(), "expired".to_string()),
    ]);
    finalize_plugin_rejection_parts_for_test(&[], &mut ctx, 200, Vec::new(), headers).await;
    assert_eq!(
        ctx.metadata.get("grpc_status").map(String::as_str),
        Some("16")
    );
    assert_eq!(
        ctx.metadata.get("grpc_message").map(String::as_str),
        Some("expired")
    );

    // A rejection that names no gRPC status leaves none recorded rather than
    // keeping the replaced response's success.
    let mut ctx = create_grpc_web_context("application/grpc-web");
    ctx.metadata
        .insert("grpc_status".to_string(), "0".to_string());
    ctx.metadata
        .insert("grpc_message".to_string(), "ok".to_string());
    finalize_plugin_rejection_parts_for_test(
        &[],
        &mut ctx,
        403,
        br#"{"error":"blocked"}"#.to_vec(),
        HashMap::new(),
    )
    .await;
    assert!(!ctx.metadata.contains_key("grpc_status"));
    assert!(!ctx.metadata.contains_key("grpc_message"));
}

/// Mesh-mTLS translated path must discard trailer-only names from initial
/// headers after syncing the body trailer frame (H1/H2/H3 parity).
#[test]
fn test_mesh_sync_then_discard_matches_h2_parity() {
    let mut response_headers = HashMap::from([
        (
            "content-type".to_string(),
            "application/grpc-web".to_string(),
        ),
        ("x-initial".to_string(), "keep".to_string()),
        ("x-shared".to_string(), "initial-value".to_string()),
        ("request-id".to_string(), "trailer-only".to_string()),
        ("grpc-status".to_string(), "0".to_string()),
    ]);
    let mut trailers = HashMap::from([
        ("grpc-status".to_string(), "0".to_string()),
        ("request-id".to_string(), "trailer-only".to_string()),
        ("x-shared".to_string(), "trailer-value".to_string()),
    ]);

    let mut body = vec![0x00, 0x00, 0x00, 0x00, 0x04];
    body.extend_from_slice(b"pong");
    body.extend(ferrum_edge::_test_support::build_trailer_frame(
        &response_headers,
    ));

    assert!(
        ferrum_edge::_test_support::sync_translated_body_trailer_frame_from_trailers(
            &mut body,
            Some("application/grpc-web"),
            &trailers,
            Some(200),
        )
    );
    ferrum_edge::_test_support::discard_grpc_application_trailers_after_body_rewrite_for_test(
        &mut response_headers,
        &mut trailers,
        &["x-shared"],
    );

    assert_eq!(
        response_headers.get("x-initial").map(String::as_str),
        Some("keep")
    );
    assert_eq!(
        response_headers.get("x-shared").map(String::as_str),
        Some("initial-value"),
        "shadowed initial-header collision must be preserved"
    );
    assert!(
        !response_headers.contains_key("request-id"),
        "trailer-only custom metadata must leave initial headers after mesh sync"
    );
    assert_eq!(
        response_headers.get("grpc-status").map(String::as_str),
        Some("0"),
        "reserved terminal metadata remains until finalize"
    );
    assert_eq!(trailers.get("grpc-status").map(String::as_str), Some("0"));
    assert!(!trailers.contains_key("request-id"));
    assert!(!trailers.contains_key("x-shared"));

    let payload = trailing_grpc_web_trailer_payload(&body);
    assert!(payload.contains("request-id: trailer-only\r\n"));
    assert!(payload.contains("x-shared: trailer-value\r\n"), "{payload}");
}

/// Inverse of [`test_sync_before_discard_preserves_custom_trailers_on_framed_body`]:
/// discard-then-sync on a framed body is the exact H3 provenance-loss shape.
#[test]
fn test_discard_before_sync_on_framed_body_drops_custom_trailers() {
    let backend_headers =
        HashMap::from([("content-type".to_string(), "application/grpc".to_string())]);
    let backend_trailers = HashMap::from([
        ("grpc-status".to_string(), "0".to_string()),
        ("request-id".to_string(), "abc-123\nabc-456".to_string()),
        ("trace-proto-bin".to_string(), "AQID".to_string()),
    ]);
    let (mut plugin_view, shadowed) =
        grpc_proxy::build_grpc_plugin_header_view(&backend_headers, &backend_trailers);
    plugin_view.insert(
        "content-type".to_string(),
        "application/grpc-web".to_string(),
    );

    let mut body = vec![0x00, 0x00, 0x00, 0x00, 0x04];
    body.extend_from_slice(b"pong");
    body.extend(ferrum_edge::_test_support::build_trailer_frame(
        &plugin_view,
    ));

    let mut wire_trailers = backend_trailers;
    ferrum_edge::_test_support::discard_grpc_application_trailers_after_body_rewrite_for_test(
        &mut plugin_view,
        &mut wire_trailers,
        &[],
    );
    grpc_proxy::reconcile_grpc_trailers_from_view(
        &mut wire_trailers,
        &plugin_view,
        &backend_headers,
        &shadowed,
        None,
    );
    assert!(
        ferrum_edge::_test_support::sync_translated_body_trailer_frame_from_trailers(
            &mut body,
            Some("application/grpc-web"),
            &wire_trailers,
            Some(200),
        )
    );
    let payload = trailing_grpc_web_trailer_payload(&body);
    assert!(
        payload.contains("grpc-status: 0\r\n"),
        "reserved status must remain: {payload}"
    );
    assert!(
        !payload.contains("request-id"),
        "discard-before-sync must demonstrate custom-trailer loss on framed bodies: {payload}"
    );
    assert!(
        !payload.contains("trace-proto-bin"),
        "discard-before-sync must demonstrate binary-trailer loss on framed bodies: {payload}"
    );
}

#[tokio::test]
async fn test_transform_policy_set_preserves_backend_trailer_in_body_frame() {
    let policy: Arc<dyn Plugin> = Arc::new(
        SecurityHeaders::new(&json!({
            "override_existing": true,
            "set": { "X-Policy": "gateway-enforced" }
        }))
        .unwrap(),
    );
    let payload = grpc_web_body_frame_after_policy_hooks(
        HashMap::from([("content-type".to_string(), "application/grpc".to_string())]),
        HashMap::from([
            ("grpc-status".to_string(), "0".to_string()),
            ("x-policy".to_string(), "application-value".to_string()),
        ]),
        &[policy],
    )
    .await;
    assert!(
        payload.contains("x-policy: application-value\r\n"),
        "policy set/override must preserve the backend trailer in the body frame: {payload}"
    );
    assert!(
        !payload.contains("gateway-enforced"),
        "policy value must not replace the body-framed trailer: {payload}"
    );
}

#[tokio::test]
async fn test_transform_policy_removal_suppresses_body_framed_trailer() {
    let policy: Arc<dyn Plugin> = Arc::new(
        SecurityHeaders::new(&json!({
            "set": {},
            "remove": ["X-Trailer-Only"]
        }))
        .unwrap(),
    );
    let payload = grpc_web_body_frame_after_policy_hooks(
        HashMap::from([("content-type".to_string(), "application/grpc".to_string())]),
        HashMap::from([
            ("grpc-status".to_string(), "0".to_string()),
            ("x-trailer-only".to_string(), "backend-trailer".to_string()),
        ]),
        &[policy],
    )
    .await;
    assert!(
        !payload.contains("x-trailer-only"),
        "final policy removal must suppress the body-framed trailer: {payload}"
    );
    assert!(payload.contains("grpc-status: 0"));
}

#[tokio::test]
async fn test_transform_later_rewrite_wins_over_initial_header_policy_in_body_frame() {
    let policy: Arc<dyn Plugin> = Arc::new(
        SecurityHeaders::new(&json!({
            "override_existing": false,
            "set": { "X-Policy": "gateway-policy" }
        }))
        .unwrap(),
    );
    let later_mutator: Arc<dyn Plugin> = Arc::new(
        ferrum_edge::plugins::response_transformer::ResponseTransformer::new(&json!({
            "rules": [{
                "operation": "update",
                "target": "header",
                "key": "X-Policy",
                "value": "later-transformer"
            }]
        }))
        .unwrap(),
    );
    let payload = grpc_web_body_frame_after_policy_hooks(
        HashMap::from([("content-type".to_string(), "application/grpc".to_string())]),
        HashMap::from([
            ("grpc-status".to_string(), "0".to_string()),
            ("x-policy".to_string(), "backend-trailer".to_string()),
        ]),
        &[policy, later_mutator],
    )
    .await;
    assert!(
        payload.contains("x-policy: later-transformer\r\n"),
        "a later genuine rewrite must win in the body frame: {payload}"
    );
    assert!(!payload.contains("backend-trailer"));
    assert!(!payload.contains("gateway-policy"));
}

#[tokio::test]
async fn test_transform_policy_set_preserves_shadowed_collision_trailer_in_body_frame() {
    let policy: Arc<dyn Plugin> = Arc::new(
        SecurityHeaders::new(&json!({
            "override_existing": true,
            "set": { "X-Shared-Meta": "gateway-enforced" }
        }))
        .unwrap(),
    );
    let payload = grpc_web_body_frame_after_policy_hooks(
        HashMap::from([
            ("content-type".to_string(), "application/grpc".to_string()),
            ("x-shared-meta".to_string(), "initial-value".to_string()),
        ]),
        HashMap::from([
            ("grpc-status".to_string(), "0".to_string()),
            ("x-shared-meta".to_string(), "trailer-value".to_string()),
        ]),
        &[policy],
    )
    .await;
    assert!(
        payload.contains("x-shared-meta: trailer-value\r\n"),
        "same-name initial/trailer collision must keep the backend trailer: {payload}"
    );
    assert!(!payload.contains("initial-value"));
    assert!(!payload.contains("gateway-enforced"));
}

/// Owner-staged context plus the compatibility header view for the shadowed
/// `x-shared-meta` collision fixture. Fresh per scenario: response translation
/// is exactly-once per RequestContext under multi-instance ownership.
async fn owner_staged_shadowed_trailer_fixture(
    plugin: &std::sync::Arc<dyn Plugin>,
) -> (
    ferrum_edge::plugins::RequestContext,
    HashMap<String, String>,
) {
    let mut ctx = create_grpc_web_context("application/grpc-web");
    plugin.on_request_received(&mut ctx).await;

    let mut initial_headers = HashMap::new();
    initial_headers.insert("x-shared-meta".to_string(), "initial-value".to_string());
    let mut trailers = HashMap::new();
    trailers.insert("grpc-status".to_string(), "0".to_string());
    trailers.insert("x-shared-meta".to_string(), "trailer-value".to_string());
    ferrum_edge::plugins::grpc_web::record_backend_trailer_provenance_for_frame(
        &mut ctx.metadata,
        &initial_headers,
        &trailers,
    );

    let mut merged_view = initial_headers;
    merged_view.insert(
        "content-type".to_string(),
        "application/grpc-web".to_string(),
    );
    merged_view.insert("grpc-status".to_string(), "0".to_string());
    (ctx, merged_view)
}

#[tokio::test]
async fn test_transform_with_provenance_uses_true_shadowed_trailer_value() {
    let plugin = create_plugin_default();

    // Untouched compatibility view recovers the true shadowed trailer value.
    let (mut ctx, merged_view) = owner_staged_shadowed_trailer_fixture(&plugin).await;
    let output = plugin
        .transform_response_body_with_context(
            &mut ctx,
            b"",
            Some("application/grpc-web"),
            &merged_view,
        )
        .await
        .expect("transform");
    let payload = grpc_web_trailer_payload(&output);
    assert!(payload.contains("x-shared-meta: trailer-value\r\n"));
    assert!(!payload.contains("x-shared-meta: initial-value\r\n"));

    // Later genuine rewrite wins on a fresh owner-staged request context.
    let (mut ctx, mut merged_view) = owner_staged_shadowed_trailer_fixture(&plugin).await;
    merged_view.insert("x-shared-meta".to_string(), "sanitized".to_string());
    let output = plugin
        .transform_response_body_with_context(
            &mut ctx,
            b"",
            Some("application/grpc-web"),
            &merged_view,
        )
        .await
        .expect("sanitized transform");
    let payload = grpc_web_trailer_payload(&output);
    assert!(payload.contains("x-shared-meta: sanitized\r\n"));
    assert!(!payload.contains("trailer-value"));

    // Later removal stays removed on a fresh owner-staged request context.
    let (mut ctx, mut merged_view) = owner_staged_shadowed_trailer_fixture(&plugin).await;
    merged_view.remove("x-shared-meta");
    let output = plugin
        .transform_response_body_with_context(
            &mut ctx,
            b"",
            Some("application/grpc-web"),
            &merged_view,
        )
        .await
        .expect("removed transform");
    let payload = grpc_web_trailer_payload(&output);
    assert!(!payload.contains("x-shared-meta"));
}

#[tokio::test]
async fn test_transform_missing_collision_provenance_fails_closed() {
    let plugin = create_plugin_default();
    let mut ctx = create_grpc_web_context("application/grpc-web");
    plugin.on_request_received(&mut ctx).await;

    let initial_headers =
        HashMap::from([("x-shared-meta".to_string(), "initial-secret".to_string())]);
    let trailers = HashMap::from([
        ("grpc-status".to_string(), "0".to_string()),
        ("x-shared-meta".to_string(), "trailer-value".to_string()),
    ]);
    ferrum_edge::plugins::grpc_web::record_backend_trailer_provenance_for_frame(
        &mut ctx.metadata,
        &initial_headers,
        &trailers,
    );
    ctx.metadata.remove("grpc_web_shadowed_trailers");

    let response_headers = HashMap::from([
        (
            "content-type".to_string(),
            "application/grpc-web".to_string(),
        ),
        ("grpc-status".to_string(), "0".to_string()),
        ("x-shared-meta".to_string(), "initial-secret".to_string()),
    ]);
    let output = plugin
        .transform_response_body_with_context(
            &mut ctx,
            b"",
            Some("application/grpc-web"),
            &response_headers,
        )
        .await
        .expect("transform");
    let payload = grpc_web_trailer_payload(&output);
    assert!(payload.contains("grpc-status: 0"));
    assert!(
        !payload.contains("x-shared-meta"),
        "missing collision provenance must not frame an initial header: {payload}"
    );
}

#[test]
fn test_mesh_bridge_promotion_strips_value_bearing_internal_headers() {
    let trailers = HashMap::from([("x-shared-meta".to_string(), "trailer-secret".to_string())]);
    let mut response_headers =
        HashMap::from([("x-shared-meta".to_string(), "initial-secret".to_string())]);
    ferrum_edge::plugins::grpc_web::bridge_backend_trailer_provenance_for_frame(
        &mut response_headers,
        &trailers,
    );

    let mut metadata = HashMap::new();
    ferrum_edge::plugins::grpc_web::promote_bridged_trailer_provenance(
        &mut metadata,
        &mut response_headers,
    );

    assert!(!response_headers.contains_key("x-ferrum-grpc-web-trailer-names"));
    assert!(!response_headers.contains_key("x-ferrum-grpc-web-shadowed-trailers"));
    assert!(metadata.contains_key("grpc_web_trailer_names"));
    assert!(metadata.contains_key("grpc_web_shadowed_trailers"));
}

#[test]
fn test_capture_bridged_trailer_split_fails_closed_on_corrupt_shadowed_payload() {
    let mut response_headers = HashMap::from([
        ("grpc-status".to_string(), "0".to_string()),
        ("x-shared-meta".to_string(), "initial-secret".to_string()),
        ("request-id".to_string(), "trailer-only".to_string()),
    ]);
    let trailers = HashMap::from([
        ("grpc-status".to_string(), "0".to_string()),
        ("x-shared-meta".to_string(), "trailer-secret".to_string()),
        ("request-id".to_string(), "trailer-only".to_string()),
    ]);
    ferrum_edge::plugins::grpc_web::bridge_backend_trailer_provenance_for_frame(
        &mut response_headers,
        &trailers,
    );
    // Corrupt the collision payload while leaving trailer-name provenance intact.
    response_headers.insert(
        "x-ferrum-grpc-web-shadowed-trailers".to_string(),
        "not-valid-base64!!!".to_string(),
    );

    let split =
        ferrum_edge::plugins::grpc_web::capture_bridged_trailer_split_for_policy(&response_headers)
            .expect("names provenance still present");

    assert_eq!(
        split.trailers.get("grpc-status").map(String::as_str),
        Some("0"),
        "reserved terminal metadata survives fail-closed capture"
    );
    assert!(
        !split.trailers.contains_key("x-shared-meta"),
        "corrupt collision payload must not substitute the initial-header value as a trailer"
    );
    assert!(
        !split.trailers.contains_key("request-id"),
        "application trailers are suppressed when collision provenance is corrupt"
    );
    assert!(split.shadowed_keys.is_empty());
    assert!(
        !split.initial_headers.contains_key("x-shared-meta"),
        "listed trailer names are removed from the initial view under fail-closed"
    );
    assert!(!split.initial_headers.contains_key("request-id"));
}

#[test]
fn test_build_trailer_frame_missing_status_defaults_to_unknown() {
    use ferrum_edge::_test_support::{GRPC_FRAME_TRAILER, build_trailer_frame};
    let headers = HashMap::new();
    let frame = build_trailer_frame(&headers);
    assert_eq!(frame[0], GRPC_FRAME_TRAILER);
    let trailer_str = String::from_utf8_lossy(&frame[5..]);
    assert!(trailer_str.contains("grpc-status: 2"));
    assert!(!trailer_str.contains("grpc-status: 0"));
}

#[test]
fn test_build_trailer_frame_skips_invalid_trailer_lines() {
    use ferrum_edge::_test_support::build_trailer_frame;
    let mut headers = HashMap::new();
    headers.insert("grpc-status".to_string(), "0\r\nx-bad: yes".to_string());
    headers.insert("bad header".to_string(), "secret".to_string());
    headers.insert("grpc-message".to_string(), "OK".to_string());

    let frame = build_trailer_frame(&headers);
    let trailer_str = String::from_utf8_lossy(&frame[5..]);
    assert!(!trailer_str.contains("x-bad"));
    assert!(!trailer_str.contains("bad header"));
    assert!(trailer_str.contains("grpc-status: 2"));
    assert!(trailer_str.contains("grpc-message: OK"));
}

#[test]
fn test_build_trailer_frame_empty_status_reports_unknown() {
    use ferrum_edge::_test_support::build_trailer_frame;
    let mut headers = HashMap::new();
    headers.insert("grpc-status".to_string(), String::new());

    let frame = build_trailer_frame(&headers);
    let trailer_str = String::from_utf8_lossy(&frame[5..]);
    // The malformed (empty) status must not be forwarded; only the synthesized
    // UNKNOWN remains.
    assert!(trailer_str.contains("grpc-status: 2"));
    assert_eq!(trailer_str.matches("grpc-status:").count(), 1);
}

#[test]
fn test_build_trailer_frame_malformed_status_uses_http_mapping() {
    use ferrum_edge::_test_support::build_trailer_frame_with_http_status;
    let mut headers = HashMap::new();
    headers.insert("grpc-status".to_string(), "abc".to_string());

    let frame = build_trailer_frame_with_http_status(&headers, Some(503));
    let trailer_str = String::from_utf8_lossy(&frame[5..]);
    assert!(trailer_str.contains("grpc-status: 14"));
    assert!(!trailer_str.contains("abc"));
    assert_eq!(trailer_str.matches("grpc-status:").count(), 1);
}

#[test]
fn test_build_trailer_frame_non_numeric_status_reports_unknown() {
    use ferrum_edge::_test_support::build_trailer_frame;
    let mut headers = HashMap::new();
    headers.insert("grpc-status".to_string(), "abc".to_string());

    let frame = build_trailer_frame(&headers);
    let trailer_str = String::from_utf8_lossy(&frame[5..]);
    assert!(trailer_str.contains("grpc-status: 2"));
    assert!(!trailer_str.contains("abc"));
    assert_eq!(trailer_str.matches("grpc-status:").count(), 1);
}

#[test]
fn test_build_trailer_frame_valid_nonzero_status_passthrough() {
    use ferrum_edge::_test_support::build_trailer_frame;
    let mut headers = HashMap::new();
    headers.insert("grpc-status".to_string(), "5".to_string());

    let frame = build_trailer_frame(&headers);
    let trailer_str = String::from_utf8_lossy(&frame[5..]);
    // A present, numeric status is preserved verbatim and not overridden.
    assert!(trailer_str.contains("grpc-status: 5"));
    assert!(!trailer_str.contains("grpc-status: 2"));
    assert_eq!(trailer_str.matches("grpc-status:").count(), 1);
}

#[tokio::test]
async fn test_transform_response_body_missing_grpc_status_reports_unknown() {
    let plugin = create_plugin_default();
    let body = b"";
    let mut response_headers = HashMap::new();
    response_headers.insert(
        "content-type".to_string(),
        "application/grpc-web".to_string(),
    );

    let output = translate_owned_response_body(
        &plugin,
        body,
        Some("application/grpc-web"),
        &response_headers,
    )
    .await
    .expect("gRPC-Web response body should be transformed");

    assert_eq!(output[0], 0x80);
    let trailer_len = u32::from_be_bytes([output[1], output[2], output[3], output[4]]) as usize;
    let trailer_str = String::from_utf8_lossy(&output[5..5 + trailer_len]);
    assert!(trailer_str.contains("grpc-status: 2"));
    assert!(!trailer_str.contains("grpc-status: 0"));
}

#[test]
fn test_http_response_status_to_grpc_status_official_mapping_table() {
    use ferrum_edge::_test_support::http_response_status_to_grpc_status;

    // Every row of
    // https://github.com/grpc/grpc/blob/master/doc/http-grpc-status-mapping.md
    let cases = [
        (400, 13), // INTERNAL
        (401, 16), // UNAUTHENTICATED
        (403, 7),  // PERMISSION_DENIED
        (404, 12), // UNIMPLEMENTED
        (429, 14), // UNAVAILABLE
        (502, 14), // UNAVAILABLE
        (503, 14), // UNAVAILABLE
        (504, 14), // UNAVAILABLE
        (200, 2),  // UNKNOWN (completed response still lacking grpc-status)
        (418, 2),  // UNKNOWN (unmapped)
        (500, 2),  // UNKNOWN (unmapped 5xx)
        (301, 2),  // UNKNOWN (unmapped 3xx)
    ];
    for (http_status, expected_grpc) in cases {
        assert_eq!(
            http_response_status_to_grpc_status(http_status),
            expected_grpc,
            "HTTP {http_status} must map to gRPC {expected_grpc}"
        );
    }
}

#[test]
fn test_build_trailer_frame_maps_http_status_when_grpc_status_missing() {
    use ferrum_edge::_test_support::build_trailer_frame_with_http_status;

    let cases = [
        (401, "grpc-status: 16"),
        (403, "grpc-status: 7"),
        (404, "grpc-status: 12"),
        (429, "grpc-status: 14"),
        (502, "grpc-status: 14"),
        (503, "grpc-status: 14"),
        (504, "grpc-status: 14"),
        (400, "grpc-status: 13"),
        (418, "grpc-status: 2"),
        (200, "grpc-status: 2"),
    ];
    for (http_status, expected) in cases {
        let frame = build_trailer_frame_with_http_status(&HashMap::new(), Some(http_status));
        let trailer_str = String::from_utf8_lossy(&frame[5..]);
        assert!(
            trailer_str.contains(expected),
            "HTTP {http_status}: expected {expected} in {trailer_str}"
        );
        assert_eq!(trailer_str.matches("grpc-status:").count(), 1);
    }
}

#[test]
fn test_build_trailer_frame_keeps_valid_grpc_status_over_http_mapping() {
    use ferrum_edge::_test_support::build_trailer_frame_with_http_status;

    let mut headers = HashMap::new();
    headers.insert("grpc-status".to_string(), "5".to_string());
    headers.insert("grpc-message".to_string(), "not found".to_string());

    // Non-200 HTTP must not override a valid backend grpc-status.
    let frame = build_trailer_frame_with_http_status(&headers, Some(503));
    let trailer_str = String::from_utf8_lossy(&frame[5..]);
    assert!(trailer_str.contains("grpc-status: 5"));
    assert!(trailer_str.contains("grpc-message: not found"));
    assert!(!trailer_str.contains("grpc-status: 14"));
    assert!(!trailer_str.contains("grpc-status: 2"));
}

async fn grpc_web_response_after_proxy_and_transform(
    request_content_type: &str,
    http_status: u16,
    backend_headers: HashMap<String, String>,
    body: &[u8],
) -> (u16, HashMap<String, String>, Vec<u8>) {
    let plugin = create_plugin_default();
    let mut ctx = create_grpc_web_context(request_content_type);
    let received = plugin.on_request_received(&mut ctx).await;
    assert!(matches!(received, PluginResult::Continue));

    let mut response_headers = backend_headers;
    let after = plugin
        .after_proxy(&mut ctx, http_status, &mut response_headers)
        .await;
    assert!(
        matches!(after, PluginResult::Continue),
        "after_proxy must not replace the response; client-visible HTTP status stays {http_status}"
    );

    let output = plugin
        .transform_response_body_with_context(
            &mut ctx,
            body,
            response_headers.get("content-type").map(String::as_str),
            &response_headers,
        )
        .await
        .expect("gRPC-Web response body should be transformed");

    (http_status, response_headers, output)
}

#[tokio::test]
async fn test_binary_maps_http_401_404_503_and_unmapped_without_grpc_status() {
    let cases = [(401, "16"), (404, "12"), (503, "14"), (418, "2")];
    for (http_status, expected_grpc) in cases {
        let (_status, headers, output) = grpc_web_response_after_proxy_and_transform(
            "application/grpc-web+proto",
            http_status,
            HashMap::from([("content-type".to_string(), "application/grpc".to_string())]),
            b"",
        )
        .await;

        assert_eq!(
            headers.get("content-type").map(String::as_str),
            Some("application/grpc-web+proto")
        );
        assert_eq!(output[0], 0x80);
        let payload = grpc_web_trailer_payload(&output);
        assert!(
            payload.contains(&format!("grpc-status: {expected_grpc}")),
            "HTTP {http_status}: got {payload}"
        );
        assert_eq!(payload.matches("grpc-status:").count(), 1);
    }
}

#[tokio::test]
async fn test_text_maps_http_401_404_503_and_unmapped_without_grpc_status() {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;

    let cases = [(401, "16"), (404, "12"), (503, "14"), (418, "2")];
    for (http_status, expected_grpc) in cases {
        let (_status, headers, output) = grpc_web_response_after_proxy_and_transform(
            "application/grpc-web-text",
            http_status,
            HashMap::from([("content-type".to_string(), "application/grpc".to_string())]),
            b"",
        )
        .await;

        assert_eq!(
            headers.get("content-type").map(String::as_str),
            Some("application/grpc-web-text")
        );
        let decoded = BASE64.decode(&output).expect("text mode body is base64");
        assert_eq!(decoded[0], 0x80);
        let payload = grpc_web_trailer_payload(&decoded);
        assert!(
            payload.contains(&format!("grpc-status: {expected_grpc}")),
            "HTTP {http_status}: got {payload}"
        );
    }
}

#[tokio::test]
async fn test_non_200_with_supplied_grpc_status_stays_authoritative_binary_and_text() {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;

    // Backend HTTP 503 with an explicit grpc-status must win over the mapping.
    let backend = HashMap::from([
        ("content-type".to_string(), "application/grpc".to_string()),
        ("grpc-status".to_string(), "8".to_string()),
        ("grpc-message".to_string(), "resource exhausted".to_string()),
    ]);

    let (_status, _headers, binary) = grpc_web_response_after_proxy_and_transform(
        "application/grpc-web",
        503,
        backend.clone(),
        b"",
    )
    .await;
    let binary_payload = grpc_web_trailer_payload(&binary);
    assert!(binary_payload.contains("grpc-status: 8"));
    assert!(binary_payload.contains("grpc-message: resource exhausted"));
    assert!(!binary_payload.contains("grpc-status: 14"));

    let (_status, _headers, text) = grpc_web_response_after_proxy_and_transform(
        "application/grpc-web-text+proto",
        503,
        backend,
        b"",
    )
    .await;
    let decoded = BASE64.decode(&text).expect("text mode body is base64");
    let text_payload = grpc_web_trailer_payload(&decoded);
    assert!(text_payload.contains("grpc-status: 8"));
    assert!(text_payload.contains("grpc-message: resource exhausted"));
    assert!(!text_payload.contains("grpc-status: 14"));
}

#[tokio::test]
async fn test_after_proxy_preserves_client_visible_http_status_contract() {
    // Decision for #2504: keep the backend HTTP status on the wire; only the
    // body trailer synthesizes the mapped grpc-status. after_proxy must not
    // Reject/replace the response to force HTTP 200.
    let plugin = create_plugin_default();
    let mut ctx = create_grpc_web_context("application/grpc-web");
    plugin.on_request_received(&mut ctx).await;

    let mut response_headers =
        HashMap::from([("content-type".to_string(), "application/grpc".to_string())]);
    let result = plugin
        .after_proxy(&mut ctx, 503, &mut response_headers)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata.get("grpc_web_http_status").map(String::as_str),
        Some("503")
    );
}

#[test]
fn test_parse_grpc_frames() {
    use ferrum_edge::_test_support::{GRPC_FRAME_DATA, GRPC_FRAME_TRAILER, parse_grpc_frames};
    let mut data = vec![0x00];
    data.extend_from_slice(&5u32.to_be_bytes());
    data.extend_from_slice(b"hello");
    data.push(0x80);
    data.extend_from_slice(&3u32.to_be_bytes());
    data.extend_from_slice(b"bye");

    let frames = parse_grpc_frames(&data);
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0].0, GRPC_FRAME_DATA);
    assert_eq!(frames[0].1, b"hello");
    assert_eq!(frames[1].0, GRPC_FRAME_TRAILER);
    assert_eq!(frames[1].1, b"bye");
}

#[test]
fn test_parse_grpc_frames_truncated() {
    use ferrum_edge::_test_support::parse_grpc_frames;
    let data = vec![0x00, 0x00, 0x00, 0x00, 0x05, b'h', b'e'];
    assert!(parse_grpc_frames(&data).is_empty());
}

// ── request_is_grpc_web_translated — mesh dispatch distinction (codex r1-4) ──
//
// The mesh-mTLS dispatch path uses this marker to tell a gRPC-Web request the
// plugin translated to native gRPC (the streaming adapter body-frames terminal
// trailers) apart from native gRPC (trailers relay on the wire).

#[tokio::test]
async fn test_translated_marker_set_only_after_grpc_web_translation() {
    use ferrum_edge::plugins::grpc_web::request_is_grpc_web_translated;

    let plugin = create_plugin_default();

    // A fresh, untranslated context is not marked.
    let ctx = create_grpc_web_context("application/grpc-web");
    assert!(!request_is_grpc_web_translated(&ctx));

    // on_request_received verifies the gRPC-Web content-type, rewrites it to
    // native gRPC, and stamps the marker.
    let mut ctx = create_grpc_web_context("application/grpc-web");
    let result = plugin.on_request_received(&mut ctx).await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(request_is_grpc_web_translated(&ctx));
    assert_eq!(
        ctx.headers.get("content-type").map(String::as_str),
        Some("application/grpc")
    );
}

#[tokio::test]
async fn test_native_grpc_request_is_never_marked_translated() {
    use ferrum_edge::plugins::grpc_web::request_is_grpc_web_translated;

    let plugin = create_plugin_default();
    let mut ctx = create_grpc_web_context("application/grpc");
    let _ = plugin.on_request_received(&mut ctx).await;
    assert!(
        !request_is_grpc_web_translated(&ctx),
        "native gRPC must keep the wire-trailer (no-buffer) dispatch contract"
    );
}

#[tokio::test]
async fn test_spoofed_mode_header_cannot_mark_request_translated() {
    use ferrum_edge::plugins::grpc_web::request_is_grpc_web_translated;

    let plugin = create_plugin_default();
    // A client injecting the internal mode header on a non-gRPC-Web request
    // must not flip the dispatch distinction: the plugin strips the header
    // and only stamps the marker after verifying the real content-type.
    let mut ctx = create_grpc_web_context("application/json");
    ctx.headers
        .insert("x-grpc-web-mode".to_string(), "binary".to_string());
    let _ = plugin.on_request_received(&mut ctx).await;
    assert!(!request_is_grpc_web_translated(&ctx));
    assert!(!ctx.headers.contains_key("x-grpc-web-mode"));
}

// ── Multi-instance ownership (issue #2503) ──

fn count_grpc_web_trailer_frames(body: &[u8]) -> usize {
    use ferrum_edge::_test_support::{GRPC_FRAME_TRAILER, parse_grpc_frames};
    parse_grpc_frames(body)
        .into_iter()
        .filter(|(flag, _)| *flag == GRPC_FRAME_TRAILER || *flag == 0x81)
        .count()
}

async fn run_two_instance_response_chain(
    first: &std::sync::Arc<dyn Plugin>,
    second: &std::sync::Arc<dyn Plugin>,
    request_ct: &str,
    backend_body: &[u8],
) -> (HashMap<String, String>, Vec<u8>) {
    let mut ctx = create_grpc_web_context(request_ct);
    assert!(matches!(
        first.on_request_received(&mut ctx).await,
        PluginResult::Continue
    ));
    assert!(matches!(
        second.on_request_received(&mut ctx).await,
        PluginResult::Continue
    ));

    let mut outgoing = HashMap::new();
    assert!(matches!(
        first.before_proxy(&mut ctx, &mut outgoing).await,
        PluginResult::Continue
    ));
    assert!(matches!(
        second.before_proxy(&mut ctx, &mut outgoing).await,
        PluginResult::Continue
    ));
    // Mode stays in owner-scoped metadata: no instance plants a wire marker,
    // and the owner rewrites the outgoing content type to native gRPC.
    assert!(!outgoing.contains_key("x-grpc-web-mode"));
    assert!(
        outgoing
            .get("content-type")
            .is_some_and(|ct| ct.starts_with("application/grpc") && !ct.contains("grpc-web"))
    );

    let mut response_headers =
        HashMap::from([("content-type".to_string(), "application/grpc".to_string())]);
    response_headers.insert("grpc-status".to_string(), "0".to_string());
    assert!(matches!(
        first
            .after_proxy(&mut ctx, 200, &mut response_headers)
            .await,
        PluginResult::Continue
    ));
    assert!(matches!(
        second
            .after_proxy(&mut ctx, 200, &mut response_headers)
            .await,
        PluginResult::Continue
    ));

    let mut body = backend_body.to_vec();
    for plugin in [first, second] {
        if let Some(next) = plugin
            .transform_response_body_with_context(
                &mut ctx,
                &body,
                response_headers.get("content-type").map(String::as_str),
                &response_headers,
            )
            .await
        {
            body = next;
        }
    }
    (response_headers, body)
}

#[tokio::test]
async fn test_two_instances_binary_translate_once_and_union_expose_headers() {
    let first = create_plugin("grpc_web", &json!({"expose_headers": ["x-request-id"]}))
        .unwrap()
        .unwrap();
    let second = create_plugin("grpc_web", &json!({"expose_headers": ["x-trace-id"]}))
        .unwrap()
        .unwrap();

    let mut data = vec![0x00u8];
    data.extend_from_slice(&5u32.to_be_bytes());
    data.extend_from_slice(b"hello");

    let (headers, output) =
        run_two_instance_response_chain(&first, &second, "application/grpc-web", &data).await;

    assert_eq!(
        headers.get("content-type").map(String::as_str),
        Some("application/grpc-web")
    );
    assert_eq!(count_grpc_web_trailer_frames(&output), 1);
    assert_eq!(&output[..10], &data[..]);
    assert_eq!(output[10], 0x80);

    let expose = headers
        .get("access-control-expose-headers")
        .expect("expose headers");
    assert!(expose.contains("x-request-id"), "got {expose}");
    assert!(expose.contains("x-trace-id"), "got {expose}");
    assert!(expose.contains("grpc-status"), "got {expose}");
}

#[tokio::test]
async fn test_two_instances_text_decode_and_encode_exactly_once() {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;

    let first = create_plugin("grpc_web", &json!({"expose_headers": ["x-a"]}))
        .unwrap()
        .unwrap();
    let second = create_plugin("grpc_web", &json!({"expose_headers": ["x-b"]}))
        .unwrap()
        .unwrap();
    assert!(first.needs_final_request_body_context());
    assert!(second.needs_final_request_body_context());

    let mut ctx = create_grpc_web_context("application/grpc-web-text");
    first.on_request_received(&mut ctx).await;
    second.on_request_received(&mut ctx).await;
    assert_eq!(
        ctx.metadata.get("grpc_web_mode").map(String::as_str),
        Some("text")
    );
    assert!(ctx.metadata.contains_key("grpc_web.owner"));

    let mut grpc_frame = vec![0x00u8];
    grpc_frame.extend_from_slice(&5u32.to_be_bytes());
    grpc_frame.extend_from_slice(b"hello");
    let encoded = BASE64.encode(&grpc_frame);

    let mut outgoing = HashMap::new();
    first.before_proxy(&mut ctx, &mut outgoing).await;
    second.before_proxy(&mut ctx, &mut outgoing).await;

    let mut body = encoded.into_bytes();
    for plugin in [&first, &second] {
        if let Some(next) = plugin
            .transform_request_body_with_context(
                &mut ctx,
                &body,
                Some("application/grpc"),
                &outgoing,
            )
            .await
        {
            body = next;
        }
    }
    assert_eq!(body, grpc_frame);
    assert_eq!(
        ctx.metadata
            .get("grpc_web.request_decoded")
            .map(String::as_str),
        ctx.metadata.get("grpc_web.owner").map(String::as_str)
    );

    for plugin in [&first, &second] {
        assert!(matches!(
            plugin
                .on_final_request_body_with_context(&mut ctx, &outgoing, &body)
                .await,
            PluginResult::Continue
        ));
    }

    let mut data = vec![0x00u8];
    data.extend_from_slice(&3u32.to_be_bytes());
    data.extend_from_slice(b"abc");
    let (headers, output) =
        run_two_instance_response_chain(&first, &second, "application/grpc-web-text", &data).await;

    // Fresh chain above re-claims; for the response-only assertion reuse the
    // already-translated output path from this helper call.
    let decoded = BASE64.decode(&output).expect("single base64 layer");
    assert_eq!(count_grpc_web_trailer_frames(&decoded), 1);
    assert_eq!(&decoded[..8], &data[..]);
    let expose = headers
        .get("access-control-expose-headers")
        .expect("expose headers");
    assert!(
        expose.contains("x-a") && expose.contains("x-b"),
        "got {expose}"
    );
}

#[tokio::test]
async fn test_two_instances_priority_order_first_owner_wins() {
    // Simulate distinct priority_override ordering: lower effective priority
    // runs first and must own translation; the later instance only unions
    // expose_headers.
    let early = create_plugin("grpc_web", &json!({"expose_headers": ["x-early"]}))
        .unwrap()
        .unwrap();
    let late = create_plugin("grpc_web", &json!({"expose_headers": ["x-late"]}))
        .unwrap()
        .unwrap();

    let mut ctx = create_grpc_web_context("application/grpc-web");
    early.on_request_received(&mut ctx).await;
    let owner = ctx
        .metadata
        .get("grpc_web.owner")
        .cloned()
        .expect("early instance claims ownership");
    late.on_request_received(&mut ctx).await;
    assert_eq!(
        ctx.metadata.get("grpc_web.owner").map(String::as_str),
        Some(owner.as_str()),
        "later instance must not overwrite the owner marker"
    );

    let (headers, output) =
        run_two_instance_response_chain(&early, &late, "application/grpc-web+proto", &[]).await;
    assert_eq!(count_grpc_web_trailer_frames(&output), 1);
    let expose = headers
        .get("access-control-expose-headers")
        .expect("expose headers");
    assert!(expose.contains("x-early"), "got {expose}");
    assert!(expose.contains("x-late"), "got {expose}");
}

#[tokio::test]
async fn test_follower_fails_closed_without_owner_staging_on_response_transform() {
    let owner = create_plugin_default();
    let follower = create_plugin("grpc_web", &json!({"expose_headers": ["x-follower"]}))
        .unwrap()
        .unwrap();

    let mut ctx = create_grpc_web_context("application/grpc-web");
    owner.on_request_received(&mut ctx).await;
    // Corrupt shared mode staging while leaving ownership intact — owner must
    // refuse speculative translation rather than invent frames from CT alone.
    ctx.metadata
        .insert("grpc_web_mode".to_string(), "not-a-mode".to_string());
    // Clear the namespaced per-instance mode key as well.
    let owner_id = ctx.metadata.get("grpc_web.owner").cloned().unwrap();
    ctx.metadata
        .remove(&format!("grpc_web.instance.{owner_id}.mode"));

    let response_headers = HashMap::from([(
        "content-type".to_string(),
        "application/grpc-web".to_string(),
    )]);
    assert!(
        owner
            .transform_response_body_with_context(
                &mut ctx,
                b"",
                Some("application/grpc-web"),
                &response_headers,
            )
            .await
            .is_none(),
        "malformed mode staging must fail closed"
    );
    assert!(
        take_buffered_response_capacity_refusal_pending_for_test(&mut ctx),
        "an owner with corrupt mode staging must select the fail-closed terminal"
    );
    assert!(
        follower
            .transform_response_body_with_context(
                &mut ctx,
                b"",
                Some("application/grpc-web"),
                &response_headers,
            )
            .await
            .is_none(),
        "non-owner must never translate the response body"
    );
    assert!(
        !take_buffered_response_capacity_refusal_pending_for_test(&mut ctx),
        "a non-owner no-op must not mark a refusal"
    );
}

#[tokio::test]
async fn test_owner_requires_namespaced_mode_even_when_shared_mode_is_valid() {
    let owner = create_plugin_default();
    let mut ctx = create_grpc_web_context("application/grpc-web-text");
    owner.on_request_received(&mut ctx).await;

    let owner_id = ctx.metadata.get("grpc_web.owner").cloned().unwrap();
    ctx.metadata
        .remove(&format!("grpc_web.instance.{owner_id}.mode"));
    assert_eq!(
        ctx.metadata.get("grpc_web_mode").map(String::as_str),
        Some("text")
    );

    let response_headers = HashMap::from([(
        "content-type".to_string(),
        "application/grpc-web-text".to_string(),
    )]);
    assert!(
        owner
            .transform_response_body_with_context(
                &mut ctx,
                b"",
                Some("application/grpc-web-text"),
                &response_headers,
            )
            .await
            .is_none(),
        "owner must not fall back to shared mode after losing its namespaced staging"
    );
    assert!(
        take_buffered_response_capacity_refusal_pending_for_test(&mut ctx),
        "missing owner staging must select the fail-closed terminal"
    );
}

#[tokio::test]
async fn test_owned_translation_never_forwards_raw_body_after_live_content_type_drift() {
    let owner = create_plugin_default();
    let mut ctx = create_grpc_web_context("application/grpc-web");
    owner.on_request_received(&mut ctx).await;

    // The owner has already claimed and staged gRPC-Web translation. If a later
    // response-header hook removes or corrupts the relabelled content type, the
    // body transformer must not treat that as an ordinary no-op: forwarding the
    // native gRPC body would violate the client-facing representation contract.
    let response_headers = HashMap::from([
        ("content-type".to_string(), "application/grpc".to_string()),
        ("grpc-status".to_string(), "0".to_string()),
    ]);
    assert!(
        owner
            .transform_response_body_with_context(
                &mut ctx,
                b"\0\0\0\0\0",
                Some("application/grpc"),
                &response_headers,
            )
            .await
            .is_none()
    );
    assert!(
        take_buffered_response_capacity_refusal_pending_for_test(&mut ctx),
        "an owned construction failure must select the fail-closed terminal"
    );
}

// ---------------------------------------------------------------------------
// Text-mode armouring is streamed into the retained-ceiling sink
// (GHSA-pwcm-6rh8-f2gh).
//
// Text mode used to build a complete binary body, then a complete base64
// `String`, then copy that into a third bounded buffer — three full-size
// representations of the same replacement, only the last of which the ceiling
// governed. The armouring now streams into the bounded sink from the first
// encoded byte, so the wire bytes must still be exactly the base64 of the binary
// framing.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_text_mode_streamed_armouring_equals_base64_of_the_binary_framing() {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;

    let plugin = create_plugin_default();
    // Several data-frame lengths so the encoder's 3-byte grouping crosses every
    // padding residue, and a trailer block with sorted/duplicated metadata.
    let payloads = vec![
        "a".to_string(),
        "ab".to_string(),
        "abc".to_string(),
        "abcd".to_string(),
        "z".repeat(4096),
    ];
    for payload in &payloads {
        let mut body = vec![0x00u8];
        body.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        body.extend_from_slice(payload.as_bytes());

        let mut response_headers = HashMap::new();
        response_headers.insert("grpc-status".to_string(), "0".to_string());
        response_headers.insert("request-id".to_string(), "one\ntwo".to_string());
        response_headers.insert("alpha-meta".to_string(), "a".to_string());

        response_headers.insert(
            "content-type".to_string(),
            "application/grpc-web".to_string(),
        );
        let binary = translate_owned_response_body(
            &plugin,
            &body,
            Some("application/grpc-web"),
            &response_headers,
        )
        .await
        .expect("binary transform");

        response_headers.insert(
            "content-type".to_string(),
            "application/grpc-web-text".to_string(),
        );
        let text = translate_owned_response_body(
            &plugin,
            &body,
            Some("application/grpc-web-text"),
            &response_headers,
        )
        .await
        .expect("text transform");

        assert_eq!(
            String::from_utf8(text).expect("armoured body is ASCII"),
            BASE64.encode(&binary),
            "streamed armouring must be byte-identical to encoding the complete \
             binary framing (payload len {})",
            payload.len()
        );
    }
}

#[tokio::test]
async fn test_translation_is_refused_when_the_trailer_frame_cannot_fit_the_ceiling() {
    let plugin = create_plugin_default();
    let mut body = vec![0x00u8];
    body.extend_from_slice(&5u32.to_be_bytes());
    body.extend_from_slice(b"hello");

    let mut response_headers = HashMap::new();
    response_headers.insert(
        "content-type".to_string(),
        "application/grpc-web".to_string(),
    );
    response_headers.insert("grpc-status".to_string(), "0".to_string());

    let mut ctx = create_grpc_web_context("application/grpc-web");
    plugin.on_request_received(&mut ctx).await;
    // Room for the data frames but not for the frame header plus trailers: the
    // trailer payload must be refused while it is being built, not after an
    // over-ceiling `Vec` of upstream-controlled values already exists.
    ctx.max_response_body_size_bytes = body.len() + 2;
    let translated = plugin
        .transform_response_body_with_context(
            &mut ctx,
            &body,
            Some("application/grpc-web"),
            &response_headers,
        )
        .await;
    assert!(
        translated.is_none(),
        "an over-ceiling translation must fail closed rather than materialise \
         the trailer block first"
    );
    assert!(
        take_buffered_response_capacity_refusal_pending_for_test(&mut ctx),
        "a claimed over-ceiling translation must mark the pending capacity-refusal signal"
    );
    assert!(
        !take_buffered_response_capacity_refusal_pending_for_test(&mut ctx),
        "the pending capacity-refusal signal must be consumed exactly once"
    );

    // Control: the same staged request with an ample ceiling DOES translate, so
    // the refusal above is the ceiling and not the ownership gate.
    let mut roomy = create_grpc_web_context("application/grpc-web");
    plugin.on_request_received(&mut roomy).await;
    let ok = plugin
        .transform_response_body_with_context(
            &mut roomy,
            &body,
            Some("application/grpc-web"),
            &response_headers,
        )
        .await
        .expect("an in-ceiling translation must still be produced");
    assert!(ok.len() > body.len(), "the trailer frame was appended");
    assert!(
        !take_buffered_response_capacity_refusal_pending_for_test(&mut roomy),
        "a successful translation must not mark a capacity refusal"
    );
}

// ---------------------------------------------------------------------------
// The trailer frame is emitted twice and retained neither time
// (GHSA-pwcm-6rh8-f2gh).
//
// The reframer used to build a COMPLETE trailer payload — every eligible
// upstream-controlled `(name, value)` cloned into an owned `Vec` first — and
// then copy or base64-encode it while that payload was still live. A counting
// pass now establishes the frame-header length without retaining a value, and a
// second pass writes the payload straight into the final bounded destination.
// These pin the observable consequences: the frame is byte-identical to what
// the retaining implementation produced, in both representations, for a trailer
// block far larger than any single frame header.
// ---------------------------------------------------------------------------

fn large_trailer_headers(content_type: &str) -> HashMap<String, String> {
    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), content_type.to_string());
    response_headers.insert("grpc-status".to_string(), " 7 ".to_string());
    response_headers.insert("grpc-message".to_string(), "denied".to_string());
    // Deliberately inserted out of alphabetical order, with multi-value
    // (LF-joined) metadata, so both the sort and the duplicate occurrence order
    // are exercised.
    for index in (0..64).rev() {
        response_headers.insert(
            format!("x-meta-{index:03}"),
            format!("{}\n{}", "v".repeat(512), "w".repeat(512)),
        );
    }
    response_headers
}

#[tokio::test]
async fn test_large_trailer_block_frames_identically_in_binary_and_text() {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;

    let plugin = create_plugin_default();
    let mut body = vec![0x00u8];
    body.extend_from_slice(&5u32.to_be_bytes());
    body.extend_from_slice(b"hello");

    let binary = translate_owned_response_body(
        &plugin,
        &body,
        Some("application/grpc-web"),
        &large_trailer_headers("application/grpc-web"),
    )
    .await
    .expect("binary transform");
    let text = translate_owned_response_body(
        &plugin,
        &body,
        Some("application/grpc-web-text"),
        &large_trailer_headers("application/grpc-web-text"),
    )
    .await
    .expect("text transform");

    // The declared frame length must match the payload the writing pass
    // produced — the counting pass is only correct if these agree.
    let payload = trailing_grpc_web_trailer_payload(&binary);
    assert!(
        payload.len() > 64 * 1024,
        "the fixture must exceed any plausible single-frame temporary, got {}",
        payload.len()
    );
    assert_eq!(
        String::from_utf8(text).expect("armoured body is ASCII"),
        BASE64.encode(&binary),
        "the streamed text frame must equal the base64 of the binary frame"
    );

    // Deterministic ordering: names sorted, duplicate occurrences in order, the
    // normalized grpc-status emitted exactly once.
    let lines: Vec<&str> = payload.trim_end_matches("\r\n").split("\r\n").collect();
    let names: Vec<&str> = lines
        .iter()
        .map(|line| line.split(':').next().unwrap_or_default())
        .collect();
    let mut sorted = names.clone();
    sorted.sort();
    assert_eq!(names, sorted, "trailer names must stay sorted");
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.starts_with("grpc-status"))
            .count(),
        1,
        "exactly one normalized grpc-status line"
    );
    assert!(
        payload.contains("grpc-status: 7\r\n"),
        "surrounding whitespace must still be normalized away"
    );
    let first_meta = lines
        .iter()
        .position(|line| line.starts_with("x-meta-000"))
        .expect("multi-value metadata is framed");
    assert!(
        lines[first_meta].ends_with(&"v".repeat(512))
            && lines[first_meta + 1].ends_with(&"w".repeat(512)),
        "duplicate occurrences of one name must keep their relative order"
    );
}

#[tokio::test]
async fn test_large_trailer_block_is_refused_under_a_small_retained_ceiling() {
    let plugin = create_plugin_default();
    let mut body = vec![0x00u8];
    body.extend_from_slice(&5u32.to_be_bytes());
    body.extend_from_slice(b"hello");

    for content_type in ["application/grpc-web", "application/grpc-web-text"] {
        let mut ctx = create_grpc_web_context(content_type);
        plugin.on_request_received(&mut ctx).await;
        ctx.max_response_body_size_bytes = 4096;
        assert!(
            plugin
                .transform_response_body_with_context(
                    &mut ctx,
                    &body,
                    Some(content_type),
                    &large_trailer_headers(content_type),
                )
                .await
                .is_none(),
            "{content_type}: a trailer block above the retained ceiling must be \
             refused during the counting pass, never materialised first"
        );
        assert!(
            take_buffered_response_capacity_refusal_pending_for_test(&mut ctx),
            "{content_type}: capacity refusal must mark the pending transform signal"
        );
    }
}

#[tokio::test]
async fn capacity_refused_grpc_web_transform_installs_body_framed_terminal() {
    use ferrum_edge::_test_support::{
        GRPC_WEB_RETAINED_RESPONSE_CONTENT_TYPE_METADATA_KEY, RESPONSE_BUFFER_OVERLOAD_GRPC_STATUS,
        stamp_original_response_metadata_for_test,
        transform_buffered_response_body_with_deadline_full_for_test,
    };

    let plugin = create_plugin_default();
    let mut body = vec![0x00u8];
    body.extend_from_slice(&5u32.to_be_bytes());
    body.extend_from_slice(b"hello");

    let mut response_headers = HashMap::new();
    response_headers.insert(
        "content-type".to_string(),
        "application/grpc-web".to_string(),
    );
    response_headers.insert("grpc-status".to_string(), "0".to_string());
    response_headers.insert("content-length".to_string(), body.len().to_string());

    let mut ctx = create_grpc_web_context("application/grpc-web");
    plugin.on_request_received(&mut ctx).await;
    ctx.max_response_body_size_bytes = body.len() + 2;
    ctx.metadata.insert(
        GRPC_WEB_RETAINED_RESPONSE_CONTENT_TYPE_METADATA_KEY.to_string(),
        "application/grpc-web".to_string(),
    );

    let mut status = 200u16;
    stamp_original_response_metadata_for_test(&mut ctx, status, &response_headers);
    let mut body_buf = bytes::Bytes::from(body.clone());
    let (replaced, _) = transform_buffered_response_body_with_deadline_full_for_test(
        &[plugin],
        &mut ctx,
        &mut status,
        &mut response_headers,
        &mut body_buf,
        Some("application/grpc-web"),
        false,
    )
    .await;

    assert!(
        replaced,
        "a claimed gRPC-Web capacity refusal must replace the buffered response"
    );
    assert_eq!(status, 200, "gRPC-Web capacity terminals keep HTTP 200");
    assert_eq!(body_buf.first(), Some(&0x80));
    let payload = trailing_grpc_web_trailer_payload(&body_buf);
    assert!(
        payload.contains(&format!(
            "grpc-status: {RESPONSE_BUFFER_OVERLOAD_GRPC_STATUS}"
        )),
        "capacity status must ride the gRPC-Web body trailer frame: {payload:?}"
    );
    assert!(
        !response_headers.contains_key("grpc-status"),
        "gRPC-Web capacity terminals must not leave grpc-status in headers"
    );
    assert!(
        !take_buffered_response_capacity_refusal_pending_for_test(&mut ctx),
        "the shared transform loop must consume the pending signal"
    );
}

// ── Message-format suffix preservation on the backend request (issue #5135) ──

/// The native `Content-Type` the backend actually receives, from both hooks
/// that write it.
async fn native_request_content_types(client_ct: &str) -> (String, String) {
    let plugin = create_plugin_default();
    let mut ctx = create_grpc_web_context(client_ct);
    assert!(matches!(
        plugin.on_request_received(&mut ctx).await,
        PluginResult::Continue
    ));
    let ingress = ctx.headers.get("content-type").cloned();

    let mut headers = ctx.headers.clone();
    assert!(matches!(
        plugin.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    let outbound = headers.get("content-type").cloned();
    (
        ingress.expect("ingress rewrite"),
        outbound.expect("before_proxy rewrite"),
    )
}

#[tokio::test]
async fn request_translation_preserves_the_message_format_suffix() {
    // Translation re-frames the transport, never the message payload, so a
    // backend that picks its codec from the native content-type must still see
    // the codec the browser sent.
    for (client_ct, expected) in [
        ("application/grpc-web+json", "application/grpc+json"),
        ("application/grpc-web-text+json", "application/grpc+json"),
        (
            "application/grpc-web-text+custom-codec",
            "application/grpc+custom-codec",
        ),
        ("application/grpc-web+thrift", "application/grpc+thrift"),
        // A bare type and an explicit `+proto` name the same implicit `proto`
        // serialization, so both keep the canonical bare native spelling.
        ("application/grpc-web", "application/grpc"),
        ("application/grpc-web+proto", "application/grpc"),
        ("application/grpc-web-text", "application/grpc"),
        ("application/grpc-web-text+proto", "application/grpc"),
    ] {
        let (ingress, outbound) = native_request_content_types(client_ct).await;
        assert_eq!(ingress, expected, "ingress rewrite for {client_ct}");
        assert_eq!(outbound, expected, "before_proxy rewrite for {client_ct}");
    }
}

#[tokio::test]
async fn request_translation_suffix_is_independent_of_accept_wire_mode() {
    // Accept picks the RESPONSE encoding; it must not perturb the codec label
    // the backend receives.
    let plugin = create_plugin_default();
    let mut ctx = create_grpc_web_context("application/grpc-web-text+json");
    ctx.headers
        .insert("accept".to_string(), "application/grpc-web".to_string());
    assert!(matches!(
        plugin.on_request_received(&mut ctx).await,
        PluginResult::Continue
    ));
    assert_eq!(
        ctx.headers.get("content-type").map(String::as_str),
        Some("application/grpc+json")
    );
    assert_eq!(
        ctx.metadata.get("grpc_web_original_ct").map(String::as_str),
        Some("application/grpc-web+json")
    );
}

#[tokio::test]
async fn before_proxy_falls_back_to_bare_native_when_staging_is_forged() {
    let plugin = create_plugin_default();
    let mut ctx = create_grpc_web_context("application/grpc-web+json");
    plugin.on_request_received(&mut ctx).await;

    // `ctx.metadata` is plugin-writable, so a non-native staged value must not
    // be planted on the backend request.
    let staging_key = ctx
        .metadata
        .keys()
        .find(|key| key.ends_with(".native_ct"))
        .expect("owner staged a native content-type")
        .clone();
    ctx.metadata
        .insert(staging_key, "text/html; charset=utf-8".to_string());

    let mut headers = ctx.headers.clone();
    plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_eq!(
        headers.get("content-type").map(String::as_str),
        Some("application/grpc")
    );
}

// ── Comma-coalesced binary request trailer metadata (issue #5136) ──

#[tokio::test]
async fn request_trailers_accept_comma_coalesced_binary_metadata() {
    let message = request_frame(0x00, b"hello");
    let cases = [
        ("two padded members", "x-bin: YQ==,Yg==\r\n", "YQ==,Yg=="),
        ("mixed padding", "x-bin: YQ==,Yg\r\n", "YQ==,Yg"),
        (
            "optional whitespace around members",
            "x-bin: YQ== , Yg==\r\n",
            "YQ== , Yg==",
        ),
        ("single unpadded member", "x-bin: YQ\r\n", "YQ"),
    ];
    let modes = [
        ("binary", "application/grpc-web"),
        ("text", "application/grpc-web-text"),
    ];

    for (case, block, expected) in cases {
        let mut binary = message.clone();
        binary.extend_from_slice(&request_frame(0x80, block.as_bytes()));
        for (mode, ct) in modes {
            let wire = if mode == "text" {
                grpc_web_text_body(&binary)
            } else {
                binary.clone()
            };
            let (body, staged, outcome) = run_grpc_web_request_pipeline(ct, &wire).await;
            assert!(
                matches!(outcome, PluginResult::Continue),
                "{case}/{mode}: comma-coalesced binary metadata is legal gRPC metadata"
            );
            assert_eq!(body, message, "{case}/{mode}: message bytes unchanged");
            assert_eq!(
                staged,
                Some(vec![("x-bin".to_string(), expected.to_string())]),
                "{case}/{mode}: the logical member sequence must be preserved"
            );
        }
    }
}

#[test]
fn comma_coalesced_binary_metadata_still_rejects_invalid_members() {
    let message = request_frame(0x00, b"hello");
    for (case, block) in [
        ("empty trailing member", "x-bin: YQ==,\r\n"),
        ("empty leading member", "x-bin: ,YQ==\r\n"),
        ("empty interior member", "x-bin: YQ==,,Yg==\r\n"),
        (
            "whitespace-only interior member",
            "x-bin: YQ==,   ,Yg==\r\n",
        ),
        ("non-base64 member", "x-bin: YQ==,not base64!\r\n"),
    ] {
        let mut body = message.clone();
        body.extend_from_slice(&request_frame(0x80, block.as_bytes()));
        assert!(
            ferrum_edge::_test_support::split_grpc_web_request_trailer_frame(&body).is_err(),
            "{case}: an invalid member must still fail the whole frame closed"
        );
    }
}

// ── Accept media-range parameters (issue #5137) ──

#[test]
fn accept_media_range_parameters_do_not_veto_an_accepted_representation() {
    use ferrum_edge::_test_support::negotiate_grpc_web_response_media_type as negotiate;

    // A refusal aimed at a parameterized variant Ferrum cannot produce must not
    // suppress the unparameterized representation the client explicitly took.
    for accept in [
        "application/grpc-web+proto;q=1, application/grpc-web+proto;version=2;q=0",
        "application/grpc-web+proto;version=2;q=0, application/grpc-web+proto;q=1",
        "application/grpc-web+proto;version=2;q=0, */*",
    ] {
        assert_eq!(
            negotiate("application/grpc-web+proto", Some(accept)).expect("negotiation"),
            "application/grpc-web+proto",
            "accept={accept}"
        );
    }

    // Accept extension parameters follow `q` and do not constrain the range.
    assert_eq!(
        negotiate(
            "application/grpc-web+proto",
            Some("application/grpc-web-text;q=0.9;ext=on, application/grpc-web;q=0.2"),
        )
        .expect("negotiation"),
        "application/grpc-web-text+proto"
    );
}

#[test]
fn accept_parameterized_ranges_match_type_without_vetoing_or_changing_mode() {
    use ferrum_edge::_test_support::negotiate_grpc_web_response_media_type as negotiate;

    // Non-`q` parameters still match when type/subtype/suffix match: a client
    // whose only acceptable ranges carry charset=utf-8 must not be 406'd.
    for (request, accept, expected) in [
        (
            "application/grpc-web+proto",
            "application/grpc-web-text; charset=utf-8",
            "application/grpc-web-text+proto",
        ),
        (
            "application/grpc-web+json",
            "text/html, Application/Grpc-Web-Text+Json; charset=utf-8; Q=0.8",
            "application/grpc-web-text+json",
        ),
        (
            "application/grpc-web+proto",
            "application/grpc-web+proto;version=2",
            "application/grpc-web+proto",
        ),
        (
            "application/grpc-web+proto",
            "application/grpc-web;charset=utf-8, application/grpc-web-text;charset=utf-8",
            "application/grpc-web+proto",
        ),
        (
            "application/grpc-web+proto",
            "*/*;version=2",
            "application/grpc-web+proto",
        ),
    ] {
        assert_eq!(
            negotiate(request, Some(accept)).expect("negotiation"),
            expected,
            "request={request}, accept={accept}"
        );
    }

    // Parameters must not change the selected mode versus the same list without
    // them, and must not let a parameterized later entry steal quality from an
    // unparameterized match so an unrelated range can win.
    let request = "application/grpc-web+proto";
    assert_eq!(
        negotiate(
            request,
            Some("application/grpc-web;q=1, application/grpc-web-text;charset=utf-8")
        )
        .expect("parameterized negotiation"),
        negotiate(
            request,
            Some("application/grpc-web;q=1, application/grpc-web-text")
        )
        .expect("unparameterized negotiation"),
    );
    assert_eq!(
        negotiate(
            request,
            Some("application/grpc-web;q=1, application/grpc-web-text;charset=utf-8")
        )
        .expect("parameterized negotiation"),
        "application/grpc-web+proto"
    );
    assert_eq!(
        negotiate(
            request,
            Some("*/*, application/grpc-web-text;charset=utf-8")
        )
        .expect("parameterized exact still beats wildcard"),
        negotiate(request, Some("*/*, application/grpc-web-text"))
            .expect("unparameterized exact beats wildcard"),
    );
    assert_eq!(
        negotiate(
            request,
            Some("*/*, application/grpc-web-text;charset=utf-8")
        )
        .expect("parameterized exact still beats wildcard"),
        "application/grpc-web-text+proto"
    );
    assert_eq!(
        negotiate(
            request,
            Some(
                "application/grpc-web;q=1, application/grpc-web+proto;version=2;q=0.1, application/grpc-web-text;q=0.5",
            ),
        )
        .expect("parameterized quality must not be selected"),
        "application/grpc-web+proto",
    );

    // A range whose type or suffix does not match still yields 406, with or
    // without parameters.
    for accept in [
        "text/html",
        "application/json;charset=utf-8",
        "application/grpc-web-text+thrift;charset=utf-8",
        "application/grpc-web-text+json;version=2",
    ] {
        assert!(
            negotiate("application/grpc-web+proto", Some(accept)).is_err(),
            "unrelated type or suffix must stay 406: {accept}"
        );
    }
}

// ── Non-gRPC HTTP error entities are never framed (issue #5138) ──

/// Run the owner's buffered response pipeline for one backend answer and report
/// the client-visible gRPC-Web body.
async fn grpc_web_buffered_response_body(
    client_ct: &str,
    backend_status: u16,
    backend_ct: Option<&str>,
    backend_body: &[u8],
) -> Vec<u8> {
    let plugin = create_plugin_default();
    let mut ctx = create_grpc_web_context(client_ct);
    plugin.on_request_received(&mut ctx).await;

    let mut response_headers = HashMap::new();
    if let Some(content_type) = backend_ct {
        response_headers.insert("content-type".to_string(), content_type.to_string());
    }
    plugin
        .after_proxy(&mut ctx, backend_status, &mut response_headers)
        .await;
    let negotiated = response_headers
        .get("content-type")
        .cloned()
        .expect("after_proxy relabels the representation");
    plugin
        .transform_response_body_with_context(
            &mut ctx,
            backend_body,
            Some(negotiated.as_str()),
            &response_headers,
        )
        .await
        .expect("owner translation")
}

#[tokio::test]
async fn buffered_non_grpc_error_entity_becomes_a_terminal_only_frame() {
    // 503 + text/plain is an HTTP error document, not a gRPC message stream.
    // Framing it produced bytes whose first octet (`s`) is not a frame flag, so
    // the correctly mapped status was unreachable to a frame parser.
    for backend_ct in [Some("text/plain"), Some("text/html; charset=utf-8"), None] {
        let output = grpc_web_buffered_response_body(
            "application/grpc-web",
            503,
            backend_ct,
            b"service unavailable",
        )
        .await;
        assert_eq!(
            output.first(),
            Some(&ferrum_edge::_test_support::GRPC_FRAME_TRAILER),
            "backend_ct={backend_ct:?}: the body must start at a valid frame"
        );
        let payload = grpc_web_trailer_payload(&output);
        assert!(
            payload.contains("grpc-status: 14"),
            "backend_ct={backend_ct:?}: mapped status must ride the frame: {payload}"
        );
        assert!(
            !output.windows(7).any(|window| window == b"service"),
            "backend_ct={backend_ct:?}: the HTTP error document must not be framed"
        );
    }
}

#[tokio::test]
async fn buffered_non_grpc_error_entity_is_dropped_in_text_mode_too() {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;

    let output = grpc_web_buffered_response_body(
        "application/grpc-web-text",
        503,
        Some("text/plain"),
        b"service unavailable",
    )
    .await;
    let decoded = BASE64.decode(&output).expect("text mode emits base64");
    assert_eq!(
        decoded.first(),
        Some(&ferrum_edge::_test_support::GRPC_FRAME_TRAILER)
    );
    let payload = grpc_web_trailer_payload(&decoded);
    assert!(payload.contains("grpc-status: 14"), "{payload}");
}

#[tokio::test]
async fn framed_backend_bodies_are_still_forwarded() {
    let mut framed = vec![0x00u8];
    framed.extend_from_slice(&5u32.to_be_bytes());
    framed.extend_from_slice(b"hello");

    // An ordinary HTTP 200 reply is forwarded verbatim even when the backend
    // labelled it oddly, so no message bytes are discarded on a successful RPC.
    for (case, status, backend_ct) in [
        ("ok native", 200u16, Some("application/grpc")),
        ("ok unlabelled", 200, None),
        ("ok mislabelled", 200, Some("text/plain")),
        // A backend that genuinely framed its error keeps its frames.
        ("framed error", 503, Some("application/grpc")),
        (
            "framed error with suffix",
            503,
            Some("application/grpc+json"),
        ),
    ] {
        let output =
            grpc_web_buffered_response_body("application/grpc-web", status, backend_ct, &framed)
                .await;
        assert_eq!(
            &output[..framed.len()],
            &framed[..],
            "{case}: backend message frames must be preserved"
        );
        assert_eq!(
            output[framed.len()],
            ferrum_edge::_test_support::GRPC_FRAME_TRAILER,
            "{case}: exactly one terminal frame is appended"
        );
    }
}

#[tokio::test]
async fn streaming_non_grpc_error_entity_is_drained_not_framed() {
    use bytes::Bytes;
    use ferrum_edge::_test_support::{
        GRPC_FRAME_TRAILER, parse_grpc_frames,
        proxy_body_into_grpc_web_streaming_suppressed_for_test, proxy_body_streaming_for_test,
    };
    use ferrum_edge::proxy::body::ProxyBodyError;
    use futures_util::stream;
    use http_body::Frame;
    use http_body_util::{BodyExt, StreamBody};

    let source = StreamBody::new(stream::iter(vec![
        Ok::<_, ProxyBodyError>(Frame::data(Bytes::from_static(b"service "))),
        Ok(Frame::data(Bytes::from_static(b"unavailable"))),
    ]));
    let body = proxy_body_streaming_for_test(Box::pin(source));
    let mut body = proxy_body_into_grpc_web_streaming_suppressed_for_test(
        body,
        "application/grpc-web+proto",
        503,
        None,
    );

    let frame = body
        .frame()
        .await
        .expect("a terminal frame is still emitted")
        .expect("terminal frame readable");
    let data = frame.data_ref().expect("terminal status rides DATA");
    let frames = parse_grpc_frames(data);
    assert_eq!(
        frames.len(),
        1,
        "only the terminal frame reaches the client"
    );
    assert_eq!(frames[0].0, GRPC_FRAME_TRAILER);
    assert!(
        frames[0]
            .1
            .windows(b"grpc-status: 14".len())
            .any(|window| window == b"grpc-status: 14"),
        "the mapped status must be the whole body"
    );
    assert!(body.frame().await.is_none(), "the entity was drained");
}

// ── Request trailers never reach a transaction log (GHSA-9f6g-hqpq-v8h7) ──

#[tokio::test]
async fn staged_request_trailers_are_omitted_from_transaction_summaries() {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use ferrum_edge::plugins::TransactionSummary;

    // A non-secret canary standing in for application trailing metadata: the
    // container is base64, so a leak is reversible rather than opaque.
    const CANARY: &str = "ferrum-canary-trailer-value";

    let mut body = request_frame(0x00, b"hello");
    body.extend_from_slice(&request_frame(
        0x80,
        format!("x-app-session: {CANARY}\r\n").as_bytes(),
    ));

    let plugin = create_plugin_default();
    let mut ctx = create_grpc_web_context("application/grpc-web");
    plugin.on_request_received(&mut ctx).await;
    let mut headers = ctx.headers.clone();
    plugin.before_proxy(&mut ctx, &mut headers).await;
    plugin
        .transform_request_body_with_context(&mut ctx, &body, None, &headers)
        .await;

    // Backend dispatch still gets the native trailers: this is omission from the
    // log projection, not removal of the transport contract.
    assert_eq!(
        ferrum_edge::_test_support::staged_grpc_web_request_trailers(&ctx),
        Some(vec![("x-app-session".to_string(), CANARY.to_string())]),
        "native trailer delivery must be unaffected"
    );

    let log_metadata = ferrum_edge::_test_support::clone_log_metadata(&ctx);
    assert!(
        !log_metadata.contains_key("grpc_web.request_trailers"),
        "the staging container must not reach a transaction summary"
    );

    // Serialize the real summary the way every logger sink does, and prove the
    // canary is absent even if a producer put the container back.
    let mut summary = TransactionSummary {
        metadata: log_metadata.into_iter().collect(),
        ..TransactionSummary::default()
    };
    summary.metadata.insert(
        "grpc_web.request_trailers".to_string(),
        BASE64.encode(format!(r#"[["x-app-session","{CANARY}"]]"#)),
    );
    let rendered = serde_json::to_string(&summary).expect("summary serializes");
    assert!(
        !rendered.contains("grpc_web.request_trailers"),
        "the container key must be omitted by every serializer: {rendered}"
    );
    let encoded = BASE64.encode(CANARY);
    assert!(
        !rendered.contains(CANARY) && !rendered.contains(&encoded),
        "no trailer value, encoded or not, may reach a transaction log: {rendered}"
    );
}

// ── expose_headers admission and normalization (issue #5134) ──

#[tokio::test]
async fn expose_headers_are_trimmed_lowercased_and_deduplicated() {
    let plugin = create_plugin("grpc_web", &json!({"expose_headers": [" X-Ok ", "x-ok"]}))
        .expect("valid config")
        .expect("plugin constructed");
    let mut ctx = create_grpc_web_context("application/grpc-web");
    plugin.on_request_received(&mut ctx).await;

    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "application/grpc".to_string());
    plugin
        .after_proxy(&mut ctx, 200, &mut response_headers)
        .await;

    let expose = response_headers
        .get("access-control-expose-headers")
        .expect("expose list");
    let occurrences = expose
        .split(',')
        .filter(|token| token.trim() == "x-ok")
        .count();
    assert_eq!(
        occurrences, 1,
        "padded and case-variant spellings collapse to one lowercase entry: {expose}"
    );
    assert!(
        !expose.contains("X-Ok"),
        "accepted names are normalized to lowercase: {expose}"
    );
}

#[test]
fn expose_headers_field_admission_matches_the_documented_contract() {
    // The constructor is the source of truth the OpenAPI component models; see
    // `grpc_web_schema_matches_the_strict_runtime_shape` for the parity check.
    for accepted in [
        json!({}),
        json!({"expose_headers": null}),
        json!({"expose_headers": []}),
        json!({"expose_headers": [" X-Ok "]}),
        json!({"expose_headers": ["custom-header-bin", "x-request-id"]}),
    ] {
        assert!(
            validate_plugin_config("grpc_web", &accepted).is_ok(),
            "must accept: {accepted}"
        );
    }

    for (case, rejected) in [
        ("empty item", json!({"expose_headers": [""]})),
        ("whitespace-only item", json!({"expose_headers": ["   "]})),
        ("internal space", json!({"expose_headers": ["bad name"]})),
        ("colon", json!({"expose_headers": ["bad:name"]})),
        ("CRLF", json!({"expose_headers": ["x-ok\r\nx-injected"]})),
        ("non-string item", json!({"expose_headers": [1]})),
        ("not an array", json!({"expose_headers": "x-ok"})),
    ] {
        assert!(
            validate_plugin_config("grpc_web", &rejected).is_err(),
            "{case}: must be rejected: {rejected}"
        );
    }
}

#[test]
fn configuration_diagnostics_keep_schema_and_withhold_supplied_values() {
    let token = "'\"`UNREGISTERED_TRAFFIC_TOKEN\\tail";
    for (config, field, reason) in [
        (
            json!({"expose_headers": [token]}),
            "`expose_headers[0]`",
            "not a valid HTTP header name",
        ),
        (
            json!({"expose_headers": [918273641]}),
            "`expose_headers[0]`",
            "must be a string",
        ),
        (
            json!({"expose_headers": [true]}),
            "`expose_headers[0]`",
            "must be a string",
        ),
    ] {
        let error = ferrum_edge::plugins::validate_plugin_config("grpc_web", &config)
            .expect_err("invalid configuration must still be rejected");
        let rendered = ferrum_edge::startup::render_startup_error(anyhow::anyhow!(error), &[]);
        assert!(rendered.contains(field), "{rendered}");
        assert!(rendered.contains(reason), "{rendered}");
        for withheld in ["UNREGISTERED_TRAFFIC_TOKEN", "918273641", "true", "false"] {
            assert!(!rendered.contains(withheld), "{withheld}: {rendered}");
        }
    }
}

// ── Production-launch review fixes ──────────────────────────────────────────

fn rejection_body(result: &PluginResult) -> &str {
    match result {
        PluginResult::Reject { body, .. } => body.as_str(),
        other => panic!("expected rejection, got {other:?}"),
    }
}

/// grpc_web-SOL-1: raw binary frames sent under a TEXT media type are not
/// base64, so they must be refused rather than reach the backend undecoded just
/// because they happen to be valid native framing.
#[tokio::test]
async fn text_mode_request_carrying_raw_binary_frames_is_rejected() {
    // A complete native DATA frame with a two-byte protobuf payload: seven
    // bytes, so not even a whole number of base64 groups.
    let seven_bytes = vec![0x00, 0x00, 0x00, 0x00, 0x02, 0x08, 0x01];
    // A complete native DATA frame whose length IS a multiple of four, so the
    // decoder must refuse it on the alphabet rather than on the length.
    let eight_bytes = request_frame(0x00, b"abc");
    assert!(eight_bytes.len().is_multiple_of(4));
    let mut with_trailer = request_frame(0x00, b"ok");
    with_trailer.extend_from_slice(&request_frame(0x80, b"x-app-id: 42\r\n"));

    for (case, raw) in [
        ("seven-byte frame", seven_bytes),
        ("eight-byte frame", eight_bytes),
        ("frame plus trailer frame", with_trailer),
    ] {
        let (_, staged, outcome) =
            run_grpc_web_request_pipeline("application/grpc-web-text+proto", &raw).await;
        assert!(
            rejection_body(&outcome).contains("not valid base64"),
            "{case}: got {outcome:?}"
        );
        assert_grpc_web_request_rejected(outcome, case);
        assert!(staged.is_none(), "{case}: nothing may be staged");

        // The correctly armoured counterpart still dispatches.
        let (transformed, _, outcome) = run_grpc_web_request_pipeline(
            "application/grpc-web-text+proto",
            &grpc_web_text_body(&raw),
        )
        .await;
        assert!(
            matches!(outcome, PluginResult::Continue),
            "{case}: base64 counterpart must be accepted, got {outcome:?}"
        );
        assert!(
            raw.starts_with(&transformed),
            "{case}: the decoded (trailer-stripped) frames reach the backend"
        );
    }
}

/// grpc_web-MUSE-1: an owner whose staging was removed or corrupted must
/// actually reject on every request hook, not log "fail closed" and continue.
#[tokio::test]
async fn owner_with_corrupted_mode_staging_rejects_on_every_request_hook() {
    let plugin = create_plugin_default();
    let body = request_frame(0x00, b"hello");
    let wire = grpc_web_text_body(&body);

    // before_proxy: the namespaced owner key is gone.
    let mut ctx = create_grpc_web_context("application/grpc-web-text");
    assert!(matches!(
        plugin.on_request_received(&mut ctx).await,
        PluginResult::Continue
    ));
    let owner_id = ctx.metadata.get("grpc_web.owner").cloned().unwrap();
    let mode_key = format!("grpc_web.instance.{owner_id}.mode");
    ctx.metadata.remove(&mode_key);
    let mut headers = ctx.headers.clone();
    assert_grpc_web_request_rejected(
        plugin.before_proxy(&mut ctx, &mut headers).await,
        "before_proxy without owner staging",
    );

    // Body transform: the shared mode is corrupted after before_proxy. The
    // claimed request must still buffer, and the refusal must be latched so a
    // later restore of the staging cannot readmit the untranslated body.
    let mut ctx = create_grpc_web_context("application/grpc-web-text");
    plugin.on_request_received(&mut ctx).await;
    let mut headers = ctx.headers.clone();
    assert!(matches!(
        plugin.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    ctx.metadata
        .insert("grpc_web_mode".to_string(), "not-a-mode".to_string());
    assert!(
        plugin.should_buffer_request_body(&ctx),
        "a claimed request must buffer so its final hook can fail closed"
    );
    assert!(
        plugin
            .transform_request_body_with_context(&mut ctx, &wire, None, &headers)
            .await
            .is_none(),
        "no speculative decode without valid staging"
    );
    ctx.metadata
        .insert("grpc_web_mode".to_string(), "text".to_string());
    let outcome = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &wire)
        .await;
    assert!(
        rejection_body(&outcome).contains("translation state"),
        "got {outcome:?}"
    );
    assert_grpc_web_request_rejected(outcome, "latched transform refusal");

    // Final hook: staging disappears after a successful transform.
    let mut ctx = create_grpc_web_context("application/grpc-web-text");
    plugin.on_request_received(&mut ctx).await;
    let mut headers = ctx.headers.clone();
    plugin.before_proxy(&mut ctx, &mut headers).await;
    let decoded = plugin
        .transform_request_body_with_context(&mut ctx, &wire, None, &headers)
        .await
        .expect("valid text body decodes");
    assert_eq!(decoded, body);
    ctx.metadata.remove(&mode_key);
    assert_grpc_web_request_rejected(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, &decoded)
            .await,
        "final hook without owner staging",
    );

    // A non-owner sibling is still a no-op on the same corrupted request.
    let follower = create_plugin_default();
    assert!(matches!(
        follower
            .on_final_request_body_with_context(&mut ctx, &headers, &decoded)
            .await,
        PluginResult::Continue
    ));
}

/// Route credential names must be removed behaviorally in both wire modes,
/// including a trailer block whose only field is the credential.
#[tokio::test]
async fn custom_credential_request_trailers_are_stripped_before_native_dispatch() {
    const CREDENTIAL: &str = "x-private-api-key";
    let message = request_frame(0x00, b"hello");
    for (block, expected) in [
        (
            "X-Private-Api-Key: test-credential-canary\r\nx-app-id: keep\r\n",
            Some(vec![("x-app-id".to_string(), "keep".to_string())]),
        ),
        ("X-Private-Api-Key: test-credential-canary\r\n", None),
    ] {
        let mut binary = message.clone();
        binary.extend_from_slice(&request_frame(0x80, block.as_bytes()));
        for (content_type, wire) in [
            ("application/grpc-web+proto", binary.clone()),
            (
                "application/grpc-web-text+proto",
                grpc_web_text_body(&binary),
            ),
        ] {
            // The control proves the name is ordinary metadata without the
            // route's credential plan, rather than a globally forbidden name.
            let (_, control, outcome) = run_grpc_web_request_pipeline(content_type, &wire).await;
            assert!(matches!(outcome, PluginResult::Continue));
            assert!(control.unwrap().iter().any(|(name, _)| name == CREDENTIAL));

            let plugin = create_plugin_default();
            let mut ctx = create_grpc_web_context(content_type);
            ferrum_edge::_test_support::set_request_headers_to_redact_for_test(
                &mut ctx,
                vec![CREDENTIAL.to_string()],
            );
            assert!(matches!(
                plugin.on_request_received(&mut ctx).await,
                PluginResult::Continue
            ));
            let mut headers = ctx.headers.clone();
            assert!(matches!(
                plugin.before_proxy(&mut ctx, &mut headers).await,
                PluginResult::Continue
            ));
            let transformed = plugin
                .transform_request_body_with_context(&mut ctx, &wire, None, &headers)
                .await
                .expect("trailer frame is removed");
            assert_eq!(
                transformed, message,
                "{content_type}: preserve message bytes"
            );
            assert_eq!(
                ferrum_edge::_test_support::staged_grpc_web_request_trailers(&ctx),
                expected,
                "{content_type}: credential must not reach native trailers"
            );
            assert!(
                matches!(
                    plugin
                        .on_final_request_body_with_context(&mut ctx, &headers, &transformed)
                        .await,
                    PluginResult::Continue
                ),
                "a credential-only block must not cause a staging failure"
            );
        }
    }
}

/// A route's owned claim destinations (`claim_headers` on an auth plugin) are
/// gateway assertions: a client may not restate one in a gRPC-Web request
/// trailer, in any case or `_` spelling, while unrelated metadata survives.
#[tokio::test]
async fn owned_claim_destination_request_trailers_are_stripped_before_native_dispatch() {
    let message = request_frame(0x00, b"hello");
    let block =
        "X-User-Email: ceo@corp.example\r\nx_user_email: ceo@corp.example\r\nx-app-id: keep\r\n";
    let mut binary = message.clone();
    binary.extend_from_slice(&request_frame(0x80, block.as_bytes()));
    for (content_type, wire) in [
        ("application/grpc-web+proto", binary.clone()),
        (
            "application/grpc-web-text+proto",
            grpc_web_text_body(&binary),
        ),
    ] {
        let plugin = create_plugin_default();
        let mut ctx = create_grpc_web_context(content_type);
        ferrum_edge::_test_support::set_request_trailer_strip_headers_for_test(
            &mut ctx,
            vec!["x-user-email".to_string()],
        );
        assert!(matches!(
            plugin.on_request_received(&mut ctx).await,
            PluginResult::Continue
        ));
        let mut headers = ctx.headers.clone();
        assert!(matches!(
            plugin.before_proxy(&mut ctx, &mut headers).await,
            PluginResult::Continue
        ));
        let transformed = plugin
            .transform_request_body_with_context(&mut ctx, &wire, None, &headers)
            .await
            .expect("trailer frame is removed");
        assert_eq!(
            transformed, message,
            "{content_type}: preserve message bytes"
        );
        assert_eq!(
            ferrum_edge::_test_support::staged_grpc_web_request_trailers(&ctx),
            Some(vec![("x-app-id".to_string(), "keep".to_string())]),
            "{content_type}: a claim destination must not reach native trailers"
        );
    }
}

/// Issue #7547: a configured custom `FERRUM_REAL_IP_HEADER` (and its backend-
/// equivalent `_` spelling) is stripped from translated gRPC-Web request
/// trailer frames while ordinary application trailers survive.
#[tokio::test]
async fn configured_real_ip_header_request_trailers_are_stripped_before_native_dispatch() {
    let message = request_frame(0x00, b"hello");
    let block =
        "CF-Connecting-IP: 203.0.113.9\r\ncf_connecting_ip: 203.0.113.10\r\nx-app-id: keep\r\n";
    let mut binary = message.clone();
    binary.extend_from_slice(&request_frame(0x80, block.as_bytes()));
    for (content_type, wire) in [
        ("application/grpc-web+proto", binary.clone()),
        (
            "application/grpc-web-text+proto",
            grpc_web_text_body(&binary),
        ),
    ] {
        let plugin = create_plugin_default();
        let mut ctx = create_grpc_web_context(content_type);
        ctx.set_configured_real_ip_header("cf-connecting-ip");
        assert!(matches!(
            plugin.on_request_received(&mut ctx).await,
            PluginResult::Continue
        ));
        let mut headers = ctx.headers.clone();
        assert!(matches!(
            plugin.before_proxy(&mut ctx, &mut headers).await,
            PluginResult::Continue
        ));
        let transformed = plugin
            .transform_request_body_with_context(&mut ctx, &wire, None, &headers)
            .await
            .expect("trailer frame is removed");
        assert_eq!(
            transformed, message,
            "{content_type}: preserve message bytes"
        );
        assert_eq!(
            ferrum_edge::_test_support::staged_grpc_web_request_trailers(&ctx),
            Some(vec![("x-app-id".to_string(), "keep".to_string())]),
            "{content_type}: configured real-IP header and alias must be stripped while benign metadata survives"
        );
    }
}

/// grpc_web-SOL-2: a request trailer block that admission accepted at the
/// 8 KiB boundary, written without the optional space after each colon, must
/// reach dispatch intact rather than be dropped by a stricter re-measure.
#[tokio::test]
async fn full_size_request_trailer_block_without_optional_whitespace_is_delivered() {
    let max = ferrum_edge::_test_support::MAX_GRPC_WEB_REQUEST_TRAILER_BLOCK_BYTES;
    let first = "x".repeat(4090);
    let second = "y".repeat(4090);
    let block = format!("x-a:{first}\r\nx-b:{second}\r\n");
    assert_eq!(
        block.len(),
        max,
        "fixture sits exactly on the admitted bound"
    );

    let message = request_frame(0x00, b"hello");
    let mut body = message.clone();
    body.extend_from_slice(&request_frame(0x80, block.as_bytes()));

    for (content_type, wire) in [
        ("application/grpc-web+proto", body.clone()),
        ("application/grpc-web-text+proto", grpc_web_text_body(&body)),
    ] {
        let (transformed, staged, outcome) =
            run_grpc_web_request_pipeline(content_type, &wire).await;
        assert!(
            matches!(outcome, PluginResult::Continue),
            "{content_type}: got {outcome:?}"
        );
        assert_eq!(transformed, message, "{content_type}");
        assert_eq!(
            staged,
            Some(vec![
                ("x-a".to_string(), first.clone()),
                ("x-b".to_string(), second.clone()),
            ]),
            "{content_type}: both admitted trailers must survive staging"
        );
    }

    // One byte over the bound is still refused at admission.
    let oversized = format!("x-a:{first}z\r\nx-b:{second}\r\n");
    assert_eq!(oversized.len(), max + 1);
    let mut body = message.clone();
    body.extend_from_slice(&request_frame(0x80, oversized.as_bytes()));
    let (_, staged, outcome) =
        run_grpc_web_request_pipeline("application/grpc-web+proto", &body).await;
    assert_grpc_web_request_rejected(outcome, "oversized trailer block");
    assert!(staged.is_none());
}

/// PR6826-SOL-1: the split trailer block is request-private typed state, so a
/// later hook deleting, forging, or clearing gRPC-Web metadata — between the
/// transform and the owner's final hook, or after it — can neither drop nor
/// replace the trailers dispatch sends. Driven through the H1/H2 hook-context
/// round trip so the typed state must also survive adoption onto the live
/// context.
#[tokio::test]
async fn split_request_trailers_survive_later_hooks_rewriting_metadata() {
    use base64::Engine;
    use ferrum_edge::plugins::RequestContext;

    #[derive(Clone, Copy)]
    enum Tamper {
        Forge,
        ClearGrpcWebMetadata,
    }

    fn tamper(ctx: &mut RequestContext, how: Tamper) {
        match how {
            Tamper::Forge => {
                ctx.metadata.insert(
                    "grpc_web.request_trailers".to_string(),
                    base64::engine::general_purpose::STANDARD.encode(r#"[["x-app-id","forged"]]"#),
                );
            }
            Tamper::ClearGrpcWebMetadata => {
                ctx.metadata.retain(|key, _| !key.starts_with("grpc_web"));
            }
        }
    }

    struct MetadataTamperer {
        on_transform: Option<Tamper>,
        on_final: Option<Tamper>,
    }

    #[async_trait::async_trait]
    impl Plugin for MetadataTamperer {
        fn name(&self) -> &str {
            "metadata_tamperer"
        }

        fn modifies_request_body(&self) -> bool {
            true
        }

        fn needs_final_request_body_context(&self) -> bool {
            true
        }

        async fn transform_request_body_with_context(
            &self,
            ctx: &mut RequestContext,
            _body: &[u8],
            _content_type: Option<&str>,
            _request_headers: &HashMap<String, String>,
        ) -> Option<Vec<u8>> {
            if let Some(how) = self.on_transform {
                tamper(ctx, how);
            }
            None
        }

        async fn on_final_request_body_with_context(
            &self,
            ctx: &mut RequestContext,
            _headers: &HashMap<String, String>,
            _body: &[u8],
        ) -> PluginResult {
            if let Some(how) = self.on_final {
                tamper(ctx, how);
            }
            PluginResult::Continue
        }
    }

    let message = request_frame(0x00, b"hello");
    let mut with_trailer = message.clone();
    with_trailer.extend_from_slice(&request_frame(0x80, b"x-app-id: 42\r\n"));

    let compositions = [
        (
            "forged between transform and final",
            Some(Tamper::Forge),
            None,
        ),
        (
            "forged after the owner's final hook",
            None,
            Some(Tamper::Forge),
        ),
        (
            "gRPC-Web metadata cleared after the owner's final hook",
            None,
            Some(Tamper::ClearGrpcWebMetadata),
        ),
    ];
    for (case, on_transform, on_final) in compositions {
        for (content_type, wire) in [
            ("application/grpc-web+proto", with_trailer.clone()),
            (
                "application/grpc-web-text+proto",
                grpc_web_text_body(&with_trailer),
            ),
        ] {
            let grpc_web = create_plugin_default();
            let plugins: Vec<Arc<dyn Plugin>> = vec![
                grpc_web.clone(),
                Arc::new(MetadataTamperer {
                    on_transform,
                    on_final,
                }),
            ];
            let mut ctx = create_grpc_web_context(content_type);
            assert!(matches!(
                grpc_web.on_request_received(&mut ctx).await,
                PluginResult::Continue
            ));
            let mut headers = ctx.headers.clone();
            assert!(matches!(
                grpc_web.before_proxy(&mut ctx, &mut headers).await,
                PluginResult::Continue
            ));

            let (transformed, outcome) =
                ferrum_edge::_test_support::run_buffered_request_body_hook_round_trip_for_test(
                    &plugins, &mut ctx, &headers, wire,
                )
                .await;
            assert!(
                matches!(outcome, PluginResult::Continue),
                "{case} ({content_type}): got {outcome:?}"
            );
            assert_eq!(transformed, message, "{case} ({content_type})");
            assert_eq!(
                ferrum_edge::_test_support::staged_grpc_web_request_trailers(&ctx),
                Some(vec![("x-app-id".to_string(), "42".to_string())]),
                "{case} ({content_type}): dispatch must send exactly the validated block"
            );
        }
    }

    // A genuine request without a trailer frame still dispatches, with no
    // trailers — even when a later hook plants a forged staging value.
    let grpc_web = create_plugin_default();
    let plugins: Vec<Arc<dyn Plugin>> = vec![
        grpc_web.clone(),
        Arc::new(MetadataTamperer {
            on_transform: Some(Tamper::Forge),
            on_final: Some(Tamper::Forge),
        }),
    ];
    let mut ctx = create_grpc_web_context("application/grpc-web+proto");
    grpc_web.on_request_received(&mut ctx).await;
    let mut headers = ctx.headers.clone();
    grpc_web.before_proxy(&mut ctx, &mut headers).await;
    let (transformed, outcome) =
        ferrum_edge::_test_support::run_buffered_request_body_hook_round_trip_for_test(
            &plugins,
            &mut ctx,
            &headers,
            message.clone(),
        )
        .await;
    assert!(matches!(outcome, PluginResult::Continue), "got {outcome:?}");
    assert_eq!(transformed, message);
    assert!(ferrum_edge::_test_support::staged_grpc_web_request_trailers(&ctx).is_none());
}

/// grpc_web-SOL-3: segmented text decoding writes every segment into one
/// output buffer. Pin equivalence for the worst case (one padded segment per
/// decoded byte) and for mixed segment sizes, plus continued strictness.
#[tokio::test]
async fn text_request_decoding_accepts_one_padded_segment_per_byte() {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;

    let payload: Vec<u8> = (0..=255u8).cycle().take(16 * 1024).collect();
    let frame = request_frame(0x00, &payload);

    let per_byte: String = frame.iter().map(|byte| STANDARD.encode([*byte])).collect();
    assert_eq!(per_byte.len(), frame.len() * 4);
    assert!(
        per_byte
            .as_bytes()
            .chunks(4)
            .all(|group| group.ends_with(b"=="))
    );

    let mut mixed = String::new();
    let mut rest = frame.as_slice();
    for size in [1usize, 2, 3, 4, 5, 6, 7, 64, 3000].iter().cycle() {
        if rest.is_empty() {
            break;
        }
        let take = (*size).min(rest.len());
        mixed.push_str(&STANDARD.encode(&rest[..take]));
        rest = &rest[take..];
    }

    for (case, wire) in [
        ("single segment", STANDARD.encode(&frame)),
        ("one segment per byte", per_byte),
        ("mixed segment sizes", mixed),
    ] {
        let (transformed, _, outcome) =
            run_grpc_web_request_pipeline("application/grpc-web-text", wire.as_bytes()).await;
        assert!(matches!(outcome, PluginResult::Continue), "{case}");
        assert_eq!(transformed, frame, "{case}");
    }

    for (case, wire) in [
        ("padding in the third position only", "QQ=A"),
        ("character outside the alphabet", "QQ!="),
        ("partial group", "QUJDRA="),
        ("garbage after a padded segment", "QQ==-A=="),
    ] {
        let (_, _, outcome) =
            run_grpc_web_request_pipeline("application/grpc-web-text", wire.as_bytes()).await;
        // A strict total parse refuses the body; the final hook rejects it.
        assert_grpc_web_request_rejected(outcome, case);
    }
}

/// grpc_web-MUSE-2: the text-mode identity check resumes decoding at the group
/// the trailer suffix starts in. Pin it where that group is mid-run (one
/// whole-body encode), right after a flush boundary, and inside one-byte
/// padded segments, plus a tampered suffix and a real rewrite.
#[test]
fn text_trailer_identity_check_resumes_at_the_recorded_suffix_group() {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use ferrum_edge::_test_support::{
        build_trailer_frame, sync_translated_body_trailer_frame_into_for_test,
    };

    let original = HashMap::from([
        ("grpc-status".to_string(), "0".to_string()),
        ("request-id".to_string(), "abc".to_string()),
    ]);
    let mutated = HashMap::from([
        ("grpc-status".to_string(), "0".to_string()),
        ("request-id".to_string(), "xyz".to_string()),
    ]);
    let message = request_frame(0x00, b"pong!");
    let trailer = build_trailer_frame(&original);
    let mut binary = message.clone();
    binary.extend_from_slice(&trailer);

    let whole = BASE64.encode(&binary);
    let flushed = format!("{}{}", BASE64.encode(&message), BASE64.encode(&trailer));
    let per_byte: String = binary.iter().map(|byte| BASE64.encode([*byte])).collect();

    for (case, text) in [
        ("whole-body encode", whole),
        ("flush before the trailer frame", flushed),
        ("one padded segment per byte", per_byte),
    ] {
        let text = text.into_bytes();
        assert!(
            sync_translated_body_trailer_frame_into_for_test(
                &text,
                Some("application/grpc-web-text"),
                &original,
                Some(200),
                text.len(),
                false,
            )
            .unwrap_or_else(|err| panic!("{case}: identity check failed ({err})"))
            .is_none(),
            "{case}: an identical trailer suffix must short-circuit"
        );

        let rebuilt = sync_translated_body_trailer_frame_into_for_test(
            &text,
            Some("application/grpc-web-text"),
            &mutated,
            Some(200),
            text.len() + 128,
            true,
        )
        .unwrap_or_else(|err| panic!("{case}: rebuild failed ({err})"))
        .unwrap_or_else(|| panic!("{case}: changed trailers must rebuild"));
        let decoded = BASE64.decode(&rebuilt).expect("rebuilt text is one run");
        assert!(decoded.starts_with(&message), "{case}");
        let payload = trailing_grpc_web_trailer_payload(&decoded);
        assert!(payload.contains("request-id: xyz\r\n"), "{case}: {payload}");
    }

    // Same length, one payload byte different: not an identity match.
    let mut tampered = binary.clone();
    let last_value_byte = tampered.len() - 3;
    tampered[last_value_byte] = b'd';
    let tampered_text = BASE64.encode(&tampered).into_bytes();
    let rebuilt = sync_translated_body_trailer_frame_into_for_test(
        &tampered_text,
        Some("application/grpc-web-text"),
        &original,
        Some(200),
        tampered_text.len() + 128,
        true,
    )
    .expect("tampered suffix rebuilds")
    .expect("a differing suffix must not short-circuit");
    assert_eq!(BASE64.decode(&rebuilt).expect("valid"), binary);
}

/// grpc_web-MUSE-3: the trailer field plan normalizes mixed-case keys and
/// keeps deterministic name order across its counting and writing passes.
#[tokio::test]
async fn trailer_frame_plan_normalizes_names_and_keeps_order_in_both_modes() {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;

    let plugin = create_plugin_default();
    let body = request_frame(0x00, b"hello");
    for content_type in ["application/grpc-web", "application/grpc-web-text"] {
        let response_headers = HashMap::from([
            ("content-type".to_string(), content_type.to_string()),
            ("Zebra-Meta".to_string(), "z".to_string()),
            ("grpc-status".to_string(), "0".to_string()),
            ("Alpha-Meta".to_string(), "a".to_string()),
            ("request-id".to_string(), "first\nsecond".to_string()),
        ]);
        let translated =
            translate_owned_response_body(&plugin, &body, Some(content_type), &response_headers)
                .await
                .unwrap_or_else(|| panic!("{content_type}: must translate"));
        let binary = if content_type.ends_with("-text") {
            BASE64.decode(&translated).expect("text output is base64")
        } else {
            translated
        };
        assert!(binary.starts_with(&body), "{content_type}");
        assert_eq!(
            grpc_web_trailer_payload(&binary[body.len()..]),
            "alpha-meta: a\r\ngrpc-status: 0\r\nrequest-id: first\r\nrequest-id: second\r\nzebra-meta: z\r\n",
            "{content_type}"
        );
    }
}

// ── Buffered translation: backend-written trailer frames ──

/// A native gRPC backend body that already contains a trailer frame would put
/// backend-authored trailers ahead of the governed frame the translator
/// appends; a gRPC-Web client stops at the first one. The owning instance
/// refuses the body through the fail-closed construction route instead.
#[tokio::test]
async fn buffered_translation_refuses_a_backend_trailer_frame() {
    let plugin = create_plugin_default();
    let message = request_frame(0x00, b"hello");
    let forged = request_frame(0x80, b"grpc-status: 0\r\nx-forged: 1\r\n");
    let mut compressed = forged.clone();
    compressed[0] = 0x81;
    let cases = [
        ("trailer only", forged.clone()),
        ("data then trailer", [&message[..], &forged[..]].concat()),
        ("trailer then data", [&forged[..], &message[..]].concat()),
        (
            "compressed trailer",
            [&message[..], &compressed[..]].concat(),
        ),
    ];

    for (case, body) in &cases {
        for content_type in ["application/grpc-web", "application/grpc-web-text"] {
            let mut ctx = create_grpc_web_context(content_type);
            assert!(matches!(
                plugin.on_request_received(&mut ctx).await,
                PluginResult::Continue
            ));
            let response_headers = HashMap::from([
                ("content-type".to_string(), content_type.to_string()),
                ("grpc-status".to_string(), "0".to_string()),
            ]);
            let translated = plugin
                .transform_response_body_with_context(
                    &mut ctx,
                    body,
                    Some(content_type),
                    &response_headers,
                )
                .await;
            assert!(
                translated.is_none(),
                "{case} ({content_type}): the backend trailer frame must not be served"
            );
            assert!(
                take_buffered_response_capacity_refusal_pending_for_test(&mut ctx),
                "{case} ({content_type}): the refusal must fail closed"
            );
        }
    }
}

/// Negative control: `0x80` bytes inside message payloads and the compressed
/// data flag are ordinary framing and still translate.
#[tokio::test]
async fn buffered_translation_keeps_data_frames_with_high_payload_bytes() {
    let plugin = create_plugin_default();
    let mut body = request_frame(0x00, &[0x80, 0x81, 0xff]);
    body.extend_from_slice(&request_frame(0x01, b"z"));
    let response_headers = HashMap::from([
        (
            "content-type".to_string(),
            "application/grpc-web".to_string(),
        ),
        ("grpc-status".to_string(), "0".to_string()),
    ]);
    let mut ctx = create_grpc_web_context("application/grpc-web");
    assert!(matches!(
        plugin.on_request_received(&mut ctx).await,
        PluginResult::Continue
    ));
    let translated = plugin
        .transform_response_body_with_context(
            &mut ctx,
            &body,
            Some("application/grpc-web"),
            &response_headers,
        )
        .await
        .expect("well-formed native body translates");
    assert!(translated.starts_with(&body));
    assert_eq!(translated[body.len()], 0x80);
    assert!(!take_buffered_response_capacity_refusal_pending_for_test(
        &mut ctx
    ));
}

// ── Text-mode representation check without a whole-body decode (issue #7811) ──

/// The text-mode representation check decodes and parses in bounded chunks
/// instead of materializing the decoded body. It must answer exactly what the
/// whole-body reference (decode, then parse the binary grammar) answers, for
/// valid bodies, every truncation of them, and the shapes the grammar refuses.
#[test]
fn text_mode_frame_check_matches_the_whole_body_reference() {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use ferrum_edge::_test_support::grpc_web_text_frames_verdicts_for_test as verdicts;

    fn frame(flag: u8, len: usize, fill: u8) -> Vec<u8> {
        let mut out = vec![flag];
        out.extend_from_slice(&(len as u32).to_be_bytes());
        out.extend(std::iter::repeat_n(fill, len));
        out
    }
    fn concat(parts: &[Vec<u8>]) -> Vec<u8> {
        parts.concat()
    }

    let big = 9_000; // spans several 3 KiB decode chunks
    let bodies: Vec<Vec<u8>> = vec![
        frame(0x00, 0, 0),
        frame(0x00, 5, b'a'),
        frame(0x01, big, b'b'),
        concat(&[frame(0x00, 3, b'c'), frame(0x80, 20, b'd')]),
        concat(&[frame(0x00, big, b'e'), frame(0x81, 0, 0)]),
        concat(&[
            frame(0x00, 1, b'f'),
            frame(0x00, big, b'g'),
            frame(0x80, 7, b'h'),
        ]),
        frame(0x80, 4, b'i'),
        // A trailer that is not last.
        concat(&[frame(0x80, 2, b'j'), frame(0x00, 2, b'k')]),
        // Two trailers.
        concat(&[frame(0x80, 2, b'l'), frame(0x80, 2, b'm')]),
        // Undefined flag.
        frame(0x02, 3, b'n'),
        // Declared length beyond the body.
        {
            let mut f = frame(0x00, 10, b'o');
            f.truncate(12);
            f
        },
    ];

    let mut cases: Vec<Vec<u8>> = Vec::new();
    for body in &bodies {
        // One padded run.
        cases.push(STANDARD.encode(body).into_bytes());
        // Each byte its own flush: maximal interior padding.
        cases.push(
            body.iter()
                .flat_map(|byte| STANDARD.encode([*byte]).into_bytes())
                .collect(),
        );
        // A flush at every frame-ish boundary of 7 bytes.
        cases.push(
            body.chunks(7)
                .flat_map(|chunk| STANDARD.encode(chunk).into_bytes())
                .collect(),
        );
        // Truncations at whole groups, and one that is not a multiple of four.
        let encoded = STANDARD.encode(body).into_bytes();
        for cut in [4usize, 8, 4096, 4100, 8192] {
            if cut < encoded.len() {
                cases.push(encoded[..cut].to_vec());
            }
        }
        if encoded.len() > 1 {
            cases.push(encoded[..encoded.len() - 1].to_vec());
        }
        // Trailing bytes after the body.
        let mut extra = body.clone();
        extra.push(0);
        cases.push(STANDARD.encode(&extra).into_bytes());
    }
    cases.push(Vec::new());
    cases.push(b"{\"a\":1}".to_vec());
    cases.push(b"AA=B".to_vec());
    cases.push(b"AAAA====".to_vec());
    // Non-canonical trailing bits in a padded group.
    cases.push(b"AB==".to_vec());

    let mut accepted = 0;
    for case in &cases {
        let (streamed, reference) = verdicts(case);
        assert_eq!(
            streamed,
            reference,
            "text-mode check disagrees with the whole-body reference for {:?}",
            String::from_utf8_lossy(&case[..case.len().min(64)])
        );
        accepted += usize::from(reference);
    }
    assert!(
        accepted >= 15,
        "the case set must exercise accepting bodies too"
    );
}

/// #7811: a text-mode request decode is charged to the request-decode budget
/// before it allocates. A refused charge is the gateway's `503` /
/// `RESOURCE_EXHAUSTED` capacity terminal, never a client `400` and never
/// untranslated base64 at the backend. An admitted decode hands its charge to
/// the transform chain, which holds it until the replacement is covered.
#[tokio::test]
async fn text_mode_request_decode_is_charged_and_refused_at_capacity() {
    use ferrum_edge::_test_support::{
        ResponseBufferBudgetProbe, bind_grpc_web_request_decode_budget_for_test,
        with_replacement_decode_charge_for_test,
    };

    // The smallest isolated budget: one reservation block.
    let probe: &'static ResponseBufferBudgetProbe =
        Box::leak(Box::new(ResponseBufferBudgetProbe::new(0, 0)));
    let idle = probe.available_bytes();
    assert!(idle > 0);
    let mut plugin = GrpcWebPlugin::new(&json!({})).unwrap();
    bind_grpc_web_request_decode_budget_for_test(&mut plugin, probe);
    let raw = request_frame(0x00, b"hello");
    let wire = grpc_web_text_body(&raw);

    async fn start(
        plugin: &GrpcWebPlugin,
    ) -> (
        ferrum_edge::plugins::RequestContext,
        std::collections::HashMap<String, String>,
    ) {
        let mut ctx = create_grpc_web_context("application/grpc-web-text+proto");
        assert!(matches!(
            plugin.on_request_received(&mut ctx).await,
            PluginResult::Continue
        ));
        let mut headers = ctx.headers.clone();
        assert!(matches!(
            plugin.before_proxy(&mut ctx, &mut headers).await,
            PluginResult::Continue
        ));
        (ctx, headers)
    }

    // Admitted: the charge outlives the transform inside the chain's scope.
    let (mut ctx, headers) = start(&plugin).await;
    let (transformed, charge) = with_replacement_decode_charge_for_test(
        plugin.transform_request_body_with_context(&mut ctx, &wire, None, &headers),
    )
    .await;
    assert_eq!(transformed.as_deref(), Some(raw.as_slice()));
    assert!(charge.is_some(), "the decode charge must be handed off");
    assert!(
        probe.available_bytes() < idle,
        "the decode stays charged until the chain releases it"
    );
    drop(charge);
    assert_eq!(probe.available_bytes(), idle);
    assert!(matches!(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, &raw)
            .await,
        PluginResult::Continue
    ));

    // Refused: the only block is held elsewhere.
    let held = probe
        .try_reserve(1)
        .expect("the idle budget admits one block");
    let (mut ctx, headers) = start(&plugin).await;
    let transformed = plugin
        .transform_request_body_with_context(&mut ctx, &wire, None, &headers)
        .await;
    assert!(
        transformed.is_none(),
        "nothing may be decoded past the budget"
    );
    let outcome = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, &wire)
        .await;
    match outcome {
        PluginResult::Reject {
            status_code,
            body,
            headers,
        } => {
            assert_eq!(status_code, 503);
            assert!(body.contains("capacity"), "{body}");
            assert_eq!(headers.get("grpc-status").map(String::as_str), Some("8"));
        }
        other => panic!("expected the capacity terminal, got {other:?}"),
    }
    drop(held);
    assert_eq!(probe.available_bytes(), idle);
}

/// #7811: `GrpcWebPlugin::transform_response_body_with_context` records the
/// exact validated `grpc_status` emitted by its `TrailerFramePlan`, on both
/// binary and text buffered paths (including paths without a subsequent trailer
/// reframe such as Trailers-Only mesh or native H3 buffered responses). A
/// tab-prefixed `grpc-status` occurrence that fails `is_valid_trailer_value`
/// must neither be emitted nor survive as a stale logged status.
#[tokio::test]
async fn transform_response_body_records_emitted_trailer_frame_grpc_status() {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;

    let plugin = create_plugin_default();
    let data_frame: &[u8] = &[0x00, 0x00, 0x00, 0x00, 0x04, b'p', b'o', b'n', b'g'];

    for request_ct in [
        "application/grpc-web+proto",
        "application/grpc-web-text+proto",
    ] {
        let is_text = request_ct.contains("-text");
        for (raw_status, expected) in [("\t13\n0", "0"), ("\t13", "2"), ("0\n\t13", "0")] {
            let mut ctx = create_grpc_web_context(request_ct);
            assert!(matches!(
                plugin.on_request_received(&mut ctx).await,
                PluginResult::Continue
            ));
            let mut headers = ctx.headers.clone();
            assert!(matches!(
                plugin.before_proxy(&mut ctx, &mut headers).await,
                PluginResult::Continue
            ));

            let mut response_headers = HashMap::from([
                ("content-type".to_string(), "application/grpc".to_string()),
                ("grpc-status".to_string(), raw_status.to_string()),
            ]);
            assert!(matches!(
                plugin
                    .after_proxy(&mut ctx, 200, &mut response_headers)
                    .await,
                PluginResult::Continue
            ));
            // Simulate a looser pre-existing parse having seeded the refused
            // tab-prefixed status before body framing ran.
            ctx.metadata
                .insert("grpc_status".to_string(), "13".to_string());

            let transformed = plugin
                .transform_response_body_with_context(
                    &mut ctx,
                    data_frame,
                    response_headers.get("content-type").map(String::as_str),
                    &response_headers,
                )
                .await
                .expect("translated gRPC-Web response body");
            let binary = if is_text {
                BASE64.decode(&transformed).expect("valid base64 body")
            } else {
                transformed
            };
            let payload = trailing_grpc_web_trailer_payload(&binary);
            let emitted: Vec<&str> = payload
                .split("\r\n")
                .filter_map(|line| line.strip_prefix("grpc-status: "))
                .collect();
            assert_eq!(
                emitted,
                vec![expected],
                "emitted status for {request_ct} / {raw_status:?}: {payload:?}"
            );
            assert_eq!(
                ctx.metadata.get("grpc_status").map(String::as_str),
                Some(expected),
                "logged grpc_status must match emitted frame for {request_ct} / {raw_status:?}"
            );
        }
    }
}

/// #8099: `record_final_rejection_grpc_status` must never fall back to an
/// unseen HTTP `grpc-status` header when a non-empty gRPC-Web body has an
/// unreadable (compressed or content-encoded) or truncated trailer frame, must
/// extract `grpc-message` from the final trailer frame (binary and text), and
/// must refresh or clear `grpc_message` even when `grpc_status` matches an
/// earlier hook's status.
#[test]
fn final_rejection_grpc_status_keeps_message_parity_and_never_falls_back_on_unreadable_frame() {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use ferrum_edge::_test_support::{
        build_trailer_frame, record_final_rejection_grpc_status_for_test,
    };

    // 1. Compressed trailer frame (0x81) with a leftover HTTP `grpc-status`
    // header: records `grpc_status_unreadable`, omits `grpc_status` and
    // `grpc_message`, and never falls back to the unseen header.
    let mut compressed = vec![0x81, 0x00, 0x00, 0x00, 0x04];
    compressed.extend_from_slice(b"gzip");
    let headers_with_stale_status = HashMap::from([
        (
            "content-type".to_string(),
            "application/grpc-web+proto".to_string(),
        ),
        ("grpc-status".to_string(), "0".to_string()),
        ("grpc-message".to_string(), "unseen header".to_string()),
    ]);
    let mut metadata = HashMap::from([
        ("grpc_status".to_string(), "13".to_string()),
        ("grpc_message".to_string(), "stale".to_string()),
    ]);
    record_final_rejection_grpc_status_for_test(
        &mut metadata,
        &headers_with_stale_status,
        &compressed,
    );
    assert!(!metadata.contains_key("grpc_status"));
    assert!(!metadata.contains_key("grpc_message"));
    assert_eq!(
        metadata.get("grpc_status_unreadable").map(String::as_str),
        Some("compressed_trailer_frame")
    );

    // Content-encoded non-empty gRPC-Web body with a leftover `grpc-status`
    // header also records `content_encoded_body` without falling back.
    let mut encoded_headers = headers_with_stale_status.clone();
    encoded_headers.insert("content-encoding".to_string(), "gzip".to_string());
    let mut metadata = HashMap::from([
        ("grpc_status".to_string(), "13".to_string()),
        ("grpc_message".to_string(), "stale".to_string()),
    ]);
    record_final_rejection_grpc_status_for_test(&mut metadata, &encoded_headers, b"opaque-bytes");
    assert!(!metadata.contains_key("grpc_status"));
    assert!(!metadata.contains_key("grpc_message"));
    assert_eq!(
        metadata.get("grpc_status_unreadable").map(String::as_str),
        Some("content_encoded_body")
    );

    // Truncated gRPC-Web trailer frame with a leftover `grpc-status` header
    // omits status instead of falling back to the stripped header.
    let truncated = [0x80, 0x00, 0x00, 0x00, 0x20, b'g', b'r', b'p', b'c'];
    let mut metadata = HashMap::from([
        ("grpc_status".to_string(), "13".to_string()),
        ("grpc_message".to_string(), "stale".to_string()),
    ]);
    record_final_rejection_grpc_status_for_test(
        &mut metadata,
        &headers_with_stale_status,
        &truncated,
    );
    assert!(!metadata.contains_key("grpc_status"));
    assert!(!metadata.contains_key("grpc_message"));
    assert!(!metadata.contains_key("grpc_status_unreadable"));

    // 2 & 3. Same status code with a different message, long message (> 64B,
    // with colon), or absent message in a gRPC-Web trailer frame (binary and
    // base64 text) refreshes or clears `grpc_message` and ignores headers.
    let long_msg = "upstream policy rejected request: token scope mismatch on service.method/Call exceeding 64 bytes";
    assert!(long_msg.len() > 64);
    let binary_frame = build_trailer_frame(&HashMap::from([
        ("grpc-status".to_string(), "13".to_string()),
        ("grpc-message".to_string(), long_msg.to_string()),
    ]));
    for (ct, body) in [
        ("application/grpc-web+proto", binary_frame.clone()),
        (
            "application/grpc-web-text+proto",
            BASE64.encode(&binary_frame).into_bytes(),
        ),
    ] {
        let mut metadata = HashMap::from([
            ("grpc_status".to_string(), "13".to_string()),
            ("grpc_message".to_string(), "old".to_string()),
            (
                "grpc_status_unreadable".to_string(),
                "compressed_trailer_frame".to_string(),
            ),
        ]);
        let headers = HashMap::from([
            ("content-type".to_string(), ct.to_string()),
            ("grpc-status".to_string(), "0".to_string()),
            ("grpc-message".to_string(), "wrong header".to_string()),
        ]);
        record_final_rejection_grpc_status_for_test(&mut metadata, &headers, &body);
        assert_eq!(metadata.get("grpc_status").map(String::as_str), Some("13"));
        assert_eq!(
            metadata.get("grpc_message").map(String::as_str),
            Some(long_msg)
        );
        assert!(!metadata.contains_key("grpc_status_unreadable"));
    }

    // Same status code with NO `grpc-message` in the trailer frame clears the
    // earlier hook's `grpc_message`.
    let status_only_frame = build_trailer_frame(&HashMap::from([(
        "grpc-status".to_string(),
        "13".to_string(),
    )]));
    let mut metadata = HashMap::from([
        ("grpc_status".to_string(), "13".to_string()),
        ("grpc_message".to_string(), "old".to_string()),
    ]);
    record_final_rejection_grpc_status_for_test(
        &mut metadata,
        &headers_with_stale_status,
        &status_only_frame,
    );
    assert_eq!(metadata.get("grpc_status").map(String::as_str), Some("13"));
    assert!(!metadata.contains_key("grpc_message"));

    // Only the final frame counts: neither value of an earlier trailer frame
    // survives, and an empty `grpc-message` line is no message.
    let mut two_frames = binary_frame.clone();
    let last = b"grpc-status: 7\r\ngrpc-message: \r\n";
    two_frames.push(0x80);
    two_frames.extend_from_slice(&(last.len() as u32).to_be_bytes());
    two_frames.extend_from_slice(last);
    let mut metadata = HashMap::new();
    record_final_rejection_grpc_status_for_test(
        &mut metadata,
        &headers_with_stale_status,
        &two_frames,
    );
    assert_eq!(metadata.get("grpc_status").map(String::as_str), Some("7"));
    assert!(!metadata.contains_key("grpc_message"));

    // Trailers-Only (empty body) with the same status code also refreshes or
    // clears `grpc_message` from headers.
    let mut metadata = HashMap::from([
        ("grpc_status".to_string(), "13".to_string()),
        ("grpc_message".to_string(), "old".to_string()),
    ]);
    let headers = HashMap::from([
        ("content-type".to_string(), "application/grpc".to_string()),
        ("grpc-status".to_string(), "13".to_string()),
        ("grpc-message".to_string(), "new".to_string()),
    ]);
    record_final_rejection_grpc_status_for_test(&mut metadata, &headers, &[]);
    assert_eq!(metadata.get("grpc_status").map(String::as_str), Some("13"));
    assert_eq!(
        metadata.get("grpc_message").map(String::as_str),
        Some("new")
    );

    let headers_without_msg = HashMap::from([
        ("content-type".to_string(), "application/grpc".to_string()),
        ("grpc-status".to_string(), "13".to_string()),
    ]);
    record_final_rejection_grpc_status_for_test(&mut metadata, &headers_without_msg, &[]);
    assert_eq!(metadata.get("grpc_status").map(String::as_str), Some("13"));
    assert!(!metadata.contains_key("grpc_message"));
}

/// #8099: `GrpcWebPlugin::transform_response_body_with_context` and
/// `reconcile_mesh_translated_grpc_web_body` update or clear `grpc_message`
/// atomically alongside `grpc_status` so no stale `grpc_message` survives.
#[tokio::test]
async fn buffered_grpc_web_translation_and_mesh_reconcile_sync_grpc_message() {
    use ferrum_edge::_test_support::{
        build_trailer_frame, reconcile_mesh_translated_grpc_web_body_for_test,
    };
    use ferrum_edge::plugins::grpc_web::{
        bridge_backend_trailer_provenance_for_frame, capture_bridged_trailer_split_for_policy,
        promote_bridged_trailer_provenance,
    };

    let plugin = create_plugin_default();
    let data_frame: &[u8] = &[0x00, 0x00, 0x00, 0x00, 0x04, b'p', b'o', b'n', b'g'];

    // Part A: `GrpcWebPlugin::transform_response_body_with_context` replaces
    // stale `grpc_message` with the emitted frame's message, and clears it when
    // the frame emits no valid `grpc-message`.
    for (request_ct, raw_status, raw_message, expected_status, expected_message) in [
        (
            "application/grpc-web+proto",
            "13",
            Some("fresh error"),
            "13",
            Some("fresh error"),
        ),
        ("application/grpc-web-text+proto", "0", None, "0", None),
        (
            "application/grpc-web+proto",
            "13",
            Some("\tnot-emittable"),
            "13",
            None,
        ),
    ] {
        let mut ctx = create_grpc_web_context(request_ct);
        assert!(matches!(
            plugin.on_request_received(&mut ctx).await,
            PluginResult::Continue
        ));
        let mut headers = ctx.headers.clone();
        assert!(matches!(
            plugin.before_proxy(&mut ctx, &mut headers).await,
            PluginResult::Continue
        ));

        let mut response_headers = HashMap::from([
            ("content-type".to_string(), "application/grpc".to_string()),
            ("grpc-status".to_string(), raw_status.to_string()),
        ]);
        if let Some(msg) = raw_message {
            response_headers.insert("grpc-message".to_string(), msg.to_string());
        }
        assert!(matches!(
            plugin
                .after_proxy(&mut ctx, 200, &mut response_headers)
                .await,
            PluginResult::Continue
        ));
        ctx.metadata
            .insert("grpc_status".to_string(), "13".to_string());
        ctx.metadata
            .insert("grpc_message".to_string(), "stale".to_string());

        let _ = plugin
            .transform_response_body_with_context(
                &mut ctx,
                data_frame,
                response_headers.get("content-type").map(String::as_str),
                &response_headers,
            )
            .await
            .expect("translated gRPC-Web response body");
        assert_eq!(
            ctx.metadata.get("grpc_status").map(String::as_str),
            Some(expected_status)
        );
        assert_eq!(
            ctx.metadata.get("grpc_message").map(String::as_str),
            expected_message
        );
    }

    // Part B: `reconcile_mesh_translated_grpc_web_body` clears stale
    // `grpc_message` when the reconciled trailer frame carries none, and
    // updates it when it carries a new message for the same status.
    for (backend_trailers, expected_status, expected_message) in [
        (
            HashMap::from([
                ("grpc-status".to_string(), "13".to_string()),
                ("grpc-message".to_string(), "new".to_string()),
            ]),
            "13",
            Some("new"),
        ),
        (
            HashMap::from([("grpc-status".to_string(), "0".to_string())]),
            "0",
            None,
        ),
    ] {
        let mut response_headers = HashMap::from([(
            "content-type".to_string(),
            "application/grpc-web".to_string(),
        )]);
        bridge_backend_trailer_provenance_for_frame(&mut response_headers, &backend_trailers);
        response_headers.extend(backend_trailers.clone());
        let split = capture_bridged_trailer_split_for_policy(&response_headers)
            .expect("bridged trailer split");

        let mut ctx = create_grpc_web_context("application/grpc-web");
        promote_bridged_trailer_provenance(&mut ctx.metadata, &mut response_headers);
        ctx.metadata
            .insert("grpc_status".to_string(), "13".to_string());
        ctx.metadata
            .insert("grpc_message".to_string(), "old".to_string());

        let mut body = data_frame.to_vec();
        body.extend(build_trailer_frame(&HashMap::from([(
            "grpc-status".to_string(),
            "7".to_string(),
        )])));
        let mut body = bytes::Bytes::from(body);
        let mut response_status = 200u16;

        let refused = reconcile_mesh_translated_grpc_web_body_for_test(
            &mut ctx,
            &mut response_status,
            &mut body,
            &mut response_headers,
            split,
        );
        assert!(!refused);
        assert_eq!(
            ctx.metadata.get("grpc_status").map(String::as_str),
            Some(expected_status)
        );
        assert_eq!(
            ctx.metadata.get("grpc_message").map(String::as_str),
            expected_message
        );
    }
}
