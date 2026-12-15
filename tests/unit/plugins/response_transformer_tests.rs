//! Tests for response_transformer plugin

use ferrum_edge::_test_support::{
    apply_synthetic_response_body_hooks_for_test,
    discard_grpc_application_trailers_after_body_rewrite_for_test,
    set_replay_request_body_empty_proven_for_test,
    set_response_presentation_policy_digest_for_test, stamp_original_response_metadata_for_test,
    transform_buffered_response_body_with_deadline_full_for_test,
};
use ferrum_edge::plugins::response_caching::ResponseCaching;
use ferrum_edge::plugins::response_transformer::ResponseTransformer;
use ferrum_edge::plugins::{Plugin, PluginResult, RequestContext};
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;

use super::plugin_utils::{capture_debug_logs_during, create_test_proxy};

/// Origin validators / integrity fields that become stale after a body rewrite.
const STALE_REPRESENTATION_HEADERS: &[&str] = &[
    "etag",
    "last-modified",
    "content-digest",
    "repr-digest",
    "digest",
    "content-md5",
];

fn make_ctx() -> RequestContext {
    RequestContext::new(
        "127.0.0.1".to_string(),
        "GET".to_string(),
        "/test".to_string(),
    )
}

fn body_update_plugin() -> ResponseTransformer {
    ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "update", "target": "body", "key": "state", "value": "public"}
        ]
    }))
    .unwrap()
}

fn insert_stale_representation_headers(headers: &mut HashMap<String, String>) {
    // Mixed-case names prove case-insensitive cleanup rather than exact-key deletes.
    headers.insert("ETag".to_string(), "\"origin-v1\"".to_string());
    headers.insert(
        "Last-Modified".to_string(),
        "Wed, 01 Jan 2025 00:00:00 GMT".to_string(),
    );
    headers.insert(
        "Content-Digest".to_string(),
        "sha-256=:stale-content:".to_string(),
    );
    headers.insert(
        "Repr-Digest".to_string(),
        "sha-256=:stale-repr:".to_string(),
    );
    headers.insert("Digest".to_string(), "sha-256=stale-legacy".to_string());
    headers.insert("Content-MD5".to_string(), "stale-md5".to_string());
}

fn assert_stale_representation_headers_absent(headers: &HashMap<String, String>) {
    for name in STALE_REPRESENTATION_HEADERS {
        assert!(
            headers.keys().all(|key| !key.eq_ignore_ascii_case(name)),
            "stale representation field {name} must be removed after a body rewrite"
        );
    }
}

fn assert_stale_representation_headers_present(headers: &HashMap<String, String>) {
    for name in STALE_REPRESENTATION_HEADERS {
        assert!(
            headers.keys().any(|key| key.eq_ignore_ascii_case(name)),
            "representation field {name} must be preserved when the body is unchanged"
        );
    }
}

#[tokio::test]
async fn test_response_transformer_creation() {
    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "add", "target": "header", "key": "X-Test", "value": "test"}
        ]
    }))
    .unwrap();
    assert_eq!(plugin.name(), "response_transformer");
}

#[tokio::test]
async fn test_response_transformer_priority_protocols_and_reject_hook() {
    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "add", "target": "header", "key": "X-Test", "value": "test"}
        ]
    }))
    .unwrap();

    assert_eq!(
        plugin.priority(),
        ferrum_edge::plugins::priority::RESPONSE_TRANSFORMER
    );
    assert!(plugin.applies_after_proxy_on_reject());
    assert!(
        plugin
            .supported_protocols()
            .contains(&ferrum_edge::plugins::ProxyProtocol::Http)
    );
    assert!(
        plugin
            .supported_protocols()
            .contains(&ferrum_edge::plugins::ProxyProtocol::Grpc)
    );
}

#[tokio::test]
async fn test_response_transformer_add_header() {
    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "add", "target": "header", "key": "X-Response-Id", "value": "abc-123"}
        ]
    }))
    .unwrap();

    let mut ctx = make_ctx();
    let mut headers: HashMap<String, String> = HashMap::new();

    let result = plugin.after_proxy(&mut ctx, 200, &mut headers).await;
    assert!(matches!(
        result,
        ferrum_edge::plugins::PluginResult::Continue
    ));
    assert_eq!(headers.get("x-response-id").unwrap(), "abc-123");
}

#[tokio::test]
async fn test_response_transformer_remove_header() {
    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "remove", "target": "header", "key": "X-Internal"}
        ]
    }))
    .unwrap();

    let mut ctx = make_ctx();
    let mut headers: HashMap<String, String> = HashMap::new();
    headers.insert("x-internal".to_string(), "sensitive-data".to_string());
    headers.insert("content-type".to_string(), "application/json".to_string());

    let result = plugin.after_proxy(&mut ctx, 200, &mut headers).await;
    assert!(matches!(
        result,
        ferrum_edge::plugins::PluginResult::Continue
    ));
    assert!(!headers.contains_key("x-internal"));
    assert!(headers.contains_key("content-type"));
}

#[tokio::test]
async fn test_response_transformer_update_header() {
    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "update", "target": "header", "key": "Server", "value": "Ferrum Edge"}
        ]
    }))
    .unwrap();

    let mut ctx = make_ctx();
    let mut headers: HashMap<String, String> = HashMap::new();
    headers.insert("server".to_string(), "nginx".to_string());

    let result = plugin.after_proxy(&mut ctx, 200, &mut headers).await;
    assert!(matches!(
        result,
        ferrum_edge::plugins::PluginResult::Continue
    ));
    assert_eq!(headers.get("server").unwrap(), "Ferrum Edge");
}

#[tokio::test]
async fn test_response_transformer_multiple_rules() {
    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "add", "target": "header", "key": "X-Gateway", "value": "ferrum"},
            {"operation": "remove", "target": "header", "key": "X-Powered-By"},
            {"operation": "update", "target": "header", "key": "Server", "value": "Ferrum"}
        ]
    }))
    .unwrap();

    let mut ctx = make_ctx();
    let mut headers: HashMap<String, String> = HashMap::new();
    headers.insert("x-powered-by".to_string(), "Express".to_string());
    headers.insert("server".to_string(), "nginx".to_string());

    let result = plugin.after_proxy(&mut ctx, 200, &mut headers).await;
    assert!(matches!(
        result,
        ferrum_edge::plugins::PluginResult::Continue
    ));
    assert_eq!(headers.get("x-gateway").unwrap(), "ferrum");
    assert!(!headers.contains_key("x-powered-by"));
    assert_eq!(headers.get("server").unwrap(), "Ferrum");
}

#[tokio::test]
async fn test_response_transformer_empty_rules() {
    let result = ResponseTransformer::new(&json!({"rules": []}));
    let err = result.err().expect("expected error for empty rules");
    assert!(err.contains("no `rules` configured"), "got: {err}");
}

#[tokio::test]
async fn test_response_transformer_no_config() {
    let result = ResponseTransformer::new(&json!({}));
    let err = result.err().expect("expected error for no config");
    assert!(err.contains("no `rules` configured"), "got: {err}");
}

#[tokio::test]
async fn test_response_transformer_rejects_non_object_config() {
    let err = ResponseTransformer::new(&json!("bad"))
        .err()
        .expect("expected error for non-object config");
    assert!(err.contains("config must be an object"), "got: {err}");
}

#[tokio::test]
async fn test_response_transformer_rejects_non_array_rules() {
    let err = ResponseTransformer::new(&json!({
        "rules": "not-an-array"
    }))
    .err()
    .expect("expected error for non-array rules");
    assert!(err.contains("`rules` must be an array"), "got: {err}");
}

#[tokio::test]
async fn test_response_transformer_rejects_non_object_rule() {
    let err = ResponseTransformer::new(&json!({
        "rules": ["bad"]
    }))
    .err()
    .expect("expected error for non-object rule");
    assert!(err.contains("rule must be an object"), "got: {err}");
}

#[tokio::test]
async fn test_response_transformer_add_without_value_rejected() {
    let err = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "add", "target": "header", "key": "X-NoValue"}
        ]
    }))
    .err()
    .expect("expected error for add without value");
    assert!(err.contains("requires a `value`"), "got: {err}");
}

#[tokio::test]
async fn test_response_transformer_unknown_operation_rejected() {
    let err = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "prepend", "target": "header", "key": "X-Test", "value": "val"}
        ]
    }))
    .err()
    .expect("expected error for unknown `operation`");
    assert!(err.contains("unknown `operation`"), "got: {err}");
}

#[tokio::test]
async fn test_response_transformer_handles_various_status_codes() {
    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "add", "target": "header", "key": "X-Processed", "value": "true"}
        ]
    }))
    .unwrap();

    for status in [200, 201, 301, 400, 404, 500, 503] {
        let mut ctx = make_ctx();
        let mut headers: HashMap<String, String> = HashMap::new();

        let result = plugin.after_proxy(&mut ctx, status, &mut headers).await;
        assert!(matches!(
            result,
            ferrum_edge::plugins::PluginResult::Continue
        ));
        assert_eq!(headers.get("x-processed").unwrap(), "true");
    }
}

#[tokio::test]
async fn test_response_transformer_rename_header() {
    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "rename", "target": "header", "key": "x-old", "new_key": "x-new"}
        ]
    }))
    .unwrap();

    let mut ctx = make_ctx();
    let mut headers: HashMap<String, String> = HashMap::new();
    headers.insert("x-old".to_string(), "the-value".to_string());

    let result = plugin.after_proxy(&mut ctx, 200, &mut headers).await;
    assert!(matches!(
        result,
        ferrum_edge::plugins::PluginResult::Continue
    ));
    assert!(!headers.contains_key("x-old"));
    assert_eq!(headers.get("x-new").unwrap(), "the-value");
}

#[tokio::test]
async fn test_response_transformer_rename_header_nonexistent() {
    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "rename", "target": "header", "key": "x-missing", "new_key": "x-new"}
        ]
    }))
    .unwrap();

    let mut ctx = make_ctx();
    let mut headers: HashMap<String, String> = HashMap::new();

    let result = plugin.after_proxy(&mut ctx, 200, &mut headers).await;
    assert!(matches!(
        result,
        ferrum_edge::plugins::PluginResult::Continue
    ));
    assert!(!headers.contains_key("x-new"));
    assert!(!headers.contains_key("x-missing"));
}

#[tokio::test]
async fn test_response_transformer_rename_without_new_key_rejected() {
    let err = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "rename", "target": "header", "key": "x-old"}
        ]
    }))
    .err()
    .expect("expected error for rename without new_key");
    assert!(err.contains("requires a `new_key`"), "got: {err}");
}

#[tokio::test]
async fn test_response_transformer_header_key_pre_lowercased() {
    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "add", "target": "header", "key": "X-UPPER", "value": "lowered"}
        ]
    }))
    .unwrap();

    let mut ctx = make_ctx();
    let mut headers: HashMap<String, String> = HashMap::new();

    let result = plugin.after_proxy(&mut ctx, 200, &mut headers).await;
    assert!(matches!(
        result,
        ferrum_edge::plugins::PluginResult::Continue
    ));
    // Key should be stored as lowercase due to pre-lowercasing at config time
    assert_eq!(headers.get("x-upper").unwrap(), "lowered");
    assert!(!headers.contains_key("X-UPPER"));
}

// ── Body transformation tests ──────────────────────────────────────────────

#[tokio::test]
async fn test_response_transformer_body_rename_field() {
    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "rename", "target": "body", "key": "old_name", "new_key": "new_name"}
        ]
    }))
    .unwrap();

    assert!(plugin.requires_response_body_buffering());

    let body = br#"{"old_name":"Alice","age":30}"#;
    let result = plugin
        .transform_response_body(body, Some("application/json"), &HashMap::new())
        .await;
    let transformed: serde_json::Value = serde_json::from_slice(&result.unwrap()).unwrap();
    assert_eq!(transformed["new_name"], "Alice");
    assert!(transformed.get("old_name").is_none());
    assert_eq!(transformed["age"], 30);
}

#[tokio::test]
async fn test_response_transformer_body_rename_nested_field() {
    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "rename", "target": "body", "key": "data.old_field", "new_key": "data.new_field"}
        ]
    })).unwrap();

    let body = br#"{"data":{"old_field":"value","other":"keep"}}"#;
    let result = plugin
        .transform_response_body(body, Some("application/json"), &HashMap::new())
        .await;
    let transformed: serde_json::Value = serde_json::from_slice(&result.unwrap()).unwrap();
    assert_eq!(transformed["data"]["new_field"], "value");
    assert!(transformed["data"].get("old_field").is_none());
    assert_eq!(transformed["data"]["other"], "keep");
}

#[tokio::test]
async fn test_response_transformer_body_remove_field() {
    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "remove", "target": "body", "key": "internal.debug_info"}
        ]
    }))
    .unwrap();

    let body = br#"{"data":"public","internal":{"debug_info":"secret","id":"keep"}}"#;
    let result = plugin
        .transform_response_body(body, Some("application/json"), &HashMap::new())
        .await;
    let transformed: serde_json::Value = serde_json::from_slice(&result.unwrap()).unwrap();
    assert_eq!(transformed["data"], "public");
    assert!(transformed["internal"].get("debug_info").is_none());
    assert_eq!(transformed["internal"]["id"], "keep");
}

#[tokio::test]
async fn test_response_transformer_body_add_field() {
    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "add", "target": "body", "key": "gateway_version", "value": "1.0"}
        ]
    }))
    .unwrap();

    let body = br#"{"data":"response"}"#;
    let result = plugin
        .transform_response_body(body, Some("application/json"), &HashMap::new())
        .await;
    let transformed: serde_json::Value = serde_json::from_slice(&result.unwrap()).unwrap();
    assert_eq!(transformed["data"], "response");
    assert_eq!(transformed["gateway_version"], 1.0);
}

#[tokio::test]
async fn test_response_transformer_body_update_field() {
    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "update", "target": "body", "key": "status", "value": "processed"}
        ]
    }))
    .unwrap();

    let body = br#"{"status":"pending","data":"result"}"#;
    let result = plugin
        .transform_response_body(body, Some("application/json"), &HashMap::new())
        .await;
    let transformed: serde_json::Value = serde_json::from_slice(&result.unwrap()).unwrap();
    assert_eq!(transformed["status"], "processed");
    assert_eq!(transformed["data"], "result");
}

#[tokio::test]
async fn test_response_transformer_body_multiple_rules() {
    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "rename", "target": "body", "key": "resp_data", "new_key": "data"},
            {"operation": "remove", "target": "body", "key": "internal_trace_id"},
            {"operation": "add", "target": "body", "key": "api_version", "value": "v2"}
        ]
    }))
    .unwrap();

    let body = br#"{"resp_data":"payload","internal_trace_id":"abc123"}"#;
    let result = plugin
        .transform_response_body(body, Some("application/json"), &HashMap::new())
        .await;
    let transformed: serde_json::Value = serde_json::from_slice(&result.unwrap()).unwrap();
    assert_eq!(transformed["data"], "payload");
    assert!(transformed.get("resp_data").is_none());
    assert!(transformed.get("internal_trace_id").is_none());
    assert_eq!(transformed["api_version"], "v2");
}

#[tokio::test]
async fn test_response_transformer_body_mixed_header_and_body_rules() {
    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "add", "target": "header", "key": "X-Processed", "value": "true"},
            {"operation": "rename", "target": "body", "key": "old_field", "new_key": "new_field"}
        ]
    }))
    .unwrap();

    assert!(plugin.requires_response_body_buffering());

    // Test header rules via after_proxy
    let mut ctx = make_ctx();
    let mut headers: HashMap<String, String> = HashMap::new();
    let result = plugin.after_proxy(&mut ctx, 200, &mut headers).await;
    assert!(matches!(
        result,
        ferrum_edge::plugins::PluginResult::Continue
    ));
    assert_eq!(headers.get("x-processed").unwrap(), "true");

    // Test body rules via transform_response_body
    let body = br#"{"old_field":"data"}"#;
    let body_result = plugin
        .transform_response_body(body, Some("application/json"), &HashMap::new())
        .await;
    let transformed: serde_json::Value = serde_json::from_slice(&body_result.unwrap()).unwrap();
    assert_eq!(transformed["new_field"], "data");
}

#[tokio::test]
async fn test_response_transformer_body_non_json_skipped() {
    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "add", "target": "body", "key": "field", "value": "val"}
        ]
    }))
    .unwrap();

    let body = b"<xml>not json</xml>";
    let result = plugin
        .transform_response_body(body, Some("text/html"), &HashMap::new())
        .await;
    assert!(result.is_none());
}

#[tokio::test]
async fn test_response_transformer_no_body_rules_no_buffering() {
    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "add", "target": "header", "key": "X-Header", "value": "yes"}
        ]
    }))
    .unwrap();

    // No body rules → no buffering required
    assert!(!plugin.requires_response_body_buffering());
}

#[tokio::test]
async fn test_response_transformer_body_deeply_nested() {
    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "rename", "target": "body", "key": "a.b.c.old", "new_key": "a.b.c.new"}
        ]
    }))
    .unwrap();

    let body = br#"{"a":{"b":{"c":{"old":"deep_value","keep":"yes"}}}}"#;
    let result = plugin
        .transform_response_body(body, Some("application/json"), &HashMap::new())
        .await;
    let transformed: serde_json::Value = serde_json::from_slice(&result.unwrap()).unwrap();
    assert_eq!(transformed["a"]["b"]["c"]["new"], "deep_value");
    assert!(transformed["a"]["b"]["c"].get("old").is_none());
    assert_eq!(transformed["a"]["b"]["c"]["keep"], "yes");
}

#[tokio::test]
async fn test_response_transformer_body_vnd_json_content_type() {
    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "add", "target": "body", "key": "processed", "value": "true"}
        ]
    }))
    .unwrap();

    let body = br#"{"data":"value"}"#;
    let result = plugin
        .transform_response_body(body, Some("application/vnd.api+json"), &HashMap::new())
        .await;
    let transformed: serde_json::Value = serde_json::from_slice(&result.unwrap()).unwrap();
    assert_eq!(transformed["processed"], true);
}

// ── New behaviour: config validation & new body features ──────────────────

#[tokio::test]
async fn test_response_transformer_unknown_target_rejected() {
    let err = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "add", "target": "cookie", "key": "X-A", "value": "1"}
        ]
    }))
    .err()
    .expect("expected error for unknown `target`");
    assert!(err.contains("unknown `target`"), "got: {err}");
}

#[tokio::test]
async fn test_response_transformer_rejects_crlf_in_header_value() {
    let err = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "add", "target": "header", "key": "X-Bad", "value": "x\nSet-Cookie: evil=1"}
        ]
    }))
    .err()
    .expect("expected error for CRLF in header value");
    assert!(err.contains("valid HTTP HeaderValue"), "got: {err}");
}

#[tokio::test]
async fn test_response_transformer_rejects_unknown_top_level_key() {
    let err = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "add", "target": "header", "key": "X-Color", "value": "blue"}
        ],
        "runtime_overlay_scpoe": "internal"
    }))
    .err()
    .expect("expected error for unknown top-level key");
    assert!(err.contains("unknown configuration key"), "got: {err}");
    assert!(err.contains("runtime_overlay_scpoe"), "got: {err}");
    assert!(err.contains("`config`: unknown"), "got: {err}");
}

#[tokio::test]
async fn test_response_transformer_rejects_unknown_header_rule_key() {
    let err = ResponseTransformer::new(&json!({
        "rules": [
            {
                "operation": "update",
                "target": "header",
                "key": "X-Color",
                "value": "blue",
                "vaule": "green"
            }
        ]
    }))
    .err()
    .expect("expected error for unknown header rule key");
    assert!(err.contains("unknown configuration key"), "got: {err}");
    assert!(err.contains("vaule"), "got: {err}");
    assert!(err.contains("config.rules[0]"), "got: {err}");
}

#[tokio::test]
async fn test_response_transformer_rejects_unknown_body_rule_key() {
    let err = ResponseTransformer::new(&json!({
        "rules": [
            {
                "operation": "add",
                "target": "body",
                "key": "enabled",
                "value": true,
                "extra_field": 1
            }
        ]
    }))
    .err()
    .expect("expected error for unknown body rule key");
    assert!(err.contains("unknown configuration key"), "got: {err}");
    assert!(err.contains("extra_field"), "got: {err}");
    assert!(err.contains("config.rules[0]"), "got: {err}");
}

#[tokio::test]
async fn test_response_transformer_rejects_incompatible_header_fields() {
    for (rule, needle) in [
        (
            json!({
                "operation": "add",
                "target": "header",
                "key": "X-Color",
                "value": "blue",
                "new_key": "X-Ignored"
            }),
            "`new_key` must not be set for header \"add\"",
        ),
        (
            json!({
                "operation": "update",
                "target": "header",
                "key": "X-Color",
                "value": "blue",
                "new_key": "X-Ignored"
            }),
            "`new_key` must not be set for header \"update\"",
        ),
        (
            json!({
                "operation": "add",
                "target": "header",
                "key": "X-Color",
                "value": "blue",
                "new_key": null
            }),
            "`new_key` must not be set for header \"add\"",
        ),
        (
            json!({
                "operation": "rename",
                "target": "header",
                "key": "X-Old",
                "new_key": "X-New",
                "value": "ignored"
            }),
            "`value` must not be set for header `rename`",
        ),
        (
            json!({
                "operation": "rename",
                "target": "header",
                "key": "X-Old",
                "new_key": "X-New",
                "value": null
            }),
            "`value` must not be set for header `rename`",
        ),
        (
            json!({
                "operation": "remove",
                "target": "header",
                "key": "X-Color",
                "value": "ignored"
            }),
            "`value` must not be set for header `remove`",
        ),
        (
            json!({
                "operation": "remove",
                "target": "header",
                "key": "X-Color",
                "new_key": "X-Ignored"
            }),
            "`new_key` must not be set for header `remove`",
        ),
        (
            json!({
                "operation": "remove",
                "target": "header",
                "key": "X-Color",
                "value": null
            }),
            "`value` must not be set for header `remove`",
        ),
        (
            json!({
                "operation": "remove",
                "target": "header",
                "key": "X-Color",
                "new_key": null
            }),
            "`new_key` must not be set for header `remove`",
        ),
    ] {
        let err = ResponseTransformer::new(&json!({ "rules": [rule] }))
            .err()
            .expect("expected incompatible header field rejection");
        assert!(
            err.contains(needle),
            "expected needle {needle:?}, got: {err}"
        );
    }
}

#[tokio::test]
async fn test_response_transformer_accepts_valid_header_value_edge_cases() {
    for value in [
        "",
        " ",
        "\t",
        "plain",
        "a b",
        "tab\there",
        "café",
        "!#$%&'*+-.^_`|~",
    ] {
        let plugin = ResponseTransformer::new(&json!({
            "rules": [
                {"operation": "add", "target": "header", "key": "X-Edge", "value": value}
            ]
        }));
        if let Err(error) = plugin {
            panic!("valid HeaderValue edge case rejected: {value:?} -> {error}");
        }
    }
}

#[tokio::test]
async fn test_response_transformer_rejects_forbidden_header_control_bytes() {
    for (label, value) in [
        ("NUL", "ok\u{0000}bad"),
        ("SOH", "ok\u{0001}bad"),
        ("BEL", "ok\u{0007}bad"),
        ("DEL", "ok\u{007f}bad"),
        ("CR", "ok\rbad"),
        ("LF", "ok\nbad"),
    ] {
        let err = ResponseTransformer::new(&json!({
            "rules": [
                {"operation": "update", "target": "header", "key": "X-Color", "value": value}
            ]
        }))
        .err()
        .unwrap_or_else(|| panic!("expected HeaderValue rejection for {label}"));
        assert!(err.contains("valid HTTP HeaderValue"), "{label}: got {err}");
    }
}

#[tokio::test]
async fn test_response_transformer_body_array_index() {
    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "update", "target": "body", "key": "items.1.name", "value": "updated"}
        ]
    }))
    .unwrap();
    let body = br#"{"items":[{"name":"a"},{"name":"b"}]}"#;
    let out = plugin
        .transform_response_body(body, Some("application/json"), &HashMap::new())
        .await
        .unwrap();
    let parsed: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(parsed["items"][0]["name"], "a");
    assert_eq!(parsed["items"][1]["name"], "updated");
}

#[tokio::test]
async fn test_response_transformer_body_remove_array_element() {
    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "remove", "target": "body", "key": "items.0"}
        ]
    }))
    .unwrap();
    let body = br#"{"items":[{"id":1},{"id":2}]}"#;
    let out = plugin
        .transform_response_body(body, Some("application/json"), &HashMap::new())
        .await
        .unwrap();
    let parsed: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(parsed["items"].as_array().unwrap().len(), 1);
    assert_eq!(parsed["items"][0]["id"], 2);
}

// ── Strict type validation for config fields ──────────────────────────────

#[tokio::test]
async fn test_response_transformer_rejects_non_string_target() {
    let err = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "add", "target": 0, "key": "X", "value": "v"}
        ]
    }))
    .err()
    .expect("expected error for non-string target");
    assert!(err.contains("`target` must be a string"), "got: {err}");
}

#[tokio::test]
async fn test_response_transformer_rejects_null_target() {
    // Explicit `"target": null` must fail config load; silently coercing null
    // would mask misconfiguration.
    let err = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "add", "target": null, "key": "X", "value": "v"}
        ]
    }))
    .err()
    .expect("expected error for null target");
    assert!(err.contains("`target` must be a string"), "got: {err}");
}

#[tokio::test]
async fn test_response_transformer_rejects_missing_target() {
    let err = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "add", "key": "X", "value": "v"}
        ]
    }))
    .err()
    .expect("expected error for missing target");
    assert!(err.contains("`target` is required"), "got: {err}");
}

#[tokio::test]
async fn test_response_transformer_rejects_query_target() {
    // Unlike request_transformer, response_transformer has no `query` target.
    let err = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "add", "target": "query", "key": "X", "value": "v"}
        ]
    }))
    .err()
    .expect("expected error for query target");
    assert!(err.contains("unknown `target`"), "got: {err}");
}

#[tokio::test]
async fn test_response_transformer_rejects_non_string_operation() {
    let err = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": 42, "target": "header", "key": "X", "value": "v"}
        ]
    }))
    .err()
    .expect("expected error for non-string operation");
    assert!(err.contains("`operation` must be a string"), "got: {err}");
}

#[tokio::test]
async fn test_response_transformer_rejects_non_string_key() {
    let err = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "add", "target": "header", "key": 123, "value": "v"}
        ]
    }))
    .err()
    .expect("expected error for non-string key");
    assert!(err.contains("`key` must be a string"), "got: {err}");
}

#[tokio::test]
async fn test_response_transformer_rejects_invalid_header_key() {
    let err = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "add", "target": "header", "key": "bad header", "value": "v"}
        ]
    }))
    .err()
    .expect("expected error for invalid header key");
    assert!(err.contains("valid HTTP header name"), "got: {err}");
}

#[tokio::test]
async fn test_response_transformer_rejects_non_string_value() {
    let err = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "add", "target": "header", "key": "X-Count", "value": 42}
        ]
    }))
    .err()
    .expect("expected error for non-string header value");
    assert!(err.contains("`value` must be a string"), "got: {err}");
}

#[tokio::test]
async fn test_response_transformer_rejects_non_string_new_key() {
    let err = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "rename", "target": "header", "key": "X-Old", "new_key": 7}
        ]
    }))
    .err()
    .expect("expected error for non-string new_key");
    assert!(err.contains("`new_key` must be a string"), "got: {err}");
}

#[tokio::test]
async fn test_response_transformer_rejects_invalid_header_new_key() {
    let err = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "rename", "target": "header", "key": "X-Old", "new_key": "bad header"}
        ]
    }))
    .err()
    .expect("expected error for invalid header new_key");
    assert!(err.contains("valid HTTP header name"), "got: {err}");
}

#[tokio::test]
async fn test_response_transformer_rejects_protocol_managed_add_update_and_rename_destinations() {
    for (operation, name) in [
        ("add", "Connection"),
        ("update", "CONTENT-LENGTH"),
        ("add", "Transfer-Encoding"),
        ("update", "trailer"),
        ("add", "Upgrade"),
        ("update", "Keep-Alive"),
        ("add", "proxy-connection"),
        ("update", "TE"),
        ("add", "Proxy-Authenticate"),
    ] {
        let err = ResponseTransformer::new(&json!({
            "rules": [{
                "operation": operation,
                "target": "header",
                "key": name,
                "value": "1",
            }]
        }))
        .err()
        .unwrap_or_else(|| panic!("expected rejection for {operation} {name}"));
        assert!(
            err.contains("protocol-managed"),
            "{operation} {name}: {err}"
        );
    }

    let rename_err = ResponseTransformer::new(&json!({
        "rules": [{
            "operation": "rename",
            "target": "header",
            "key": "x-framing",
            "new_key": "Transfer-Encoding"
        }]
    }))
    .err()
    .expect("rename to Transfer-Encoding must be rejected");
    assert!(rename_err.contains("protocol-managed"), "got: {rename_err}");

    // remove of protocol-managed names remains allowed (harmless after origin strip).
    ResponseTransformer::new(&json!({
        "rules": [{
            "operation": "remove",
            "target": "header",
            "key": "Connection"
        }]
    }))
    .expect("remove Connection must remain allowed");
}

// ── JSON null value preservation on body rules ───────────────────────────

#[tokio::test]
async fn test_response_transformer_body_update_null_value() {
    // Setting a response field to JSON null is a legitimate operation.
    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "update", "target": "body", "key": "error", "value": null}
        ]
    }))
    .unwrap();

    let body = br#"{"error":"timeout"}"#;
    let out = plugin
        .transform_response_body(body, Some("application/json"), &HashMap::new())
        .await
        .expect("body should be modified");
    let parsed: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert!(parsed["error"].is_null());
}

// ── SSE bypass ─────────────────────────────────────────────────────

#[tokio::test]
async fn test_response_transformer_sse_accept_stays_buffered_until_response_headers() {
    // Client intent cannot prove what representation the backend will return.
    // The pre-header decision therefore remains buffered even for an SSE Accept
    // value, preventing ordinary JSON from streaming past the body policy.
    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "rename", "target": "body", "key": "old", "new_key": "new"}
        ]
    }))
    .unwrap();
    assert!(plugin.requires_response_body_buffering());

    let mut ctx = make_ctx();
    ctx.headers
        .insert("accept".to_string(), "text/event-stream".to_string());

    assert!(plugin.should_buffer_response_body(&ctx));

    let json_headers =
        HashMap::from([("content-type".to_string(), "application/json".to_string())]);
    assert!(plugin.should_buffer_response_body_for_content_type(
        &ctx,
        Some("application/json"),
        200,
        &json_headers,
    ));
    assert!(plugin.may_release_response_body_under_retries(&ctx));
    assert!(!plugin.should_release_response_body_under_retries(&ctx, 200, &json_headers,));
}

#[tokio::test]
async fn test_response_transformer_backend_event_stream_releases_buffering() {
    // Once backend headers prove that the selected representation is SSE, body
    // transformation is out of scope and the unbounded stream must be released.
    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "rename", "target": "body", "key": "old", "new_key": "new"}
        ]
    }))
    .unwrap();
    let ctx = make_ctx();
    let response_headers = HashMap::from([(
        "content-type".to_string(),
        "text/event-stream; charset=utf-8".to_string(),
    )]);

    assert!(plugin.should_buffer_response_body(&ctx));
    assert!(!plugin.should_buffer_response_body_for_content_type(
        &ctx,
        Some("text/event-stream; charset=utf-8"),
        200,
        &response_headers,
    ));
    assert!(plugin.may_release_response_body_under_retries(&ctx));
    assert!(plugin.should_release_response_body_under_retries(&ctx, 200, &response_headers,));
}

#[tokio::test]
async fn test_response_transformer_ambiguous_event_stream_types_stay_buffered() {
    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "remove", "target": "body", "key": "secret"}
        ]
    }))
    .unwrap();
    let ctx = make_ctx();

    for content_type in [
        "application/json; profile=event-stream",
        "application/vnd.acme-event-stream",
        "text/event-stream-like",
        "application/event-stream+json",
    ] {
        let response_headers =
            HashMap::from([("content-type".to_string(), content_type.to_string())]);
        assert!(
            plugin.should_buffer_response_body_for_content_type(
                &ctx,
                Some(content_type),
                200,
                &response_headers,
            ),
            "ambiguous media type must stay buffered: {content_type}"
        );
        assert!(plugin.may_release_response_body_under_retries(&ctx));
        assert!(
            !plugin.should_release_response_body_under_retries(&ctx, 200, &response_headers,),
            "ambiguous media type must not release under retries: {content_type}"
        );
    }
}

#[tokio::test]
async fn test_response_transformer_missing_response_type_stays_fail_closed() {
    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "remove", "target": "body", "key": "secret"}
        ]
    }))
    .unwrap();
    let mut ctx = make_ctx();
    ctx.headers
        .insert("accept".to_string(), "text/event-stream".to_string());

    assert!(plugin.should_buffer_response_body_for_content_type(&ctx, None, 200, &HashMap::new(),));
    assert!(plugin.may_release_response_body_under_retries(&ctx));
    assert!(!plugin.should_release_response_body_under_retries(&ctx, 200, &HashMap::new(),));
}

#[tokio::test]
async fn test_response_transformer_non_sse_request_still_buffers() {
    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "rename", "target": "body", "key": "old", "new_key": "new"}
        ]
    }))
    .unwrap();

    let mut ctx = make_ctx();
    ctx.headers
        .insert("accept".to_string(), "application/json".to_string());

    assert!(plugin.should_buffer_response_body(&ctx));
}

#[tokio::test]
async fn test_response_transformer_header_only_rules_never_buffer() {
    // Header-only rules (no body_rules) must not buffer regardless of SSE.
    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "add", "target": "header", "key": "X-Test", "value": "yes"}
        ]
    }))
    .unwrap();
    assert!(!plugin.requires_response_body_buffering());

    let mut ctx = make_ctx();
    ctx.headers
        .insert("accept".to_string(), "text/event-stream".to_string());
    assert!(!plugin.should_buffer_response_body(&ctx));

    let mut ctx_json = make_ctx();
    ctx_json
        .headers
        .insert("accept".to_string(), "application/json".to_string());
    assert!(!plugin.should_buffer_response_body(&ctx_json));
}

#[tokio::test]
async fn test_response_transformer_preserves_grpc_web_terminal_policy_buffering() {
    use ferrum_edge::plugins::grpc_web::{GrpcWebPlugin, request_is_grpc_web_translated};

    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "remove", "target": "header", "key": "X-Internal-Trailer"}
        ]
    }))
    .unwrap();
    let grpc_web = GrpcWebPlugin::new(&json!({})).unwrap();
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/pkg.Service/Watch".to_string(),
    );
    ctx.headers.insert(
        "content-type".to_string(),
        "application/grpc-web+proto".to_string(),
    );

    assert!(matches!(
        grpc_web.on_request_received(&mut ctx).await,
        PluginResult::Continue
    ));
    let mut outgoing = ctx.headers.clone();
    assert!(matches!(
        grpc_web.before_proxy(&mut ctx, &mut outgoing).await,
        PluginResult::Continue
    ));
    assert!(request_is_grpc_web_translated(&ctx));
    assert!(
        plugin.requires_buffered_grpc_web_trailer_policy(&ctx),
        "header policy must keep translated terminal metadata on the compatible buffered path"
    );
    assert!(
        !plugin.requires_response_body_buffering(),
        "ordinary HTTP and native gRPC must remain streaming for header-only rules"
    );
}

#[test]
fn test_response_transformer_no_transform_preflight_reports_conservative_capability() {
    let ctx = make_ctx();
    let headers = HashMap::from([("cache-control".to_string(), "max-age=60".to_string())]);
    let add_only = ResponseTransformer::new(&json!({
        "rules": [{
            "operation": "add",
            "target": "header",
            "key": "Cache-Control",
            "value": "no-transform"
        }]
    }))
    .unwrap();
    assert!(add_only.may_add_response_cache_control_no_transform(&ctx, &headers));

    let remove_then_add = ResponseTransformer::new(&json!({
        "rules": [
            {
                "operation": "remove",
                "target": "header",
                "key": "Cache-Control"
            },
            {
                "operation": "add",
                "target": "header",
                "key": "Cache-Control",
                "value": "no-transform"
            }
        ]
    }))
    .unwrap();
    assert!(remove_then_add.may_add_response_cache_control_no_transform(&ctx, &headers));
}

#[test]
fn test_response_transformer_strong_etag_preflight_reports_conservative_capability() {
    let ctx = make_ctx();
    let headers = HashMap::from([("etag".to_string(), "W/\"weak\"".to_string())]);
    let add_strong = ResponseTransformer::new(&json!({
        "rules": [{
            "operation": "add",
            "target": "header",
            "key": "ETag",
            "value": "\"strong\""
        }]
    }))
    .unwrap();
    assert!(add_strong.may_add_response_strong_etag(&ctx, &headers));

    let add_weak = ResponseTransformer::new(&json!({
        "rules": [{
            "operation": "add",
            "target": "header",
            "key": "ETag",
            "value": "W/\"weak\""
        }]
    }))
    .unwrap();
    assert!(!add_weak.may_add_response_strong_etag(&ctx, &headers));

    let add_malformed_weak = ResponseTransformer::new(&json!({
        "rules": [{
            "operation": "add",
            "target": "header",
            "key": "ETag",
            "value": "w/\"weak\""
        }]
    }))
    .unwrap();
    assert!(add_malformed_weak.may_add_response_strong_etag(&ctx, &headers));

    let add_spaced_weak = ResponseTransformer::new(&json!({
        "rules": [{
            "operation": "add",
            "target": "header",
            "key": "ETag",
            "value": "W/ \"weak\""
        }]
    }))
    .unwrap();
    assert!(add_spaced_weak.may_add_response_strong_etag(&ctx, &headers));

    let rename_to_etag = ResponseTransformer::new(&json!({
        "rules": [{
            "operation": "rename",
            "target": "header",
            "key": "X-Origin-Etag",
            "new_key": "ETag"
        }]
    }))
    .unwrap();
    assert!(rename_to_etag.may_add_response_strong_etag(&ctx, &headers));
}

// ── Route-level transform overrides (`apply_route_overrides`) ──────────────

use ferrum_edge::plugins::utils::route_header_transform::{
    RawRouteHeaderTransformRule, finalize_route_override_response_headers,
    parse_route_header_transforms,
};

#[tokio::test]
async fn test_response_transformer_apply_route_overrides_accepts_empty_rules() {
    ResponseTransformer::new(&json!({
        "rules": [],
        "apply_route_overrides": true,
    }))
    .expect("apply_route_overrides=true allows zero static rules");
}

#[tokio::test]
async fn test_response_transformer_empty_rules_without_opt_in_still_errors() {
    let err = ResponseTransformer::new(&json!({
        "rules": [],
    }))
    .err()
    .expect("zero rules without apply_route_overrides must error");
    assert!(err.contains("no `rules` configured"), "got: {err}");
}

#[tokio::test]
async fn test_response_transformer_route_override_applies_after_static_rules() {
    // Static rule sets X-Backend=static; route-level override sets
    // X-Backend=route. Per documented precedence (static first, then
    // chain-level route finalization), the route override must win.
    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "update", "target": "header", "key": "X-Backend", "value": "static"}
        ]
    }))
    .unwrap();

    let raw: Vec<RawRouteHeaderTransformRule> = serde_json::from_value(json!([
        {"operation": "update", "target": "header", "key": "X-Backend", "value": "route"}
    ]))
    .unwrap();
    let route_rules = Arc::new(parse_route_header_transforms(&raw, "route_override").unwrap());

    let mut ctx = make_ctx();
    ctx.route_override_response_transform = Some(route_rules);
    let mut response_headers: HashMap<String, String> = HashMap::new();
    let _ = plugin
        .after_proxy(&mut ctx, 200, &mut response_headers)
        .await;
    finalize_route_override_response_headers(&mut ctx, &mut response_headers);

    assert_eq!(
        response_headers.get("x-backend").map(String::as_str),
        Some("route")
    );
    // Chain-level finalization consumes the Arc exactly once.
    assert!(ctx.route_override_response_transform.is_none());
}

#[tokio::test]
async fn test_response_transformer_apply_route_overrides_no_static_rules_applies_overrides() {
    let plugin = ResponseTransformer::new(&json!({
        "rules": [],
        "apply_route_overrides": true,
    }))
    .unwrap();

    let raw: Vec<RawRouteHeaderTransformRule> = serde_json::from_value(json!([
        {"operation": "update", "target": "header", "key": "X-Cache", "value": "miss"},
        {"operation": "remove", "target": "header", "key": "X-Origin"},
    ]))
    .unwrap();
    let route_rules = Arc::new(parse_route_header_transforms(&raw, "route_override").unwrap());

    let mut ctx = make_ctx();
    ctx.route_override_response_transform = Some(route_rules);
    let mut response_headers: HashMap<String, String> = HashMap::new();
    response_headers.insert("x-origin".to_string(), "alpha".to_string());

    let _ = plugin
        .after_proxy(&mut ctx, 200, &mut response_headers)
        .await;
    finalize_route_override_response_headers(&mut ctx, &mut response_headers);
    assert_eq!(
        response_headers.get("x-cache").map(String::as_str),
        Some("miss")
    );
    assert!(!response_headers.contains_key("x-origin"));
}

/// The rules-free consumer the K8s translators emit carries no policy of its
/// own, so its unbounded trailer arm must follow the route override the matched
/// dispatch rule published — not fire for every request on the proxy. Merged
/// Gateway API routes share one proxy and one consumer, and a sibling rule
/// without a `ResponseHeaderModifier` must keep its application trailers.
#[tokio::test]
async fn test_route_override_consumer_trailer_policy_is_request_conditional() {
    let consumer = ResponseTransformer::new(&json!({
        "rules": [],
        "apply_route_overrides": true,
    }))
    .unwrap();
    assert!(
        matches!(
            consumer.response_trailer_policy(),
            ferrum_edge::plugins::ResponseTrailerPolicy::RequestConditionalUnbounded
        ),
        "a rules-free consumer governs trailers only when a route override applies"
    );

    let unmatched = make_ctx();
    assert!(
        !consumer.request_applies_unbounded_response_trailer_policy(&unmatched),
        "a request whose dispatch rule published no response transform keeps its trailers"
    );

    let raw: Vec<RawRouteHeaderTransformRule> = serde_json::from_value(json!([
        {"operation": "remove", "target": "header", "key": "x-internal"}
    ]))
    .unwrap();
    let route_rules = Arc::new(parse_route_header_transforms(&raw, "route_override").unwrap());

    // An override placed on the context without the publication flag still
    // fails closed.
    let mut slot_only = make_ctx();
    slot_only.route_override_response_transform = Some(Arc::clone(&route_rules));
    assert!(consumer.request_applies_unbounded_response_trailer_policy(&slot_only));

    // The flag must outlive the chain-level finalizer's `take()`: trailer
    // governance resolved after the route headers were applied still has to
    // see that a route-level policy ran.
    let mut published = make_ctx();
    published.route_override_response_transform = Some(route_rules);
    published.route_override_response_transform_published = true;
    let mut response_headers: HashMap<String, String> = HashMap::new();
    response_headers.insert("x-internal".to_string(), "secret".to_string());
    let _ = consumer
        .after_proxy(&mut published, 200, &mut response_headers)
        .await;
    finalize_route_override_response_headers(&mut published, &mut response_headers);
    assert!(published.route_override_response_transform.is_none());
    assert!(!response_headers.contains_key("x-internal"));
    assert!(
        consumer.request_applies_unbounded_response_trailer_policy(&published),
        "the finalizer's take() must not stand the trailer policy down"
    );
}

/// Any static rule makes the instance an operator-authored policy whose own
/// governed set applies to every request, so it keeps the unconditional arm
/// even with `apply_route_overrides` set.
#[tokio::test]
async fn test_transformer_with_static_rules_keeps_unconditional_trailer_policy() {
    for config in [
        json!({
            "rules": [{"operation": "add", "target": "header", "key": "x-note", "value": "on"}],
            "apply_route_overrides": true,
        }),
        json!({
            "rules": [{"operation": "add", "target": "header", "key": "x-note", "value": "on"}],
        }),
        json!({
            "rules": [{"operation": "update", "target": "body", "key": "a", "value": "b"}],
            "apply_route_overrides": true,
        }),
    ] {
        let plugin = ResponseTransformer::new(&config).unwrap();
        assert!(
            matches!(
                plugin.response_trailer_policy(),
                ferrum_edge::plugins::ResponseTrailerPolicy::Unbounded
            ),
            "{config}"
        );
    }
}

#[tokio::test]
async fn test_response_transformer_apply_route_overrides_invalid_type_rejected() {
    let err = ResponseTransformer::new(&json!({
        "rules": [],
        "apply_route_overrides": "yes",
    }))
    .err()
    .expect("non-boolean apply_route_overrides must error");
    assert!(err.contains("must be a boolean"), "got: {err}");
}

// === GAP-3E: RTDS overlay gate ===

#[tokio::test]
async fn test_response_transformer_runtime_overlay_scope_accepted() {
    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "add", "target": "header", "key": "X-Always", "value": "yes"}
        ],
        "runtime_overlay_scope": "internal",
        "default_enabled": true
    }))
    .unwrap();
    assert_eq!(plugin.name(), "response_transformer");
}

#[tokio::test]
async fn test_response_transformer_rejects_empty_runtime_overlay_scope() {
    let err = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "add", "target": "header", "key": "X-Always", "value": "yes"}
        ],
        "runtime_overlay_scope": "   "
    }))
    .err()
    .unwrap();
    assert!(err.contains("runtime_overlay_scope"));
}

#[test]
fn test_response_transformer_overlay_gate_parsing_is_namespaced() {
    use ferrum_edge::modes::mesh::config::{MeshRuntimeOverlay, RuntimeValue};
    use ferrum_edge::plugins::response_transformer::runtime_overlay;

    let _guard = ferrum_edge::modes::mesh::runtime_overlay_consumers::test_lock();
    runtime_overlay::reset_for_test();

    let mut fields = HashMap::new();
    fields.insert(
        "ferrum.response_transformer.public.enabled".to_string(),
        RuntimeValue::Bool(true),
    );
    fields.insert(
        "ferrum.response_transformer.internal.enabled".to_string(),
        RuntimeValue::Bool(false),
    );
    fields.insert(
        "ferrum.request_transformer.public.enabled".to_string(),
        RuntimeValue::Bool(false),
    );

    runtime_overlay::apply_overlay(&MeshRuntimeOverlay { fields });
    let snap = runtime_overlay::current_gates();
    assert_eq!(snap.gate("public"), Some(true));
    assert_eq!(snap.gate("internal"), Some(false));
    assert_eq!(snap.gate("missing"), None);

    runtime_overlay::reset_for_test();
}

/// The gate is resolved from CONFIGURATION, not from live process-global state
/// (GHSA-83rc-23c9-3g9x). Cross-generation and mid-request barriers live in
/// `tests/integration/transformer_runtime_overlay_generation_tests.rs`.
#[tokio::test]
async fn test_response_transformer_overlay_gate_resolves_from_effective_config() {
    let apply = |config: serde_json::Value| async move {
        let plugin = ResponseTransformer::new(&config).unwrap();
        let mut headers: HashMap<String, String> = HashMap::new();
        plugin.after_proxy(&mut make_ctx(), 200, &mut headers).await;
        headers
    };

    // ── Case 1: scope set, generation named no gate → default_enabled=true.
    let headers = apply(json!({
        "rules": [{"operation": "add", "target": "header", "key": "X-Gated", "value": "yes"}],
        "runtime_overlay_scope": "gated",
        "default_enabled": true
    }))
    .await;
    assert_eq!(headers.get("x-gated").map(String::as_str), Some("yes"));

    // ── Case 2: the generation resolved the gate to false → rule suppressed.
    let headers = apply(json!({
        "rules": [{"operation": "add", "target": "header", "key": "X-Gated", "value": "yes"}],
        "runtime_overlay_scope": "gated",
        "default_enabled": true,
        "runtime_overlay_resolved_enabled": false
    }))
    .await;
    assert!(
        !headers.contains_key("x-gated"),
        "a resolved gate of false must suppress the rule"
    );

    // ── Case 3: a resolved true overrides a pessimistic default.
    let headers = apply(json!({
        "rules": [{"operation": "add", "target": "header", "key": "X-Gated", "value": "yes"}],
        "runtime_overlay_scope": "gated",
        "default_enabled": false,
        "runtime_overlay_resolved_enabled": true
    }))
    .await;
    assert_eq!(headers.get("x-gated").map(String::as_str), Some("yes"));
}

/// A mutation of the process-global response gate store must NOT change what an
/// already-constructed instance does, in either direction. Direct regression
/// guard for the request-time lookup the advisory describes.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn test_response_transformer_ignores_live_process_global_gate_mutations() {
    use ferrum_edge::modes::mesh::config::{MeshRuntimeOverlay, RuntimeValue};
    use ferrum_edge::plugins::response_transformer::runtime_overlay;
    let _guard = ferrum_edge::modes::mesh::runtime_overlay_consumers::test_lock();
    runtime_overlay::reset_for_test();

    let enabled = ResponseTransformer::new(&json!({
        "rules": [{"operation": "add", "target": "header", "key": "X-Gated", "value": "yes"}],
        "runtime_overlay_scope": "gated",
        "runtime_overlay_resolved_enabled": true
    }))
    .unwrap();
    runtime_overlay::apply_overlay(&MeshRuntimeOverlay {
        fields: HashMap::from([(
            "ferrum.response_transformer.gated.enabled".to_string(),
            RuntimeValue::Bool(false),
        )]),
    });
    let mut headers: HashMap<String, String> = HashMap::new();
    enabled
        .after_proxy(&mut make_ctx(), 200, &mut headers)
        .await;
    assert_eq!(
        headers.get("x-gated").map(String::as_str),
        Some("yes"),
        "a live store mutation must not reach an already-published instance"
    );

    let disabled = ResponseTransformer::new(&json!({
        "rules": [{"operation": "add", "target": "header", "key": "X-Gated", "value": "yes"}],
        "runtime_overlay_scope": "gated",
        "runtime_overlay_resolved_enabled": false
    }))
    .unwrap();
    runtime_overlay::apply_overlay(&MeshRuntimeOverlay {
        fields: HashMap::from([(
            "ferrum.response_transformer.gated.enabled".to_string(),
            RuntimeValue::Bool(true),
        )]),
    });
    let mut headers: HashMap<String, String> = HashMap::new();
    disabled
        .after_proxy(&mut make_ctx(), 200, &mut headers)
        .await;
    assert!(
        !headers.contains_key("x-gated"),
        "a live store mutation must not enable an instance published as disabled"
    );

    runtime_overlay::reset_for_test();
}

#[tokio::test]
async fn test_response_transformer_rejects_non_boolean_resolved_gate() {
    let err = ResponseTransformer::new(&json!({
        "rules": [{"operation": "add", "target": "header", "key": "X-Gated", "value": "yes"}],
        "runtime_overlay_scope": "gated",
        "runtime_overlay_resolved_enabled": 1
    }))
    .err()
    .expect("a non-boolean resolved gate must be rejected");
    assert!(
        err.contains("runtime_overlay_resolved_enabled"),
        "got: {err}"
    );
}

/// The two namespaces stay independent: a `request_transformer` gate key must
/// never bind a `response_transformer` instance. Asserted on the cold-path
/// binding, which is now where the separation is enforced.
#[test]
fn test_request_transformer_gate_key_does_not_bind_response_transformer() {
    use ferrum_edge::modes::mesh::config::{MeshRuntimeOverlay, RuntimeValue};
    use ferrum_edge::plugins::response_transformer::runtime_overlay;

    let cross_namespace = MeshRuntimeOverlay {
        fields: HashMap::from([(
            "ferrum.request_transformer.gated.enabled".to_string(),
            RuntimeValue::Bool(false),
        )]),
    };
    assert!(
        !runtime_overlay::scope_gates(&cross_namespace).contains_key("gated"),
        "a request_transformer key must not appear in the response gate namespace"
    );
}

// Regression for finding #64: when the RTDS overlay disables the scope, the
// transform is a no-op, so `should_buffer_response_body` must NOT pin the
// response into the buffered path (otherwise a disabled transform still buffers
// a large non-SSE response until the max-response-body limit and 502s). The gate
// is immutable for this plugin generation, so the cache-level capability must
// agree too.
#[tokio::test]
async fn test_response_transformer_disabled_overlay_skips_response_buffering() {
    let body_rule_plugin = |resolved: Option<bool>| {
        let mut config = json!({
            "rules": [
                {"operation": "rename", "target": "body", "key": "old", "new_key": "new"}
            ],
            "runtime_overlay_scope": "gated-buffer",
            "default_enabled": true
        });
        if let Some(resolved) = resolved {
            config.as_object_mut().expect("object").insert(
                "runtime_overlay_resolved_enabled".to_string(),
                json!(resolved),
            );
        }
        ResponseTransformer::new(&config).unwrap()
    };

    let mut ctx = make_ctx();
    ctx.headers
        .insert("accept".to_string(), "application/json".to_string());

    // ── Generation named no gate → default_enabled=true → still buffers.
    let enabled = body_rule_plugin(None);
    assert!(enabled.requires_response_body_buffering());
    assert!(
        enabled.should_buffer_response_body(&ctx),
        "enabled transform with body rules should buffer a non-SSE response"
    );

    // ── Generation resolved the gate to false → transform is a no-op → must NOT
    //    buffer, and must not transform either. The two answers come from the
    //    same immutable field, so they cannot disagree (GHSA-83rc-23c9-3g9x).
    let disabled = body_rule_plugin(Some(false));
    assert!(
        !disabled.requires_response_body_buffering(),
        "a disabled generation must not advertise a cache-level buffering capability"
    );
    assert!(
        !disabled.should_buffer_response_body(&ctx),
        "a disabled gate must not pin the response into the buffered path"
    );
    assert!(
        disabled
            .transform_response_body(br#"{"old":"v"}"#, Some("application/json"), &HashMap::new())
            .await
            .is_none(),
        "the phase that would have consumed the buffer must agree it is disabled"
    );
    assert!(
        matches!(
            disabled.response_trailer_policy(),
            ferrum_edge::plugins::ResponseTrailerPolicy::None
        ),
        "a disabled generation must not drop backend trailers"
    );
}

// Companion to #64 using the static fallback (no overlay state needed): a body
// transform whose scope falls back to default_enabled=false must not buffer.
#[tokio::test]
async fn test_response_transformer_default_disabled_skips_response_buffering() {
    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "rename", "target": "body", "key": "old", "new_key": "new"}
        ],
        "runtime_overlay_scope": "absent-scope",
        "default_enabled": false
    }))
    .unwrap();

    assert!(
        !plugin.requires_response_body_buffering(),
        "a default-disabled generation must not advertise buffering"
    );

    let mut ctx = make_ctx();
    ctx.headers
        .insert("accept".to_string(), "application/json".to_string());
    assert!(
        !plugin.should_buffer_response_body(&ctx),
        "default_enabled=false scope must not buffer the response"
    );
}

// ────────────────────── Representation validators after body rewrite (#2382) ──────────────────────

/// Direct hook coverage: an actual rewrite must strip mixed-case validators
/// while preserving unrelated headers such as Cache-Control.
#[tokio::test]
async fn body_rewrite_hook_strips_stale_representation_validators() {
    let plugin = body_update_plugin();
    let original = br#"{"state":"origin"}"#;
    let mut headers = HashMap::from([
        ("content-type".to_string(), "application/json".to_string()),
        ("cache-control".to_string(), "private".to_string()),
        ("content-length".to_string(), original.len().to_string()),
    ]);
    insert_stale_representation_headers(&mut headers);

    let rewritten = plugin
        .transform_response_body(original, Some("application/json"), &headers)
        .await
        .expect("body update must rewrite bytes");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&rewritten).unwrap()["state"],
        "public"
    );

    let mut rewritten_headers = headers.clone();
    let mut ctx = make_ctx();
    plugin.on_response_body_transformed(&mut ctx, &mut rewritten_headers);
    assert_stale_representation_headers_absent(&rewritten_headers);
    assert_eq!(
        rewritten_headers.get("cache-control").map(String::as_str),
        Some("private")
    );
}

/// Semantic no-ops (add of an already-present field) return `None` and leave
/// origin validators untouched; the hook is only invoked after `Some`.
#[tokio::test]
async fn semantic_noop_preserves_representation_validators() {
    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "add", "target": "body", "key": "state", "value": "public"}
        ]
    }))
    .unwrap();
    let body = br#"{"state":"origin"}"#;
    let mut headers = HashMap::from([
        ("content-type".to_string(), "application/json".to_string()),
        ("content-length".to_string(), body.len().to_string()),
    ]);
    insert_stale_representation_headers(&mut headers);
    let before = headers.clone();

    assert!(
        plugin
            .transform_response_body(body, Some("application/json"), &headers)
            .await
            .is_none(),
        "add of an existing field is a semantic no-op"
    );
    assert_eq!(headers, before);
    assert_stale_representation_headers_present(&headers);

    // Lifecycle path must likewise leave validators when transform returns None.
    let plugin = Arc::new(plugin) as Arc<dyn Plugin>;
    let mut ctx = make_ctx();
    let mut status = 200u16;
    let mut body_buf = bytes::Bytes::from(body.to_vec());
    stamp_original_response_metadata_for_test(&mut ctx, status, &headers);
    let (_, rewritten) = transform_buffered_response_body_with_deadline_full_for_test(
        &[plugin],
        &mut ctx,
        &mut status,
        &mut headers,
        &mut body_buf,
        None,
        false,
    )
    .await;
    assert!(!rewritten);
    assert_eq!(&body_buf[..], &body[..]);
    assert_stale_representation_headers_present(&headers);
}

/// Parse failures and non-JSON media types return `None` from the transform.
/// Direct callers never invoke the cleanup hook; the buffered lifecycle leaves
/// validators untouched when the plugin does not claim the representation.
#[tokio::test]
async fn parse_failure_and_non_json_preserve_representation_validators() {
    let plugin = body_update_plugin();
    let malformed = b"{not-json";
    let mut headers = HashMap::from([
        ("content-type".to_string(), "application/json".to_string()),
        ("content-length".to_string(), malformed.len().to_string()),
    ]);
    insert_stale_representation_headers(&mut headers);
    let before = headers.clone();

    assert!(
        plugin
            .transform_response_body(malformed, Some("application/json"), &headers)
            .await
            .is_none(),
        "malformed JSON must not rewrite bytes"
    );
    assert_eq!(headers, before);
    assert_stale_representation_headers_present(&headers);

    // Non-JSON responses are unclaimed, so the buffered lifecycle skips finalize.
    let plugin = Arc::new(plugin) as Arc<dyn Plugin>;
    let html = b"<html></html>";
    let mut ctx = make_ctx();
    let mut status = 200u16;
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "text/html".to_string());
    headers.insert("content-length".to_string(), html.len().to_string());
    insert_stale_representation_headers(&mut headers);
    let before = headers.clone();
    stamp_original_response_metadata_for_test(&mut ctx, status, &headers);

    let mut body_buf = bytes::Bytes::from(html.to_vec());
    let (replaced, rewritten) = transform_buffered_response_body_with_deadline_full_for_test(
        &[plugin],
        &mut ctx,
        &mut status,
        &mut headers,
        &mut body_buf,
        None,
        false,
    )
    .await;
    assert!(!replaced);
    assert!(!rewritten);
    assert_eq!(&body_buf[..], &html[..]);
    assert_eq!(headers, before);
    assert_stale_representation_headers_present(&headers);
}

/// Shared buffered transform lifecycle must strip validators after an actual
/// rewrite and repair Content-Length for the new bytes.
#[tokio::test]
async fn buffered_lifecycle_strips_stale_validators_on_rewrite() {
    let plugin = Arc::new(body_update_plugin()) as Arc<dyn Plugin>;
    let mut ctx = make_ctx();
    let original = br#"{"state":"origin"}"#.to_vec();
    let mut status = 200u16;
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    headers.insert("content-length".to_string(), original.len().to_string());
    headers.insert("x-correlation-id".to_string(), "corr-1".to_string());
    insert_stale_representation_headers(&mut headers);
    stamp_original_response_metadata_for_test(&mut ctx, status, &headers);

    let mut body = bytes::Bytes::from(original.clone());
    let (replaced, rewritten) = transform_buffered_response_body_with_deadline_full_for_test(
        &[plugin],
        &mut ctx,
        &mut status,
        &mut headers,
        &mut body,
        None,
        false,
    )
    .await;

    assert!(!replaced);
    assert!(rewritten);
    assert_ne!(body, original);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap()["state"],
        "public"
    );
    let expected_len = body.len().to_string();
    assert_eq!(
        headers.get("content-length").map(String::as_str),
        Some(expected_len.as_str())
    );
    assert_stale_representation_headers_absent(&headers);
    assert_eq!(
        headers.get("x-correlation-id").map(String::as_str),
        Some("corr-1"),
        "unrelated decorator headers must survive finalize"
    );
}

/// Synthetic short-circuit publication uses the same finalize contract.
#[tokio::test]
async fn synthetic_lifecycle_strips_stale_validators_on_rewrite() {
    let plugin = Arc::new(body_update_plugin()) as Arc<dyn Plugin>;
    let mut ctx = make_ctx();
    let original = br#"{"state":"origin"}"#.to_vec();
    let mut status = 200u16;
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    headers.insert("content-length".to_string(), original.len().to_string());
    insert_stale_representation_headers(&mut headers);

    let mut body = bytes::Bytes::from(original.clone());
    apply_synthetic_response_body_hooks_for_test(
        &[plugin],
        &mut ctx,
        &mut status,
        &mut headers,
        &mut body,
    )
    .await;

    assert_ne!(body, original);
    assert_stale_representation_headers_absent(&headers);
    let expected_len = body.len().to_string();
    assert_eq!(
        headers.get("content-length").map(String::as_str),
        Some(expected_len.as_str())
    );
}

/// Multiple transformer instances preserve configured order; each rewrite that
/// changes bytes re-runs finalize before the next instance.
#[tokio::test]
async fn multiple_transformer_instances_strip_validators_in_order() {
    let first = Arc::new(
        ResponseTransformer::new(&json!({
            "rules": [
                {"operation": "update", "target": "body", "key": "state", "value": "mid"}
            ]
        }))
        .unwrap(),
    ) as Arc<dyn Plugin>;
    let second = Arc::new(
        ResponseTransformer::new(&json!({
            "rules": [
                {"operation": "add", "target": "body", "key": "stage", "value": "final"}
            ]
        }))
        .unwrap(),
    ) as Arc<dyn Plugin>;

    let mut ctx = make_ctx();
    let original = br#"{"state":"origin"}"#.to_vec();
    let mut status = 200u16;
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    headers.insert("content-length".to_string(), original.len().to_string());
    insert_stale_representation_headers(&mut headers);
    stamp_original_response_metadata_for_test(&mut ctx, status, &headers);

    let mut body = bytes::Bytes::from(original.clone());
    let (_, rewritten) = transform_buffered_response_body_with_deadline_full_for_test(
        &[first, second],
        &mut ctx,
        &mut status,
        &mut headers,
        &mut body,
        None,
        false,
    )
    .await;

    assert!(rewritten);
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["state"], "mid");
    assert_eq!(json["stage"], "final");
    assert_stale_representation_headers_absent(&headers);
}

/// Digests present in the merged header+trailer view are removed by finalize;
/// buffered gRPC then retires trailer-channel copies while keeping grpc-status.
#[tokio::test]
async fn trailer_integrity_fields_retired_after_body_rewrite() {
    let plugin = Arc::new(body_update_plugin()) as Arc<dyn Plugin>;
    let mut ctx = make_ctx();
    let original = br#"{"state":"origin"}"#.to_vec();
    let mut status = 200u16;
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    headers.insert("content-length".to_string(), original.len().to_string());
    insert_stale_representation_headers(&mut headers);
    stamp_original_response_metadata_for_test(&mut ctx, status, &headers);

    let mut body = bytes::Bytes::from(original.clone());
    let (_, rewritten) = transform_buffered_response_body_with_deadline_full_for_test(
        &[plugin],
        &mut ctx,
        &mut status,
        &mut headers,
        &mut body,
        None,
        false,
    )
    .await;
    assert!(rewritten);
    assert_stale_representation_headers_absent(&headers);

    let mut trailers = HashMap::new();
    insert_stale_representation_headers(&mut trailers);
    trailers.insert("grpc-status".to_string(), "0".to_string());
    discard_grpc_application_trailers_after_body_rewrite_for_test(&mut headers, &mut trailers, &[]);
    assert_eq!(
        trailers,
        HashMap::from([("grpc-status".to_string(), "0".to_string())]),
        "application trailer digests must be retired; terminal status preserved"
    );
    assert_stale_representation_headers_absent(&headers);
}

/// After a rewrite strips origin ETag / Last-Modified, response_caching must
/// store the cleaned headers so a later If-None-Match for the origin validator
/// cannot produce a conditional 304 for the transformed body.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn response_caching_does_not_revalidate_stripped_origin_etag() {
    let _policy_guard = ferrum_edge::modes::mesh::runtime_overlay_consumers::test_lock();
    let transformer = Arc::new(body_update_plugin()) as Arc<dyn Plugin>;
    let caching = ResponseCaching::new(&json!({
        "ttl_seconds": 60,
        "add_cache_status_header": true
    }))
    .unwrap();

    let path = "/transformed-cache";
    let original = br#"{"state":"origin"}"#.to_vec();
    let mut transform_ctx = make_ctx();
    transform_ctx.path = path.to_string();
    let mut status = 200u16;
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    headers.insert("content-length".to_string(), original.len().to_string());
    headers.insert(
        "cache-control".to_string(),
        "public, max-age=60".to_string(),
    );
    insert_stale_representation_headers(&mut headers);
    stamp_original_response_metadata_for_test(&mut transform_ctx, status, &headers);

    let mut body = bytes::Bytes::from(original.clone());
    let (_, rewritten) = transform_buffered_response_body_with_deadline_full_for_test(
        &[transformer],
        &mut transform_ctx,
        &mut status,
        &mut headers,
        &mut body,
        None,
        false,
    )
    .await;
    assert!(rewritten);
    assert_stale_representation_headers_absent(&headers);

    // Store the post-rewrite representation through the final-body hook.
    let mut store_ctx = make_ctx();
    store_ctx.path = path.to_string();
    store_ctx.matched_proxy = Some(Arc::new(create_test_proxy()));
    // Stand in for the proxy's transport-owned empty-request-body proof, which
    // `response_caching` requires before it may look up or store.
    set_replay_request_body_empty_proven_for_test(&mut store_ctx, true);
    set_response_presentation_policy_digest_for_test(&mut store_ctx, Some([0x51; 32]));
    let mut request_headers = HashMap::new();
    assert!(matches!(
        caching
            .before_proxy(&mut store_ctx, &mut request_headers)
            .await,
        PluginResult::Continue
    ));
    assert!(matches!(
        caching
            .after_proxy(&mut store_ctx, status, &mut headers)
            .await,
        PluginResult::Continue
    ));
    assert!(matches!(
        caching
            .on_final_response_body(&mut store_ctx, status, &headers, &body)
            .await,
        PluginResult::Continue
    ));

    // A client carrying the origin ETag must not receive 304 — that validator
    // never identified the transformed bytes and was not stored.
    let mut hit_ctx = make_ctx();
    hit_ctx.path = path.to_string();
    hit_ctx.matched_proxy = Some(Arc::new(create_test_proxy()));
    set_replay_request_body_empty_proven_for_test(&mut hit_ctx, true);
    set_response_presentation_policy_digest_for_test(&mut hit_ctx, Some([0x51; 32]));
    let mut conditional =
        HashMap::from([("if-none-match".to_string(), "\"origin-v1\"".to_string())]);
    match caching.before_proxy(&mut hit_ctx, &mut conditional).await {
        PluginResult::RejectBinary {
            status_code,
            body: hit_body,
            headers: hit_headers,
        } => {
            assert_eq!(status_code, 200, "must serve the transformed body, not 304");
            assert_eq!(hit_body.as_ref(), &body[..]);
            assert!(
                hit_headers
                    .keys()
                    .all(|key| !key.eq_ignore_ascii_case("etag")),
                "cached entry must not revive the stripped origin ETag"
            );
            assert_eq!(
                hit_headers.get("x-cache-status").map(String::as_str),
                Some("HIT")
            );
        }
        other => panic!("expected cache HIT with transformed body, got {other:?}"),
    }
}

/// Pin that H1/H2 buffered + synthetic paths and H3 buffered / cross-protocol
/// paths all reach the shared finalize contract used above.
#[test]
fn h1_h2_h3_paths_reach_shared_body_transform_finalize() {
    let h1_h2 = include_str!("../../../src/proxy/mod.rs");
    let h3 = include_str!("../../../src/http3/server.rs");
    let h3_cross = include_str!("../../../src/http3/cross_protocol.rs");

    assert!(
        h1_h2.contains("crate::plugins::finalize_response_body_transformation("),
        "H1/H2 buffered/synthetic paths must finalize after a body rewrite"
    );
    assert!(
        h1_h2.contains("transform_buffered_response_body_with_deadline("),
        "H1/H2 buffered path must use the shared transform helper"
    );
    assert!(
        h3.contains("crate::proxy::transform_buffered_response_body_with_deadline("),
        "native H3 buffered path must use the shared transform helper"
    );
    assert!(
        h3_cross
            .matches("crate::proxy::transform_buffered_response_body_with_deadline(")
            .count()
            == 2,
        "both H3 cross-protocol buffered paths must use the shared transform/finalize funnel"
    );
}

// ── Header mutation tracing must never emit configured values ─────────────

fn assert_secret_absent_from_logs(logs: &str, secret: &str) {
    assert!(
        !logs.contains(secret),
        "configured header value must not appear in tracing output: {secret:?}\nlogs:\n{logs}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn test_response_transformer_header_mutations_never_log_configured_values() {
    let cases = [
        (
            "add",
            json!({"operation": "add", "target": "header", "key": "Authorization", "value": "Bearer backend-token-never-log"}),
            HashMap::new(),
            "authorization",
            "Bearer backend-token-never-log",
        ),
        (
            "update",
            json!({"operation": "update", "target": "header", "key": "Set-Cookie", "value": "session=opaque-cookie-never-log"}),
            HashMap::from([("set-cookie".to_string(), "old=discard".to_string())]),
            "set-cookie",
            "session=opaque-cookie-never-log",
        ),
        (
            "api-key add",
            json!({"operation": "add", "target": "header", "key": "X-Api-Key", "value": "api-key-secret-never-log"}),
            HashMap::new(),
            "x-api-key",
            "api-key-secret-never-log",
        ),
        (
            "signature update",
            json!({"operation": "update", "target": "header", "key": "X-Signature", "value": "sha256=sig-never-log"}),
            HashMap::new(),
            "x-signature",
            "sha256=sig-never-log",
        ),
        (
            "custom add",
            json!({"operation": "add", "target": "header", "key": "X-Tenant-Credential", "value": "arbitrary-custom-never-log"}),
            HashMap::new(),
            "x-tenant-credential",
            "arbitrary-custom-never-log",
        ),
    ];

    for (label, rule, mut seed_headers, expected_key, secret) in cases {
        let plugin = ResponseTransformer::new(&json!({ "rules": [rule] })).unwrap();
        let logs = capture_debug_logs_during(|| async {
            let mut ctx = make_ctx();
            let mut headers = std::mem::take(&mut seed_headers);
            let _ = plugin.after_proxy(&mut ctx, 200, &mut headers).await;
            assert_eq!(
                headers.get(expected_key).map(String::as_str),
                Some(secret),
                "{label}: header mutation must still apply"
            );
        })
        .await;
        assert_secret_absent_from_logs(&logs, secret);
        assert!(
            logs.contains("response_transformer:"),
            "{label}: expected transformer debug event, got:\n{logs}"
        );
    }

    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "remove", "target": "header", "key": "Authorization"}
        ]
    }))
    .unwrap();
    let logs = capture_debug_logs_during(|| async {
        let mut ctx = make_ctx();
        let mut headers = HashMap::from([(
            "authorization".to_string(),
            "Bearer existing-token-never-log".to_string(),
        )]);
        let _ = plugin.after_proxy(&mut ctx, 200, &mut headers).await;
        assert!(!headers.contains_key("authorization"));
    })
    .await;
    assert_secret_absent_from_logs(&logs, "Bearer existing-token-never-log");
    assert!(
        logs.contains("response_transformer: removed header authorization"),
        "remove should still emit a name-only diagnostic"
    );
}

// ---------------------------------------------------------------------------
// GHSA-pwcm-6rh8-f2gh — ordinary representations the body transform provably
// declines are released once the backend names their media type, rather than
// collected up to the response ceiling and rejected unread. Ambiguous
// event-stream lookalikes are the fail-closed exception: they remain bounded so
// a substring resemblance cannot grant unbounded SSE treatment.
// ---------------------------------------------------------------------------

fn headers_from(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

#[test]
fn non_transformable_media_types_are_released_after_headers() {
    let plugin = body_update_plugin();
    let ctx = make_ctx();
    assert!(
        plugin.should_buffer_response_body(&ctx),
        "the pre-header vote stays conservative"
    );

    for (content_type, extra) in [
        ("application/octet-stream", Vec::new()),
        ("image/png", Vec::new()),
        ("video/mp4", vec![("content-range", "bytes 0-99/100000000")]),
        ("text/event-stream", Vec::new()),
        // Encoded, but not a JSON document: the transform declines it on media
        // type alone, so nothing was ever going to read these bytes.
        (
            "application/octet-stream",
            vec![("content-encoding", "gzip")],
        ),
        // Framed gRPC satisfies `is_json_content_type` via `+json` but carries
        // length-prefixed frames the transform declines.
        ("application/grpc+json", Vec::new()),
    ] {
        let mut pairs = vec![("content-type", content_type)];
        pairs.extend(extra.iter().copied());
        let response_headers = headers_from(&pairs);
        assert!(
            !plugin.should_buffer_response_body_for_content_type(
                &ctx,
                Some(content_type),
                200,
                &response_headers,
            ),
            "`{content_type}` is declined by the transform and must not be buffered"
        );
    }
}

#[test]
fn json_and_untyped_representations_keep_the_buffered_path() {
    let plugin = body_update_plugin();
    let ctx = make_ctx();

    let json_headers = headers_from(&[("content-type", "application/json")]);
    assert!(plugin.should_buffer_response_body_for_content_type(
        &ctx,
        Some("application/json"),
        200,
        &json_headers,
    ));

    // Encoded JSON stays buffered: releasing opaque wire bytes would forward a
    // representation past a configured redaction instead of failing closed.
    let encoded_json = headers_from(&[
        ("content-type", "application/json"),
        ("content-encoding", "gzip"),
    ]);
    assert!(plugin.should_buffer_response_body_for_content_type(
        &ctx,
        Some("application/json"),
        200,
        &encoded_json,
    ));

    // An ABSENT Content-Type is treated as JSON by the transform, so it must
    // still be inspected.
    let untyped = HashMap::new();
    assert!(plugin.should_buffer_response_body_for_content_type(&ctx, None, 200, &untyped));
}

#[test]
fn a_disabled_or_header_only_instance_never_pins_a_body() {
    // No body rules at all: nothing to collect for.
    let header_only = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "add", "target": "header", "key": "x-demo", "value": "1"}
        ]
    }))
    .unwrap();
    let ctx = make_ctx();
    assert!(!header_only.should_buffer_response_body(&ctx));
    let headers = headers_from(&[("content-type", "application/json")]);
    assert!(!header_only.should_buffer_response_body_for_content_type(
        &ctx,
        Some("application/json"),
        200,
        &headers,
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn response_transform_size_policy_admits_the_exact_boundary() {
    for payload_bytes in [113, 114, 115] {
        let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(
            ResponseTransformer::new(&json!({
                "rules": [{
                    "operation": "add",
                    "target": "body",
                    "key": "padding",
                    "value": "x".repeat(payload_bytes)
                }]
            }))
            .unwrap(),
        )];
        let mut ctx = make_ctx();
        ctx.max_response_body_size_bytes = 128;
        let mut status = 200;
        let mut headers =
            HashMap::from([("content-type".to_string(), "application/json".to_string())]);
        stamp_original_response_metadata_for_test(&mut ctx, status, &headers);
        let mut body = bytes::Bytes::from_static(b"{}");
        let logs = capture_debug_logs_during(|| async {
            let (replaced, _) = transform_buffered_response_body_with_deadline_full_for_test(
                &plugins,
                &mut ctx,
                &mut status,
                &mut headers,
                &mut body,
                None,
                false,
            )
            .await;
            assert_eq!(replaced, payload_bytes > 114);
        })
        .await;
        if payload_bytes <= 114 {
            assert_eq!(status, 200);
            assert_eq!(body.len(), payload_bytes + 14);
            assert!(!logs.contains("WARN"), "{logs}");
        } else {
            assert_eq!(status, 502);
            assert!(logs.contains("produced_bytes_at_least=129"), "{logs}");
        }
    }
}

/// A claimed JSON rewrite that cannot fit the retained ceiling must mark the
/// pending capacity-refusal signal. Ordinary unclaimed / semantic no-op paths
/// must leave that signal clear so the shared transform loop keeps treating
/// them as no-ops (GHSA-pwcm-6rh8-f2gh).
#[tokio::test(flavor = "current_thread")]
async fn claimed_body_rewrite_marks_capacity_refusal_distinct_from_noop() {
    use ferrum_edge::_test_support::{
        response_policy_observability_for_test, stamp_original_response_metadata_for_test,
        take_buffered_response_capacity_refusal_pending_for_test,
        transform_buffered_response_body_with_deadline_full_for_test,
    };

    let amplifying = ResponseTransformer::new(&json!({
        "rules": [
            {
                "operation": "update",
                "target": "body",
                "key": "state",
                "value": "x".repeat(200)
            }
        ]
    }))
    .unwrap();
    let body = br#"{"state":"a"}"#;
    let headers = HashMap::from([("content-type".to_string(), "application/json".to_string())]);

    let mut ctx = make_ctx();
    ctx.max_response_body_size_bytes = 40;
    assert!(
        amplifying
            .transform_response_body_with_context(
                &mut ctx,
                body,
                Some("application/json"),
                &headers,
            )
            .await
            .is_none(),
        "an over-ceiling claimed rewrite must return None"
    );
    assert!(
        take_buffered_response_capacity_refusal_pending_for_test(&mut ctx),
        "capacity refusal must mark the pending transform signal"
    );

    // Non-JSON media types are unclaimed ordinary None — no pending signal.
    let mut noop_ctx = make_ctx();
    noop_ctx.max_response_body_size_bytes = 40;
    assert!(
        amplifying
            .transform_response_body_with_context(
                &mut noop_ctx,
                b"<html></html>",
                Some("text/html"),
                &HashMap::from([("content-type".to_string(), "text/html".to_string())]),
            )
            .await
            .is_none()
    );
    assert!(
        !take_buffered_response_capacity_refusal_pending_for_test(&mut noop_ctx),
        "ordinary unclaimed None must not mark a capacity refusal"
    );

    // Full buffered lifecycle must install the deterministic HTTP policy terminal
    // rather than forwarding the original body after a claimed refusal.
    let plugin = Arc::new(amplifying) as Arc<dyn Plugin>;
    let mut loop_ctx = make_ctx();
    loop_ctx.max_response_body_size_bytes = 40;
    loop_ctx.matched_proxy = Some(Arc::new(create_test_proxy()));
    let mut status = 200u16;
    let mut loop_headers = HashMap::from([
        ("content-type".to_string(), "application/json".to_string()),
        ("content-length".to_string(), body.len().to_string()),
    ]);
    stamp_original_response_metadata_for_test(&mut loop_ctx, status, &loop_headers);
    let mut body_buf = bytes::Bytes::from(body.to_vec());
    let logs = capture_debug_logs_during(|| async {
        let (replaced, _) = transform_buffered_response_body_with_deadline_full_for_test(
            &[plugin],
            &mut loop_ctx,
            &mut status,
            &mut loop_headers,
            &mut body_buf,
            None,
            false,
        )
        .await;
        assert!(replaced);
    })
    .await;
    assert_eq!(status, 502);
    assert_eq!(
        &body_buf[..],
        br#"{"error":"Response body too large","limit":40}"#,
    );
    assert_eq!(loop_headers["x-gateway-error"], "overload");
    assert_eq!(
        response_policy_observability_for_test(&loop_ctx, status),
        (
            Some(ferrum_edge::retry::ErrorClass::DispatchPolicyRejected),
            Some("overload"),
        )
    );
    let warnings: Vec<_> = logs.lines().filter(|line| line.contains("WARN")).collect();
    assert!(warnings.len() <= 1, "{logs}");
    let rejection = logs
        .lines()
        .find(|line| line.contains("DEBUG") && line.contains("produced_bytes_at_least="))
        .expect("each refusal retains its debug diagnostic");
    assert!(rejection.contains("response_transformer"), "{logs}");
    assert!(rejection.contains("proxy_id="), "{logs}");
    assert!(rejection.contains("produced_bytes_at_least=210"), "{logs}");
    assert!(rejection.contains("ceiling=40"), "{logs}");
    assert!(
        !logs.contains(&"x".repeat(200)),
        "payload must not be logged"
    );
    assert!(
        !take_buffered_response_capacity_refusal_pending_for_test(&mut loop_ctx),
        "the shared transform loop must consume the pending signal"
    );
}

#[test]
fn cookie_rename_is_refused_in_both_directions() {
    for (source, destination) in [
        ("Set-Cookie", "X-Cookie"),
        ("X-Cookie", "SET-COOKIE"),
        ("set-cookie", "set-cookie"),
    ] {
        let error = ResponseTransformer::new(&json!({"rules": [{
            "target": "header", "operation": "rename", "key": source, "new_key": destination
        }]}))
        .err()
        .expect("cookie rename must fail before any response is processed");
        assert!(error.contains("rule[0]"));
        assert!(error.contains("set-cookie"));
    }
}

#[tokio::test]
async fn ordinary_response_rename_preserves_all_cookie_values() {
    let plugin = ResponseTransformer::new(&json!({"rules": [{
        "target": "header", "operation": "rename", "key": "x-old", "new_key": "x-new"
    }]}))
    .unwrap();
    for cookies in [None, Some("one=1"), Some("one=1\ntwo=2\nthree=3")] {
        let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/".into());
        let mut headers = HashMap::from([("x-old".to_string(), "value".to_string())]);
        if let Some(cookies) = cookies {
            headers.insert("set-cookie".to_string(), cookies.to_string());
        }
        assert!(matches!(
            plugin.after_proxy(&mut ctx, 200, &mut headers).await,
            PluginResult::Continue
        ));
        assert_eq!(headers.get("set-cookie").map(String::as_str), cookies);
        assert_eq!(headers.get("x-new").map(String::as_str), Some("value"));
        assert!(!headers.contains_key("x-old"));
    }
}

// ---------------------------------------------------------------------------
// Issue #5107 — the gRPC-Web trailer-retention exception is REQUEST-qualified.
// An unrelated static header rule beside a JSON body rule must not withhold an
// ordinary SSE or binary response until origin EOF.
// ---------------------------------------------------------------------------

fn mixed_header_and_body_plugin() -> ResponseTransformer {
    ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "update", "target": "header", "key": "X-Audit", "value": "yes"},
            {"operation": "update", "target": "body", "key": "state", "value": "changed"}
        ]
    }))
    .unwrap()
}

/// A context `grpc_web` has actually translated, built exactly as the plugin
/// builds it on the request path.
async fn translated_grpc_web_ctx() -> RequestContext {
    use ferrum_edge::plugins::grpc_web::{GrpcWebPlugin, request_is_grpc_web_translated};

    let grpc_web = GrpcWebPlugin::new(&json!({})).unwrap();
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/pkg.Service/Watch".to_string(),
    );
    ctx.headers.insert(
        "content-type".to_string(),
        "application/grpc-web+proto".to_string(),
    );
    assert!(matches!(
        grpc_web.on_request_received(&mut ctx).await,
        PluginResult::Continue
    ));
    let mut outgoing = ctx.headers.clone();
    assert!(matches!(
        grpc_web.before_proxy(&mut ctx, &mut outgoing).await,
        PluginResult::Continue
    ));
    assert!(request_is_grpc_web_translated(&ctx));
    ctx
}

#[test]
fn a_mixed_header_and_body_instance_releases_ordinary_non_json_responses() {
    let mixed = mixed_header_and_body_plugin();
    let body_only = body_update_plugin();
    let ctx = make_ctx();

    for content_type in [
        "text/event-stream",
        "text/event-stream; charset=utf-8",
        "application/octet-stream",
        "image/png",
        "video/mp4",
        "application/grpc+json",
    ] {
        let response_headers = headers_from(&[("content-type", content_type)]);
        assert!(
            !body_only.should_buffer_response_body_for_content_type(
                &ctx,
                Some(content_type),
                200,
                &response_headers,
            ),
            "control: the body-only instance already releases `{content_type}`"
        );
        assert!(
            !mixed.should_buffer_response_body_for_content_type(
                &ctx,
                Some(content_type),
                200,
                &response_headers,
            ),
            "an unrelated header rule must not withhold `{content_type}`"
        );
    }
}

#[test]
fn a_mixed_instance_still_buffers_json_and_untyped_responses() {
    let mixed = mixed_header_and_body_plugin();
    let ctx = make_ctx();

    let json_headers = headers_from(&[("content-type", "application/json")]);
    assert!(mixed.should_buffer_response_body_for_content_type(
        &ctx,
        Some("application/json"),
        200,
        &json_headers,
    ));
    assert!(mixed.should_buffer_response_body_for_content_type(&ctx, None, 200, &HashMap::new()));

    // Ambiguous event-stream lookalikes remain bounded.
    for content_type in [
        "application/json; profile=event-stream",
        "text/event-stream-like",
    ] {
        let response_headers = headers_from(&[("content-type", content_type)]);
        assert!(
            mixed.should_buffer_response_body_for_content_type(
                &ctx,
                Some(content_type),
                200,
                &response_headers,
            ),
            "ambiguous media type must stay buffered: {content_type}"
        );
    }
}

#[tokio::test]
async fn translated_grpc_web_still_retains_the_buffered_trailer_policy() {
    let mixed = mixed_header_and_body_plugin();
    let ctx = translated_grpc_web_ctx().await;

    assert!(
        mixed.requires_buffered_grpc_web_trailer_policy(&ctx),
        "the capability answer is unchanged for a translated request"
    );
    for content_type in ["application/grpc-web+proto", "text/event-stream"] {
        let response_headers = headers_from(&[("content-type", content_type)]);
        assert!(
            mixed.should_buffer_response_body_for_content_type(
                &ctx,
                Some(content_type),
                200,
                &response_headers,
            ),
            "a translated gRPC-Web response keeps the buffered view: {content_type}"
        );
    }
}

#[tokio::test]
async fn a_route_override_only_instance_is_also_request_qualified() {
    use ferrum_edge::plugins::utils::route_header_transform::{
        RouteHeaderTransformOp, RouteHeaderTransformRule,
    };

    let plugin = body_update_plugin();
    let route_rules = vec![RouteHeaderTransformRule {
        operation: RouteHeaderTransformOp::Update,
        key: "x-route".to_string(),
        value: Some("yes".to_string()),
    }];
    let published = Some(Arc::new(route_rules));

    let mut ordinary = make_ctx();
    ordinary.route_override_response_transform = published.clone();
    let sse = headers_from(&[("content-type", "text/event-stream")]);
    assert!(
        !plugin.should_buffer_response_body_for_content_type(
            &ordinary,
            Some("text/event-stream"),
            200,
            &sse,
        ),
        "a route override on an ordinary request must not withhold SSE"
    );

    let mut translated = translated_grpc_web_ctx().await;
    translated.route_override_response_transform = published;
    let grpc_web = "application/grpc-web+proto";
    let framed = headers_from(&[("content-type", grpc_web)]);
    assert!(plugin.should_buffer_response_body_for_content_type(
        &translated,
        Some(grpc_web),
        200,
        &framed,
    ));
}

#[test]
fn the_shared_response_refinement_streams_a_mixed_instance_event_stream() {
    use ferrum_edge::_test_support::refine_stream_response_for_content_type_for_test;

    let proxy = create_test_proxy();
    let ctx = make_ctx();
    let mixed: Vec<Arc<dyn Plugin>> = vec![Arc::new(mixed_header_and_body_plugin())];

    let sse = headers_from(&[("content-type", "text/event-stream")]);
    let streams = refine_stream_response_for_content_type_for_test(&proxy, &mixed, &ctx, 200, &sse);
    assert!(streams, "an ordinary SSE response must be released");

    let json_headers = headers_from(&[("content-type", "application/json")]);
    let buffers =
        refine_stream_response_for_content_type_for_test(&proxy, &mixed, &ctx, 200, &json_headers);
    assert!(!buffers, "a JSON response is still collected");
}

// ---------------------------------------------------------------------------
// Issue #5108 — body rules reject operation-incompatible `new_key` by PRESENCE.
// ---------------------------------------------------------------------------

#[test]
fn response_body_rules_reject_explicitly_null_new_key() {
    for operation in ["add", "update", "remove"] {
        let mut rule = json!({
            "operation": operation,
            "target": "body",
            "key": "v",
            "new_key": null
        });
        if operation != "remove" {
            rule["value"] = json!(1);
        }
        let error = ResponseTransformer::new(&json!({"rules": [rule]}))
            .err()
            .expect("an explicit null new_key must fail admission");
        let needle = if operation == "remove" {
            "must not be set for body `remove`".to_string()
        } else {
            format!("must not be set for body {operation:?}")
        };
        assert!(error.contains("`new_key`"), "got: {error}");
        assert!(error.contains(&needle), "got: {error}");
    }
}

#[test]
fn response_body_rules_keep_explicit_null_as_a_value() {
    for operation in ["add", "update"] {
        let config = json!({
            "rules": [
                {"operation": operation, "target": "body", "key": "v", "value": null}
            ]
        });
        assert!(ResponseTransformer::new(&config).is_ok(), "{operation}");
    }
}

#[test]
fn a_null_response_body_rename_target_is_still_missing() {
    let config = json!({
        "rules": [{"operation": "rename", "target": "body", "key": "a", "new_key": null}]
    });
    let error = ResponseTransformer::new(&config)
        .err()
        .expect("rename without a new_key must fail");
    assert!(error.contains("requires a `new_key`"), "got: {error}");
}

#[test]
fn configuration_diagnostics_keep_schema_and_withhold_supplied_values() {
    let token = "'\"`UNREGISTERED_TRAFFIC_TOKEN\\tail";
    for (config, field, reason) in [
        (
            json!({"rules": [{"target": token}]}),
            "`rule[0]`",
            "unknown `target`",
        ),
        (
            json!({"rules": [{"target": "header", "operation": token}]}),
            "`operation`",
            "unknown",
        ),
        (
            json!({"rules": [{"target": "body", "operation": token}]}),
            "`rule[0]`",
            "unknown body `operation`",
        ),
        (
            json!({"rules": [{"target": "body", "operation": "rename", "key": format!("{token}.0"), "new_key": token}]}),
            "`key` or `new_key`",
            "does not support array indices",
        ),
        (
            json!({"rules": [{token: true}]}),
            "`config.rules[0]`",
            "unknown configuration key",
        ),
        (
            json!({"rules": [{"target": true}]}),
            "`target`",
            "must be a string",
        ),
    ] {
        let error = ferrum_edge::plugins::validate_plugin_config("response_transformer", &config)
            .expect_err("invalid configuration must still be rejected");
        let rendered = ferrum_edge::startup::render_startup_error(anyhow::anyhow!(error), &[]);
        assert!(rendered.contains(field), "{rendered}");
        assert!(rendered.contains(reason), "{rendered}");
        for withheld in ["UNREGISTERED_TRAFFIC_TOKEN", "918273641", "true", "false"] {
            assert!(!rendered.contains(withheld), "{withheld}: {rendered}");
        }
    }
}

// ── Backend number lexeme preservation (issue #7149) ─────────────────────

/// Parse a JSON object into its members' raw lexemes, so assertions compare
/// the exact bytes the client receives rather than two values already rounded
/// through the same `serde_json::Value` representation.
fn raw_response_members(body: &[u8]) -> HashMap<String, String> {
    let members: HashMap<String, Box<serde_json::value::RawValue>> =
        serde_json::from_slice(body).expect("transformed body is a JSON object");
    members
        .into_iter()
        .map(|(name, raw)| (name, raw.get().to_string()))
        .collect()
}

#[tokio::test]
async fn response_body_rewrite_preserves_backend_number_lexemes_exactly() {
    let plugin = ResponseTransformer::new(&json!({
        "rules": [{"operation": "remove", "target": "body", "key": "debug"}]
    }))
    .unwrap();
    let body = br#"{"id":18446744073709551617,"neg":-9223372036854775809,"pi":3.14159265358979323846264338327950288,"price":1.50,"tiny":2.5e-3,"zero":-0,"plain":42,"nested":[1.10,{"x":123456789012345678901234567890}],"debug":true}"#;
    let out = plugin
        .transform_response_body(body, Some("application/json"), &HashMap::new())
        .await
        .expect("the remove rule rewrites the body");
    let members = raw_response_members(&out);
    assert!(!members.contains_key("debug"));
    assert_eq!(members["id"], "18446744073709551617");
    assert_eq!(members["neg"], "-9223372036854775809");
    assert_eq!(members["pi"], "3.14159265358979323846264338327950288");
    assert_eq!(members["price"], "1.50");
    assert_eq!(members["tiny"], "2.5e-3");
    assert_eq!(members["zero"], "-0");
    assert_eq!(members["plain"], "42");
    assert_eq!(
        members["nested"],
        r#"[1.10,{"x":123456789012345678901234567890}]"#
    );
}

#[tokio::test]
async fn response_body_rename_and_update_keep_number_lexemes_where_they_land() {
    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "rename", "target": "body", "key": "amount", "new_key": "total"},
            {"operation": "update", "target": "body", "key": "rate", "value": 5}
        ]
    }))
    .unwrap();
    let body = br#"{"amount":1.000000000000000000001,"rate":0.30000000000000000000001,"keep":98765432109876543210}"#;
    let out = plugin
        .transform_response_body(body, Some("application/json"), &HashMap::new())
        .await
        .expect("rename + update rewrite the body");
    let members = raw_response_members(&out);
    assert!(!members.contains_key("amount"));
    assert_eq!(members["total"], "1.000000000000000000001");
    assert_eq!(
        members["rate"], "5",
        "an overwritten number takes the rule value"
    );
    assert_eq!(members["keep"], "98765432109876543210");
}

/// The lexeme-preserving rewrite still serializes through the retained
/// ceiling: output exactly at the ceiling passes, one byte over is refused.
#[tokio::test(flavor = "current_thread")]
async fn response_lexeme_preserving_rewrite_honours_the_retained_ceiling() {
    use ferrum_edge::_test_support::take_buffered_response_capacity_refusal_pending_for_test;

    let plugin = ResponseTransformer::new(&json!({
        "rules": [{"operation": "remove", "target": "body", "key": "debug"}]
    }))
    .unwrap();
    // The removed key comes first: removal must keep the remaining members in
    // order (preserve_order's plain `Map::remove` swap-removed them). The kept
    // keys are already sorted, so the bytes hold for a sorted map too.
    let body = br#"{"debug":true,"id":18446744073709551617,"price":1.50}"#;
    let expected = br#"{"id":18446744073709551617,"price":1.50}"#;
    let headers = HashMap::from([("content-type".to_string(), "application/json".to_string())]);

    let mut ctx = make_ctx();
    ctx.max_response_body_size_bytes = expected.len();
    let out = plugin
        .transform_response_body_with_context(&mut ctx, body, Some("application/json"), &headers)
        .await
        .expect("output exactly at the ceiling passes");
    assert_eq!(out.as_slice(), expected.as_slice());
    assert!(!take_buffered_response_capacity_refusal_pending_for_test(
        &mut ctx
    ));

    let mut ctx = make_ctx();
    ctx.max_response_body_size_bytes = expected.len() - 1;
    assert!(
        plugin
            .transform_response_body_with_context(
                &mut ctx,
                body,
                Some("application/json"),
                &headers,
            )
            .await
            .is_none(),
        "an over-ceiling lexeme-preserving rewrite must be refused"
    );
    assert!(take_buffered_response_capacity_refusal_pending_for_test(
        &mut ctx
    ));
}

// ---------------------------------------------------------------------------
// GHSA-pq95-952r-2x32: duplicate-member and BOM-prefixed JSON response bodies.
// ---------------------------------------------------------------------------

fn sensitive_field_redactor() -> ResponseTransformer {
    ResponseTransformer::new(&json!({"rules": [
        {"operation": "remove", "target": "body", "key": "account.ssn"},
        {"operation": "rename", "target": "body", "key": "account.secret", "new_key": "account.redacted"}
    ]}))
    .unwrap()
}

fn json_response_headers() -> HashMap<String, String> {
    HashMap::from([("content-type".to_string(), "application/json".to_string())])
}

/// Response bodies whose JSON objects repeat a member name, including an
/// escaped spelling of the same name and a document past the screen's depth
/// budget. Every one holds a value a `remove` or `rename` rule targets.
fn ambiguous_response_bodies() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        (
            "duplicate ancestor",
            br#"{"account":{"ssn":"hunter2","secret":"hunter2"},"account":{"id":1}}"#.to_vec(),
        ),
        (
            "escaped duplicate ancestor",
            br#"{"account":{"ssn":"hunter2"},"\u0061ccount":{"id":1}}"#.to_vec(),
        ),
        (
            "escaped duplicate leaf",
            br#"{"account":{"ssn":"hunter2","\u0073sn":"x"}}"#.to_vec(),
        ),
        (
            "well-formed but deeper than serde_json can materialize",
            [
                br#"{"account":{"ssn":"hunter2"},"deep":"#.as_slice(),
                "[".repeat(200).as_bytes(),
                "]".repeat(200).as_bytes(),
                b"}".as_slice(),
            ]
            .concat(),
        ),
        (
            "BOM-prefixed and deeper than serde_json can materialize",
            [
                b"\xEF\xBB\xBF".as_slice(),
                br#"{"account":{"ssn":"hunter2"},"deep":"#.as_slice(),
                "[".repeat(200).as_bytes(),
                "]".repeat(200).as_bytes(),
                b"}".as_slice(),
            ]
            .concat(),
        ),
        (
            "screen depth budget exhausted",
            [
                br#"{"account":{"ssn":"hunter2"},"deep":"#.as_slice(),
                "[".repeat(300).as_bytes(),
                "]".repeat(300).as_bytes(),
                b"}".as_slice(),
            ]
            .concat(),
        ),
    ]
}

#[tokio::test]
async fn ambiguous_json_response_is_refused_in_the_final_client_visible_phase() {
    let plugin = sensitive_field_redactor();
    let headers = json_response_headers();
    for (case, body) in ambiguous_response_bodies() {
        let mut ctx = make_ctx();
        assert!(!plugin.enforces_final_client_visible_response_body(&ctx));
        assert!(
            plugin
                .transform_response_body_with_context(
                    &mut ctx,
                    &body,
                    Some("application/json"),
                    &headers
                )
                .await
                .is_none(),
            "{case}: the transform must not rewrite an ambiguous document"
        );
        assert!(
            plugin.enforces_final_client_visible_response_body(&ctx),
            "{case}: the refusal must enrol the final client-visible phase"
        );
        match plugin
            .finalize_client_visible_response_body(&mut ctx, 200, &headers, &body)
            .await
        {
            PluginResult::Reject {
                status_code, body, ..
            } => {
                assert_eq!(status_code, 502, "{case}");
                assert!(!body.contains("hunter2"), "{case}");
            }
            other => panic!("{case}: expected a 502 refusal, got {other:?}"),
        }
        assert!(
            !plugin.enforces_final_client_visible_response_body(&ctx),
            "{case}: the refusal is consumed once"
        );
    }
}

/// The real buffered backend funnel (the body phase the H1/H2, buffered gRPC,
/// native H3, and H3 bridge paths share) never publishes the ambiguous bytes.
#[tokio::test]
async fn ambiguous_json_backend_response_is_replaced_not_forwarded() {
    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(sensitive_field_redactor())];
    for content_type in [Some("application/json"), None] {
        for (case, original) in ambiguous_response_bodies() {
            let mut ctx = make_ctx();
            let mut status = 200;
            let mut headers = HashMap::new();
            if let Some(content_type) = content_type {
                headers.insert("content-type".to_string(), content_type.to_string());
            }
            let mut body = bytes::Bytes::from(original);
            stamp_original_response_metadata_for_test(&mut ctx, status, &headers);
            let (replaced, _) = transform_buffered_response_body_with_deadline_full_for_test(
                &plugins,
                &mut ctx,
                &mut status,
                &mut headers,
                &mut body,
                None,
                false,
            )
            .await;
            assert!(replaced, "{case} ({content_type:?}): must be replaced");
            assert_eq!(status, 502, "{case} ({content_type:?})");
            let rendered = String::from_utf8_lossy(&body);
            assert!(
                !rendered.contains("hunter2"),
                "{case} ({content_type:?}): protected value forwarded: {rendered}"
            );
            // A document past `serde_json`'s own recursion limit is already
            // refused by the shared representation gate before any transform
            // runs; every other case reaches this plugin's own refusal.
            let gate_reason =
                ferrum_edge::_test_support::representation_rejection_reason_for_test(&ctx);
            assert!(
                rendered.contains("duplicate JSON object member names")
                    || gate_reason == Some("unparseable_document"),
                "{case} ({content_type:?}): {rendered}"
            );
        }
    }
}

/// The synthetic / short-circuit lifecycle runs the same final phase.
#[tokio::test]
async fn ambiguous_json_synthetic_response_is_replaced_not_forwarded() {
    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(sensitive_field_redactor())];
    let mut ctx = make_ctx();
    let mut status = 200;
    let mut headers = json_response_headers();
    let mut body =
        bytes::Bytes::from_static(br#"{"account":{"ssn":"hunter2"},"account":{"id":1}}"#);
    apply_synthetic_response_body_hooks_for_test(
        &plugins,
        &mut ctx,
        &mut status,
        &mut headers,
        &mut body,
    )
    .await;
    assert_eq!(status, 502);
    assert!(!String::from_utf8_lossy(&body).contains("hunter2"));
}

/// A BOM-prefixed document has its `remove` and `rename` rules applied by the
/// enforcer; the rewrite carries no BOM. (On the buffered lifecycle the shared
/// representation gate still refuses a BOM-prefixed claimed body first.)
#[tokio::test]
async fn bom_prefixed_json_response_has_remove_and_rename_applied() {
    let plugin = sensitive_field_redactor();
    let mut ctx = make_ctx();
    let body = [
        b"\xEF\xBB\xBF".as_slice(),
        br#"{"account":{"ssn":"hunter2","secret":"s3","id":1}}"#.as_slice(),
    ]
    .concat();
    let rewritten = plugin
        .transform_response_body_with_context(
            &mut ctx,
            &body,
            Some("application/json"),
            &json_response_headers(),
        )
        .await
        .expect("a BOM-prefixed document must be rewritten");
    assert!(!rewritten.starts_with(b"\xEF\xBB\xBF"));
    let rewritten: serde_json::Value = serde_json::from_slice(&rewritten).unwrap();
    assert_eq!(rewritten, json!({"account": {"id": 1, "redacted": "s3"}}));
    assert!(!plugin.enforces_final_client_visible_response_body(&ctx));
}

/// Bytes that are not JSON at all keep their existing behavior: unchanged and
/// no refusal from this plugin.
#[tokio::test]
async fn non_json_response_body_is_left_unchanged_without_refusal() {
    let plugin = sensitive_field_redactor();
    for (content_type, body) in [
        (None, b"ssn=hunter2&ssn=x".as_slice()),
        (
            Some("application/json"),
            br#"{"account":{"ssn":"hunter2"},"account":"#.as_slice(),
        ),
        (Some("text/plain"), br#"{"a":1,"a":2}"#.as_slice()),
    ] {
        let mut ctx = make_ctx();
        assert!(
            plugin
                .transform_response_body_with_context(&mut ctx, body, content_type, &HashMap::new())
                .await
                .is_none()
        );
        assert!(
            !plugin.enforces_final_client_visible_response_body(&ctx),
            "{content_type:?}: no refusal for a body the rules never parse"
        );
    }
}

/// An instance with only header rules does not screen response bodies.
#[tokio::test]
async fn header_only_response_transformer_does_not_screen_bodies() {
    let plugin = ResponseTransformer::new(&json!({"rules": [
        {"operation": "add", "target": "header", "key": "x-tagged", "value": "1"}
    ]}))
    .unwrap();
    let mut ctx = make_ctx();
    assert!(
        plugin
            .transform_response_body_with_context(
                &mut ctx,
                br#"{"account":{"ssn":"hunter2"},"account":{}}"#,
                Some("application/json"),
                &json_response_headers(),
            )
            .await
            .is_none()
    );
    assert!(!plugin.enforces_final_client_visible_response_body(&ctx));
}

/// A representation retained (for example a Redis-persisted idempotent replay)
/// before body rules refused ambiguous documents must no longer match the
/// current presentation policy, so it takes the superseded-policy path instead
/// of being served (GHSA-pq95-952r-2x32).
#[test]
fn presentation_digest_retires_the_pre_ambiguity_policy_domain() {
    for config in [
        json!({"rules": [{"operation": "remove", "target": "body", "key": "account.ssn"}]}),
        json!({"rules": [{"operation": "add", "target": "header", "key": "x-a", "value": "1"}]}),
    ] {
        let current = match ResponseTransformer::new(&config)
            .unwrap()
            .response_presentation_policy()
        {
            Some(ferrum_edge::plugins::ResponsePresentationPolicy::Static(digest)) => digest,
            other => panic!("expected a static presentation policy, got {other:?}"),
        };
        let previous = ferrum_edge::plugins::utils::policy_digest::static_config_digest(
            "ferrum.plugin.response_transformer.static.v1",
            &config,
        );
        assert_ne!(
            current, previous,
            "replays stored under the pre-fix body-rule semantics must be refused"
        );
    }
}

/// The refusal belongs to the instance whose body rules produced it: a
/// header-only sibling never enrols in the final phase for it, and the
/// producer consumes it once.
#[tokio::test]
async fn ambiguous_response_refusal_is_bound_to_its_producing_instance() {
    let header_only = ResponseTransformer::new(&json!({"rules": [
        {"operation": "add", "target": "header", "key": "x-tagged", "value": "1"}
    ]}))
    .unwrap();
    let producer = sensitive_field_redactor();
    let headers = json_response_headers();
    let body = br#"{"account":{"ssn":"hunter2"},"account":{"id":1}}"#;

    let mut ctx = make_ctx();
    for plugin in [&header_only, &producer] {
        assert!(
            plugin
                .transform_response_body_with_context(
                    &mut ctx,
                    body,
                    Some("application/json"),
                    &headers
                )
                .await
                .is_none()
        );
    }
    assert!(!header_only.enforces_final_client_visible_response_body(&ctx));
    assert!(matches!(
        header_only
            .finalize_client_visible_response_body(&mut ctx, 200, &headers, body)
            .await,
        PluginResult::Continue
    ));
    assert!(producer.enforces_final_client_visible_response_body(&ctx));
    assert!(matches!(
        producer
            .finalize_client_visible_response_body(&mut ctx, 200, &headers, body)
            .await,
        PluginResult::Reject {
            status_code: 502,
            ..
        }
    ));
    assert!(!producer.enforces_final_client_visible_response_body(&ctx));

    // A mixed chain through the real funnel still never publishes the bytes.
    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(header_only), Arc::new(producer)];
    let mut ctx = make_ctx();
    let mut status = 200;
    let mut headers = json_response_headers();
    let mut published = bytes::Bytes::from_static(body);
    stamp_original_response_metadata_for_test(&mut ctx, status, &headers);
    let (replaced, _) = transform_buffered_response_body_with_deadline_full_for_test(
        &plugins,
        &mut ctx,
        &mut status,
        &mut headers,
        &mut published,
        None,
        false,
    )
    .await;
    assert!(replaced);
    assert_eq!(status, 502);
    assert!(!String::from_utf8_lossy(&published).contains("hunter2"));
}

/// An inspection-stage policy that replaces the response with a JSON error
/// document of its own (here one repeating a member and carrying a value a body
/// rule targets).
struct InspectionReplacer;

#[async_trait::async_trait]
impl Plugin for InspectionReplacer {
    fn name(&self) -> &str {
        "inspection_replacer"
    }

    fn requires_response_body_buffering(&self) -> bool {
        true
    }

    async fn on_response_body(
        &self,
        _ctx: &mut RequestContext,
        _response_status: u16,
        _response_headers: &mut HashMap<String, String>,
        _body: &[u8],
    ) -> PluginResult {
        PluginResult::Reject {
            status_code: 403,
            body: r#"{"account":{"ssn":"hunter2"},"account":{"id":1}}"#.to_string(),
            headers: json_response_headers(),
        }
    }
}

/// The transform still runs over a gateway terminal an inspection hook
/// installed, and the ordinary final sweep stays closed for it; a refusal the
/// transform staged there must still be discharged (and cleared) on both
/// funnels, never published.
#[tokio::test]
async fn ambiguous_inspection_replacement_is_refused_on_both_funnels() {
    let redactor = Arc::new(sensitive_field_redactor());

    // Backend funnel: the body is the gateway-generated replacement.
    let plugins: Vec<Arc<dyn Plugin>> = vec![redactor.clone() as Arc<dyn Plugin>];
    let mut ctx = make_ctx();
    let mut status = 403;
    let mut headers = json_response_headers();
    let mut body =
        bytes::Bytes::from_static(br#"{"account":{"ssn":"hunter2"},"account":{"id":1}}"#);
    let (replaced, _) = transform_buffered_response_body_with_deadline_full_for_test(
        &plugins,
        &mut ctx,
        &mut status,
        &mut headers,
        &mut body,
        None,
        true,
    )
    .await;
    assert!(
        replaced,
        "backend funnel: the staged refusal must replace it"
    );
    assert_eq!(status, 502);
    assert!(!String::from_utf8_lossy(&body).contains("hunter2"));
    assert!(
        !redactor.has_staged_response_body_transform_refusal(&ctx),
        "backend funnel: the staged refusal is consumed"
    );

    // Synthetic funnel: an inspection hook replaces a synthetic success before
    // the semantic transforms run.
    let plugins: Vec<Arc<dyn Plugin>> = vec![
        Arc::new(InspectionReplacer) as Arc<dyn Plugin>,
        redactor.clone() as Arc<dyn Plugin>,
    ];
    let mut ctx = make_ctx();
    let mut status = 200;
    let mut headers = json_response_headers();
    let mut body = bytes::Bytes::from_static(br#"{"ok":true}"#);
    apply_synthetic_response_body_hooks_for_test(
        &plugins,
        &mut ctx,
        &mut status,
        &mut headers,
        &mut body,
    )
    .await;
    assert_eq!(
        status,
        502,
        "synthetic funnel: {:?}",
        String::from_utf8_lossy(&body)
    );
    assert!(!String::from_utf8_lossy(&body).contains("hunter2"));
    assert!(
        !redactor.has_staged_response_body_transform_refusal(&ctx),
        "synthetic funnel: the staged refusal is consumed"
    );
}

/// Issue #7652: body rules never run on a `HEAD` response, so the backend's
/// `Content-Length` describes the untransformed document while a `GET`
/// returns the rewritten one. The header hook drops the field on `HEAD`
/// whenever body rules are configured.
#[tokio::test]
async fn head_drops_backend_content_length_when_body_rules_apply() {
    let plugin = ResponseTransformer::new(&json!({
        "rules": [
            {"operation": "add", "target": "body", "key": "added_by_gateway", "value": "x"}
        ]
    }))
    .unwrap();

    for content_type in [Some("application/json"), None] {
        let mut ctx = make_ctx();
        ctx.method = "HEAD".to_string();
        let mut headers = HashMap::new();
        headers.insert("content-length".to_string(), "25".to_string());
        if let Some(ct) = content_type {
            headers.insert("content-type".to_string(), ct.to_string());
        }
        assert!(matches!(
            plugin.after_proxy(&mut ctx, 200, &mut headers).await,
            PluginResult::Continue
        ));
        assert!(
            !headers.contains_key("content-length"),
            "HEAD under body rules must not keep the untransformed length ({content_type:?}): {headers:?}"
        );

        // The preflight simulation mirrors the real hook.
        let mut simulated = HashMap::from([("content-length".to_string(), "25".to_string())]);
        if let Some(ct) = content_type {
            simulated.insert("content-type".to_string(), ct.to_string());
        }
        plugin.simulate_after_proxy_response_headers(&mut make_head_ctx(), &mut simulated);
        assert!(!simulated.contains_key("content-length"), "{simulated:?}");
    }

    // A declared non-JSON type is dropped too: a later instance or the route
    // override can still rewrite `Content-Type` to JSON before a GET's body
    // rules run, so the length is not predictable from this hook. The field
    // name is matched case-insensitively.
    let mut ctx = make_head_ctx();
    let mut headers = HashMap::from([
        ("Content-Length".to_string(), "25".to_string()),
        ("content-type".to_string(), "text/plain".to_string()),
    ]);
    plugin.after_proxy(&mut ctx, 200, &mut headers).await;
    assert!(
        !headers
            .keys()
            .any(|k| k.eq_ignore_ascii_case("content-length")),
        "{headers:?}"
    );

    // A synthetic / short-circuit response (serverless terminate, cache
    // replay, plugin rejection) keeps the length the gateway derived from the
    // body it holds; removing it would make the synthetic finalizer send 0.
    let mut ctx = make_head_ctx();
    ctx.metadata
        .insert("ferrum:rejection_response".to_string(), "true".to_string());
    let mut headers = HashMap::from([
        ("content-length".to_string(), "61".to_string()),
        ("content-type".to_string(), "application/json".to_string()),
    ]);
    plugin.after_proxy(&mut ctx, 200, &mut headers).await;
    assert_eq!(
        headers.get("content-length").map(String::as_str),
        Some("61")
    );

    // GET is untouched by the header hook: the body path recomputes it.
    let mut ctx = make_ctx();
    let mut headers = HashMap::from([
        ("content-length".to_string(), "25".to_string()),
        ("content-type".to_string(), "application/json".to_string()),
    ]);
    plugin.after_proxy(&mut ctx, 200, &mut headers).await;
    assert_eq!(
        headers.get("content-length").map(String::as_str),
        Some("25")
    );

    // Header-only rule sets keep the HEAD length: the representation is unchanged.
    let header_only = ResponseTransformer::new(&json!({
        "rules": [{"operation": "add", "target": "header", "key": "x-a", "value": "1"}]
    }))
    .unwrap();
    let mut ctx = make_head_ctx();
    let mut headers = HashMap::from([
        ("content-length".to_string(), "25".to_string()),
        ("content-type".to_string(), "application/json".to_string()),
    ]);
    header_only.after_proxy(&mut ctx, 200, &mut headers).await;
    assert_eq!(
        headers.get("content-length").map(String::as_str),
        Some("25")
    );
}

fn make_head_ctx() -> RequestContext {
    RequestContext::new(
        "127.0.0.1".to_string(),
        "HEAD".to_string(),
        "/test".to_string(),
    )
}
