use ferrum_edge::plugins::ai_response_guard::AiResponseGuard;
use ferrum_edge::plugins::{Plugin, PluginResult, ProxyProtocol, RequestContext};
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;

async fn publish_guarded_response(
    config: serde_json::Value,
    content_type: &str,
    encoding: Option<&str>,
    body: Vec<u8>,
) -> (u16, HashMap<String, String>, bytes::Bytes) {
    use ferrum_edge::_test_support::{
        stamp_original_response_metadata_for_test,
        transform_buffered_response_body_with_deadline_full_for_test,
    };

    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(make_plugin(config))];
    let mut ctx = ctx_with_content_type("POST", "application/json");
    let mut headers = HashMap::from([("content-type".to_string(), content_type.to_string())]);
    if let Some(encoding) = encoding {
        headers.insert("content-encoding".to_string(), encoding.to_string());
    }
    let mut status = 200;
    let mut body = bytes::Bytes::from(body);
    stamp_original_response_metadata_for_test(&mut ctx, status, &headers);
    ferrum_edge::plugins::normalize_response_body_for_inspection(
        &plugins,
        &mut ctx,
        &mut status,
        &mut headers,
        &mut body,
        &[],
    )
    .await;
    assert!(matches!(
        plugins[0]
            .on_response_body(&mut ctx, status, &mut headers, &body)
            .await,
        PluginResult::Continue
    ));
    transform_buffered_response_body_with_deadline_full_for_test(
        &plugins,
        &mut ctx,
        &mut status,
        &mut headers,
        &mut body,
        None,
        false,
    )
    .await;
    (status, headers, body)
}

fn gzip_response(body: &[u8]) -> Vec<u8> {
    use std::io::Write;

    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(body).unwrap();
    encoder.finish().unwrap()
}

#[test]
fn grpc_admission_matches_component_and_plugin_wrapper_schemas() {
    let spec: serde_json::Value =
        serde_yaml::from_str(include_str!("../../../openapi.yaml")).unwrap();
    let validators: Vec<_> = [
        "AiResponseGuardConfig",
        "PluginConfig",
        "PluginConfigCreate",
    ]
    .into_iter()
    .map(|name| {
        let schema = json!({
            "$ref": format!("#/components/schemas/{name}"),
            "components": spec["components"].clone()
        });
        (
            name,
            jsonschema::draft202012::options().build(&schema).unwrap(),
        )
    })
    .collect();
    let base = json!({
        "pii_patterns": ["email"],
        "grpc": {
            "descriptor_path": grpc_descriptor_path(),
            "methods": {"/test.Greeter/SayHello": {"response_type": "test.HelloResponse"}}
        }
    });
    let check = |config: serde_json::Value, schema_valid: bool, runtime_valid: bool| {
        assert_eq!(
            AiResponseGuard::validate_config(&config).is_ok(),
            runtime_valid,
            "runtime admission: {config}"
        );
        for (name, validator) in &validators {
            let document = if *name == "AiResponseGuardConfig" {
                config.clone()
            } else {
                json!({
                    "plugin_name": "ai_response_guard", "scope": "global",
                    "enabled": true, "config": config
                })
            };
            assert_eq!(
                validator.is_valid(&document),
                schema_valid,
                "{name} admission: {config}"
            );
        }
    };
    check(base.clone(), true, true);
    for (key, value, valid) in [
        ("require_json", json!(true), false),
        ("require_json", json!(false), true),
        ("required_fields", json!(["choices"]), false),
        ("required_fields", json!([]), true),
        ("pii_patterns", json!([]), false),
    ] {
        let mut config = base.clone();
        config[key] = value;
        check(config, valid, valid);
    }
    for (fields, schema_valid, runtime_valid) in [
        (json!(["message"]), true, true),
        (json!([" message "]), true, true),
        (json!(["replies . message"]), true, true),
        (json!([vec!["reply"; 32].join(".")]), true, true),
        (json!([]), false, false),
        (json!(["."]), false, false),
        (json!(["message..text"]), false, false),
        (json!(["message. \t .text"]), false, false),
        (json!(["message", "message"]), false, false),
        (json!([vec!["reply"; 33].join(".")]), false, false),
        // JSON Schema cannot compare strings after trimming each segment.
        (json!(["message", " message "]), true, false),
    ] {
        let mut config = base.clone();
        config["grpc"]["methods"]["/test.Greeter/SayHello"]["text_fields"] = fields;
        check(config, schema_valid, runtime_valid);
    }
    // Descriptor-backed construction also admits omitted and trimmed selectors.
    assert!(AiResponseGuard::new(&base).is_ok());
    let mut trimmed = base;
    trimmed["grpc"]["methods"]["/test.Greeter/SayHello"]["text_fields"] = json!([" message "]);
    assert!(AiResponseGuard::new(&trimmed).is_ok());
}

#[tokio::test]
async fn gzip_json_reaches_decoding_and_final_guard_policy() {
    for action in ["reject", "redact", "warn"] {
        for text in ["Hello", "mail review@example.test"] {
            let original = json!({"choices": [{"message": {"content": text}}]});
            let encoded = gzip_response(&serde_json::to_vec(&original).unwrap());
            let (status, headers, body) = publish_guarded_response(
                json!({"action": action, "pii_patterns": ["email"]}),
                "application/json",
                Some("gzip"),
                encoded.clone(),
            )
            .await;
            if action == "warn" {
                assert_eq!(status, 200);
                assert_eq!(headers.get("content-encoding").unwrap(), "gzip");
                assert_eq!(body.as_ref(), encoded);
            } else if action == "reject" && text != "Hello" {
                assert_eq!(status, 502);
            } else {
                assert_eq!(status, 200, "{action}: {body:?}");
                assert!(!headers.contains_key("content-encoding"));
                let delivered: serde_json::Value = serde_json::from_slice(&body).unwrap();
                let expected = if text == "Hello" {
                    "Hello"
                } else {
                    "mail [REDACTED:pii:email]"
                };
                assert_eq!(delivered["choices"][0]["message"]["content"], expected);
            }
        }
    }
}

#[tokio::test]
async fn encoded_response_deferral_keeps_representation_and_scan_limits() {
    for (encoding, body, max_scan_bytes) in [
        ("gzip", b"invalid gzip".to_vec(), 1024),
        ("gzip", gzip_response(b"invalid JSON"), 1024),
        ("unsupported", b"opaque response".to_vec(), 1024),
        ("gzip", gzip_response(br#"{"text":"Hello"}"#), 4),
    ] {
        let (status, _, _) = publish_guarded_response(
            json!({
                "action": "redact", "pii_patterns": ["email"],
                "max_scan_bytes": max_scan_bytes
            }),
            "application/json",
            Some(encoding),
            body,
        )
        .await;
        assert_eq!(status, 502);
    }
}

#[tokio::test]
async fn final_guard_accepts_verified_placeholders_and_structural_scalars() {
    for scan_fields in ["content", "all"] {
        let (status, _, body) = publish_guarded_response(
            json!({
                "action": "redact", "scan_fields": scan_fields,
                "blocked_patterns": [{"name": "draft", "regex": "draft"}]
            }),
            "application/json",
            None,
            br#"{"choices":[{"message":{"content":"draft"}}]}"#.to_vec(),
        )
        .await;
        assert_eq!(status, 200);
        let delivered: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            delivered["choices"][0]["message"]["content"],
            "[REDACTED:draft]"
        );
    }
    for text in ["Hello", "Address 192.0.2.2"] {
        let (status, _, body) = publish_guarded_response(
            json!({"action": "redact", "scan_fields": "all", "pii_patterns": ["ip_address"]}),
            "application/json",
            None,
            serde_json::to_vec(&json!({
                "id": "192.0.2.1", "choices": [{"message": {"content": text}}]
            }))
            .unwrap(),
        )
        .await;
        assert_eq!(status, 200);
        let delivered: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(delivered["id"], "192.0.2.1");
        assert_eq!(
            delivered["choices"][0]["message"]["content"],
            if text == "Hello" {
                "Hello"
            } else {
                "Address [REDACTED:pii:ip_address]"
            }
        );
    }
}

#[tokio::test]
async fn verified_redaction_does_not_excuse_later_changes_or_another_instance() {
    let config = json!({
        "action": "redact", "blocked_patterns": [{"name": "draft", "regex": "draft"}]
    });
    let plugin = make_plugin(config.clone());
    let other = make_plugin(config);
    let mut ctx = ctx_with_content_type("POST", "application/json");
    let headers = HashMap::from([("content-type".to_string(), "application/json".to_string())]);
    let redacted = plugin
        .transform_response_body_with_context(
            &mut ctx,
            br#"{"choices":[{"message":{"content":"draft"}}]}"#,
            Some("application/json"),
            &headers,
        )
        .await
        .unwrap();
    assert!(matches!(
        plugin
            .finalize_client_visible_response_body(&mut ctx, 200, &headers, &redacted)
            .await,
        PluginResult::Continue
    ));
    assert!(matches!(
        other
            .finalize_client_visible_response_body(&mut ctx, 200, &headers, &redacted)
            .await,
        PluginResult::Reject { .. }
    ));
    let changed = br#"{"choices":[{"message":{"content":"draft again"}}]}"#;
    assert!(matches!(
        plugin
            .finalize_client_visible_response_body(&mut ctx, 200, &headers, changed)
            .await,
        PluginResult::Reject { .. }
    ));
}

#[tokio::test]
async fn final_guard_keeps_length_validation_after_verified_redaction() {
    let (status, _, _) = publish_guarded_response(
        json!({
            "action": "redact", "max_completion_length": 5,
            "blocked_patterns": [{"name": "draft", "regex": "draft"}]
        }),
        "application/json",
        None,
        br#"{"choices":[{"message":{"content":"draft"}}]}"#.to_vec(),
    )
    .await;
    assert_eq!(status, 502);
}

#[tokio::test]
async fn final_guard_preserves_buffered_sse_structural_only_output() {
    let original = b"data: {\"id\":\"192.0.2.1\"}\n\ndata: [DONE]\n\n";
    let (status, _, body) = publish_guarded_response(
        json!({"action": "redact", "scan_fields": "all", "pii_patterns": ["ip_address"]}),
        "text/event-stream",
        None,
        original.to_vec(),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body.as_ref(), original);
}

#[tokio::test]
async fn final_guard_accepts_its_text_and_sse_placeholders() {
    for (content_type, body) in [
        ("text/plain", "draft"),
        (
            "text/event-stream",
            "data: {\"choices\":[{\"delta\":{\"content\":\"draft\"}}]}\n\ndata: [DONE]\n\n",
        ),
    ] {
        let (status, _, body) = publish_guarded_response(
            json!({
                "action": "redact", "scan_fields": "all",
                "blocked_patterns": [{"name": "draft", "regex": "draft"}]
            }),
            content_type,
            None,
            body.as_bytes().to_vec(),
        )
        .await;
        assert_eq!(status, 200);
        assert!(
            std::str::from_utf8(&body)
                .unwrap()
                .contains("[REDACTED:draft]")
        );
    }
}

fn make_plugin(config: serde_json::Value) -> AiResponseGuard {
    AiResponseGuard::new(&config).unwrap()
}

fn ctx_with_content_type(method: &str, content_type: &str) -> RequestContext {
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        method.to_string(),
        "/chat".to_string(),
    );
    ctx.headers
        .insert("content-type".to_string(), content_type.to_string());
    ctx
}

/// Run the production redaction producer (`transform_response_body_with_context`)
/// on a fresh request context, so the result reflects this body alone, with no
/// prior inspection or redaction state.
async fn transform_on_fresh_context(
    plugin: &AiResponseGuard,
    body: &[u8],
    content_type: Option<&str>,
    response_headers: &HashMap<String, String>,
) -> Option<Vec<u8>> {
    let mut ctx = ctx_with_content_type("POST", "application/json");
    plugin
        .transform_response_body_with_context(&mut ctx, body, content_type, response_headers)
        .await
}

fn ctx_without_content_type(method: &str) -> RequestContext {
    RequestContext::new(
        "127.0.0.1".to_string(),
        method.to_string(),
        "/chat".to_string(),
    )
}

#[test]
fn test_new_with_pii_patterns() {
    let config = json!({
        "pii_patterns": ["ssn", "credit_card", "email"],
        "action": "reject"
    });
    let plugin = make_plugin(config);
    assert_eq!(plugin.name(), "ai_response_guard");
}

#[test]
fn test_new_with_blocked_phrases() {
    let config = json!({
        "blocked_phrases": ["kill yourself", "illegal activity"],
        "action": "reject"
    });
    let plugin = make_plugin(config);
    assert_eq!(plugin.name(), "ai_response_guard");
}

#[test]
fn test_new_with_blocked_patterns() {
    let config = json!({
        "blocked_patterns": [
            {"name": "profanity", "regex": "\\b(?:damn|hell)\\b"}
        ],
        "action": "warn"
    });
    let plugin = make_plugin(config);
    assert_eq!(plugin.name(), "ai_response_guard");
}

#[test]
fn test_new_with_required_fields() {
    let config = json!({
        "required_fields": ["choices", "model"],
        "action": "reject"
    });
    let plugin = make_plugin(config);
    assert_eq!(plugin.name(), "ai_response_guard");
}

#[test]
fn test_new_with_max_completion_length() {
    let config = json!({
        "max_completion_length": 1000,
        "action": "reject"
    });
    let plugin = make_plugin(config);
    assert_eq!(plugin.name(), "ai_response_guard");
}

#[test]
fn test_new_no_patterns_fails() {
    let config = json!({});
    let result = AiResponseGuard::new(&config);
    assert!(result.is_err());
    assert!(
        result
            .err()
            .unwrap()
            .contains("no patterns, phrases, or validation rules")
    );
}

#[test]
fn test_new_invalid_custom_regex_fails() {
    let config = json!({
        "blocked_patterns": [
            {"name": "bad", "regex": "[invalid"}
        ]
    });
    let result = AiResponseGuard::new(&config);
    assert!(result.is_err());
}

#[test]
fn test_new_invalid_custom_pii_regex_fails() {
    let config = json!({
        "custom_pii_patterns": [
            {"name": "bad", "regex": "(unclosed"}
        ]
    });
    let result = AiResponseGuard::new(&config);
    assert!(result.is_err());
}

#[tokio::test]
async fn test_pii_detection_reject() {
    let config = json!({
        "pii_patterns": ["ssn"],
        "action": "reject"
    });
    let plugin = make_plugin(config);

    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/chat".to_string(),
    );
    let body = serde_json::to_vec(&json!({
        "choices": [{
            "message": {
                "content": "Your SSN is 123-45-6789"
            }
        }]
    }))
    .unwrap();

    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut headers, &body)
        .await;
    match result {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 502);
            assert!(body.contains("content guard"));
            assert!(body.contains("pii:ssn"));
        }
        _ => panic!("Expected Reject, got {:?}", result),
    }
    assert!(
        ctx.metadata
            .get("ai_response_guard_rejected")
            .is_some_and(|value| value.contains("pii:ssn")),
        "reject marker missing or wrong: {:?}",
        ctx.metadata.get("ai_response_guard_rejected")
    );
}

// Marker set by the proxy on `ctx.metadata` while the response-body hooks run
// over a synthetic 2xx plugin short-circuit body (mirrors
// `crate::proxy::SYNTHETIC_SHORT_CIRCUIT_METADATA_KEY`, which is `pub(crate)` and
// therefore not reachable from this external test crate).
const SYNTHETIC_SHORT_CIRCUIT_METADATA_KEY: &str = "ferrum:synthetic_short_circuit";

// Feature regression guard: the WHOLE POINT of funnelling synthetic
// short-circuit bodies through the response-body hooks is that response GUARDS
// finally inspect them. So even when the synthetic marker is set (a cache hit /
// `response_mock` / federation body), `ai_response_guard` MUST still scan the
// body and reject a malicious one. This is the counterpart to the
// storage/accounting plugins (`ai_semantic_cache`, `ai_token_metrics`) that skip
// synthetic bodies: guards must NOT skip — they must keep inspecting.
#[tokio::test]
async fn guard_still_rejects_bad_synthetic_short_circuit_body() {
    let config = json!({
        "pii_patterns": ["ssn"],
        "action": "reject"
    });
    let plugin = make_plugin(config);

    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/chat".to_string(),
    );
    // The body arrived via a synthetic short-circuit (e.g. a poisoned cache
    // entry or a `response_mock` leaking PII). The proxy marks the context.
    ctx.metadata.insert(
        SYNTHETIC_SHORT_CIRCUIT_METADATA_KEY.to_string(),
        "true".to_string(),
    );
    let body = serde_json::to_vec(&json!({
        "choices": [{
            "message": {
                "content": "Your SSN is 123-45-6789"
            }
        }]
    }))
    .unwrap();
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut headers, &body)
        .await;
    match result {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 502);
            assert!(body.contains("pii:ssn"));
        }
        _ => panic!(
            "guard must still reject a malicious synthetic short-circuit body, got {result:?}"
        ),
    }
}

#[tokio::test]
async fn test_pii_detection_warn() {
    let config = json!({
        "pii_patterns": ["email"],
        "action": "warn"
    });
    let plugin = make_plugin(config);

    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/chat".to_string(),
    );
    let body = serde_json::to_vec(&json!({
        "choices": [{
            "message": {
                "content": "Contact us at user@example.com"
            }
        }]
    }))
    .unwrap();

    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut headers, &body)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(ctx.metadata.contains_key("ai_response_guard_detected"));
}

#[tokio::test]
async fn test_pii_detection_redact() {
    let config = json!({
        "pii_patterns": ["email"],
        "action": "redact"
    });
    let plugin = make_plugin(config);

    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/chat".to_string(),
    );
    let body = serde_json::to_vec(&json!({
        "choices": [{
            "message": {
                "content": "Contact us at user@example.com"
            }
        }]
    }))
    .unwrap();

    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    // on_response_body marks for redaction
    let result = plugin
        .on_response_body(&mut ctx, 200, &mut headers, &body)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(ctx.metadata.contains_key("ai_response_guard_redacted"));

    // transform_response_body actually redacts
    let transformed =
        transform_on_fresh_context(&plugin, &body, Some("application/json"), &headers).await;
    assert!(transformed.is_some());
    let transformed_str = String::from_utf8(transformed.unwrap()).unwrap();
    assert!(!transformed_str.contains("user@example.com"));
    assert!(transformed_str.contains("[REDACTED:pii:email]"));
}

#[tokio::test]
async fn test_all_mode_decodes_json_escaped_pii_for_redaction() {
    let plugin = make_plugin(json!({
        "pii_patterns": ["email"],
        "scan_fields": "all",
        "action": "redact"
    }));

    let mut ctx = ctx_with_content_type("POST", "application/json");
    let body = br#"{"choices":[{"message":{"content":"Contact user\u0040example.com"}}]}"#;

    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut headers, body)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(ctx.metadata.contains_key("ai_response_guard_redacted"));

    let transformed = transform_on_fresh_context(&plugin, body, Some("application/json"), &headers)
        .await
        .expect("expected escaped email to be redacted");
    let value: serde_json::Value = serde_json::from_slice(&transformed).unwrap();
    assert_eq!(
        value["choices"][0]["message"]["content"],
        "Contact [REDACTED:pii:email]"
    );
}

#[tokio::test]
async fn test_all_mode_detects_blocked_phrase_in_object_key() {
    // codex: ScanMode::All must scan object KEYS, not just string values — the
    // previous raw-body scan covered the whole serialized body (field names
    // included), so a blocked phrase hidden in a JSON key must still be caught.
    let plugin = make_plugin(json!({
        "blocked_phrases": ["harmful content"],
        "scan_fields": "all",
        "action": "reject"
    }));

    let mut ctx = ctx_with_content_type("POST", "application/json");
    let body = br#"{"choices":[{"message":{"harmful content":"ok"}}]}"#;

    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut headers, body)
        .await;
    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "a blocked phrase in a JSON object key must be detected in scan-all mode"
    );
}

#[tokio::test]
async fn test_all_mode_detects_pii_in_numeric_scalar() {
    // codex: ScanMode::All previously scanned the raw serialized body, which
    // matched a numeric SSN like {"ssn":123456789}. The decoded walker must
    // include numeric scalars (stringified) or this content fails open.
    let plugin = make_plugin(json!({
        "pii_patterns": ["ssn"],
        "scan_fields": "all",
        "action": "reject"
    }));

    let mut ctx = ctx_with_content_type("POST", "application/json");
    let body = br#"{"choices":[{"message":{"ssn":123456789}}]}"#;

    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut headers, body)
        .await;
    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "a numeric SSN scalar must be detected in scan-all mode"
    );
}

#[tokio::test]
async fn test_all_mode_detects_cross_token_custom_pattern() {
    // codex: a custom blocked_patterns regex written for the documented
    // whole-body scan (e.g. matching JSON field/value context) must keep
    // matching in scan-all mode. The decoded walker feeds the key and value as
    // separate fragments, so only a raw-body union pass reconstructs the
    // `"role":"tool"` context.
    let plugin = make_plugin(json!({
        "blocked_patterns": [
            {"name": "tool_role", "regex": "\"role\"\\s*:\\s*\"tool\""}
        ],
        "scan_fields": "all",
        "action": "reject"
    }));

    let mut ctx = ctx_with_content_type("POST", "application/json");
    let body = br#"{"choices":[{"message":{"role":"tool","content":"ok"}}]}"#;

    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut headers, body)
        .await;
    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "a cross-token custom pattern must still match the serialized JSON in scan-all mode"
    );
}

#[tokio::test]
async fn test_all_mode_detects_pii_in_duplicate_key() {
    // codex: a duplicate object member's overwritten value is dropped from the
    // parsed Value but is still delivered to the client. The raw-body union
    // pass must still catch PII in {"x":"user@example.com","x":"ok"}.
    let plugin = make_plugin(json!({
        "pii_patterns": ["email"],
        "scan_fields": "all",
        "action": "reject"
    }));

    let mut ctx = ctx_with_content_type("POST", "application/json");
    // serde_json keeps only the last "x"; the email survives only in the raw bytes.
    let body = br#"{"x":"user@example.com","x":"ok"}"#;

    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut headers, body)
        .await;
    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "PII in an overwritten duplicate key must be detected via the raw-body union pass"
    );
}

#[tokio::test]
async fn test_all_mode_redact_fails_closed_on_unredactable_residual() {
    // The scan-all redactor rewrites string values but cannot rewrite a numeric
    // scalar. Detection now flags it (union), so forwarding the body while
    // reporting it "redacted" would leak PII — redact mode must fail closed
    // (reject) on residual unredactable detections.
    let plugin = make_plugin(json!({
        "pii_patterns": ["ssn"],
        "scan_fields": "all",
        "action": "redact"
    }));

    let mut ctx = ctx_with_content_type("POST", "application/json");
    let body = br#"{"choices":[{"message":{"ssn":123456789}}]}"#;

    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut headers, body)
        .await;
    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "redact mode must reject when a detected numeric PII scalar cannot be redacted"
    );
}

#[tokio::test]
async fn test_all_mode_redact_passes_when_residual_is_redactable() {
    // Counterpart to the fail-closed test: when the detected PII lives in a
    // string value the redactor CAN rewrite, redact mode proceeds normally
    // (Continue + redacted telemetry) instead of over-rejecting.
    let plugin = make_plugin(json!({
        "pii_patterns": ["email"],
        "scan_fields": "all",
        "action": "redact"
    }));

    let mut ctx = ctx_with_content_type("POST", "application/json");
    let body = br#"{"choices":[{"message":{"content":"reach me at user@example.com"}}]}"#;

    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut headers, body)
        .await;
    assert!(
        matches!(result, PluginResult::Continue),
        "redact mode must not reject when the PII is fully redactable"
    );
    assert!(ctx.metadata.contains_key("ai_response_guard_redacted"));

    let transformed = transform_on_fresh_context(&plugin, body, Some("application/json"), &headers)
        .await
        .expect("expected redacted body");
    let value: serde_json::Value = serde_json::from_slice(&transformed).unwrap();
    assert_eq!(
        value["choices"][0]["message"]["content"],
        "reach me at [REDACTED:pii:email]"
    );
}

#[tokio::test]
async fn test_blocked_phrase_detection() {
    let config = json!({
        "blocked_phrases": ["harmful content"],
        "action": "reject"
    });
    let plugin = make_plugin(config);

    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/chat".to_string(),
    );
    let body = serde_json::to_vec(&json!({
        "choices": [{
            "message": {
                "content": "This contains harmful content that should be blocked"
            }
        }]
    }))
    .unwrap();

    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut headers, &body)
        .await;
    assert!(matches!(result, PluginResult::Reject { .. }));
}

#[tokio::test]
async fn test_clean_response_passes() {
    let config = json!({
        "pii_patterns": ["ssn", "credit_card"],
        "action": "reject"
    });
    let plugin = make_plugin(config);

    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/chat".to_string(),
    );
    let body = serde_json::to_vec(&json!({
        "choices": [{
            "message": {
                "content": "The weather is nice today"
            }
        }]
    }))
    .unwrap();

    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut headers, &body)
        .await;
    assert!(matches!(result, PluginResult::Continue));
}

#[tokio::test]
async fn test_content_mode_non_json_fails_closed() {
    let config = json!({
        "pii_patterns": ["ssn"],
        "action": "reject"
    });
    let plugin = make_plugin(config);

    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/chat".to_string(),
    );
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "text/html".to_string());

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut headers, b"Your SSN is 123-45-6789")
        .await;
    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        ctx.metadata.get("ai_response_guard_rejected"),
        Some(&"unsupported_response_content_type".to_string())
    );
}

#[tokio::test]
async fn test_error_status_skipped() {
    let config = json!({
        "pii_patterns": ["ssn"],
        "action": "reject"
    });
    let plugin = make_plugin(config);

    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/chat".to_string(),
    );
    let body = serde_json::to_vec(&json!({
        "choices": [{"message": {"content": "SSN: 123-45-6789"}}]
    }))
    .unwrap();

    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    // 4xx/5xx responses are not scanned
    let result = plugin
        .on_response_body(&mut ctx, 400, &mut headers, &body)
        .await;
    assert!(matches!(result, PluginResult::Continue));
}

#[tokio::test]
async fn test_required_fields_missing() {
    let config = json!({
        "required_fields": ["choices", "model"],
        "action": "reject"
    });
    let plugin = make_plugin(config);

    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/chat".to_string(),
    );
    let body = serde_json::to_vec(&json!({
        "choices": [{"message": {"content": "hi"}}]
    }))
    .unwrap();

    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut headers, &body)
        .await;
    match result {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 502);
            assert!(body.contains("model"));
        }
        _ => panic!("Expected Reject"),
    }
}

#[tokio::test]
async fn test_max_completion_length() {
    let config = json!({
        "max_completion_length": 10,
        "action": "reject"
    });
    let plugin = make_plugin(config);

    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/chat".to_string(),
    );
    let body = serde_json::to_vec(&json!({
        "choices": [{
            "message": {
                "content": "This is a very long completion that exceeds the limit"
            }
        }]
    }))
    .unwrap();

    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut headers, &body)
        .await;
    assert!(matches!(result, PluginResult::Reject { .. }));
}

#[tokio::test]
async fn test_anthropic_response_format() {
    let config = json!({
        "pii_patterns": ["email"],
        "action": "reject"
    });
    let plugin = make_plugin(config);

    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/chat".to_string(),
    );
    let body = serde_json::to_vec(&json!({
        "content": [{
            "type": "text",
            "text": "Please email admin@secret.com for help"
        }]
    }))
    .unwrap();

    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut headers, &body)
        .await;
    assert!(matches!(result, PluginResult::Reject { .. }));
}

#[test]
fn test_require_json_config() {
    let config = json!({
        "require_json": true
    });
    let plugin = make_plugin(config);
    assert_eq!(plugin.name(), "ai_response_guard");
}

#[test]
fn test_redact_action_with_no_patterns_still_works_with_other_rules() {
    let config = json!({
        "max_completion_length": 100,
        "action": "redact"
    });
    let plugin = make_plugin(config);
    assert_eq!(plugin.name(), "ai_response_guard");
}

#[test]
fn test_requires_response_body_buffering() {
    let config = json!({
        "pii_patterns": ["ssn"],
        "action": "reject"
    });
    let plugin = make_plugin(config);
    assert_eq!(plugin.priority(), 4075);
    assert_eq!(plugin.supported_protocols(), &[ProxyProtocol::Http]);
    assert!(plugin.requires_response_body_buffering());
    assert!(plugin.should_buffer_response_body(&ctx_with_content_type("POST", "application/json")));
    assert!(plugin.should_buffer_response_body(&ctx_with_content_type(
        "POST",
        "multipart/form-data; boundary=abc"
    )));
    assert!(plugin.should_buffer_response_body(&ctx_with_content_type("POST", "text/plain")));
    assert!(plugin.should_buffer_response_body(&ctx_without_content_type("POST")));
    // Spec change (PR #956 / commit 55a59396): non-POST AI responses must
    // also be buffered for guard validation; previously the POST-only
    // shortcut let GET-style chat history endpoints bypass the guard.
    assert!(plugin.should_buffer_response_body(&ctx_with_content_type("GET", "application/json")));

    let mut sse_accept = ctx_with_content_type("POST", "application/json");
    sse_accept
        .headers
        .insert("accept".to_string(), "text/event-stream".to_string());
    assert!(
        plugin.should_buffer_response_body(&sse_accept),
        "client Accept must not release an ordinary backend response"
    );

    let mut stream_true = ctx_with_content_type("POST", "application/json");
    stream_true
        .metadata
        .insert("ai_request_streaming".to_string(), "true".to_string());
    assert!(
        plugin.should_buffer_response_body(&stream_true),
        "request-side stream metadata must not release an ordinary backend response"
    );

    let sse_headers = HashMap::from([(
        "content-type".to_string(),
        "text/event-stream; charset=utf-8".to_string(),
    )]);
    assert!(plugin.may_release_response_body_under_retries(&sse_accept));
    assert!(plugin.should_release_response_body_under_retries(&sse_accept, 200, &sse_headers));
    assert!(
        plugin.should_release_response_body_before_content_type_rewrite(
            &sse_accept,
            200,
            &sse_headers,
        )
    );
    let json_profile_headers = HashMap::from([(
        "content-type".to_string(),
        "application/json; profile=event-stream".to_string(),
    )]);
    assert!(!plugin.should_release_response_body_under_retries(
        &sse_accept,
        200,
        &json_profile_headers,
    ));
    assert!(
        !plugin.should_release_response_body_before_content_type_rewrite(
            &sse_accept,
            200,
            &json_profile_headers,
        )
    );
    assert!(!plugin.should_buffer_response_body_for_content_type(
        &sse_accept,
        Some("text/event-stream; charset=utf-8"),
        200,
        &sse_headers,
    ));
    assert!(plugin.should_buffer_response_body_for_content_type(
        &sse_accept,
        None,
        200,
        &HashMap::new(),
    ));
    assert!(plugin.should_buffer_response_body_for_content_type(
        &sse_accept,
        Some("application/json; profile=event-stream"),
        200,
        &HashMap::new(),
    ));
}

#[tokio::test]
async fn test_event_stream_fails_closed_before_ai_guard_delivery() {
    let plugin = make_plugin(json!({
        "pii_patterns": ["email"],
        "action": "reject"
    }));
    let mut ctx = ctx_with_content_type("POST", "application/json");
    ctx.headers
        .insert("accept".to_string(), "text/event-stream".to_string());
    let mut response_headers =
        HashMap::from([("content-type".to_string(), "text/event-stream".to_string())]);

    assert!(matches!(
        plugin
            .after_proxy(&mut ctx, 200, &mut response_headers)
            .await,
        PluginResult::Reject {
            status_code: 502,
            ..
        }
    ));
    assert_eq!(
        ctx.metadata
            .get("ai_response_guard_rejected")
            .map(String::as_str),
        Some("streaming_response_requires_bounded_inspection")
    );
}

#[tokio::test]
async fn test_json_event_stream_profile_stays_on_json_guard_path() {
    let mut headers = HashMap::from([(
        "content-type".to_string(),
        "application/json; profile=event-stream".to_string(),
    )]);
    let body = serde_json::to_vec(&json!({
        "choices": [{"message": {"content": "alice@example.com"}}]
    }))
    .unwrap();

    let reject = make_plugin(json!({
        "pii_patterns": ["email"],
        "action": "reject"
    }));
    let mut reject_ctx = ctx_with_content_type("GET", "application/json");
    assert!(matches!(
        reject
            .on_response_body(&mut reject_ctx, 200, &mut headers, &body)
            .await,
        PluginResult::Reject {
            status_code: 502,
            ..
        }
    ));

    let redact = make_plugin(json!({
        "pii_patterns": ["email"],
        "action": "redact"
    }));
    let mut redact_ctx = ctx_with_content_type("GET", "application/json");
    assert!(matches!(
        redact
            .on_response_body(&mut redact_ctx, 200, &mut headers, &body)
            .await,
        PluginResult::Continue
    ));
    let transformed = transform_on_fresh_context(
        &redact,
        &body,
        Some("application/json; profile=event-stream"),
        &headers,
    )
    .await
    .expect("profile parameter must not bypass JSON redaction");
    let transformed = String::from_utf8(transformed).unwrap();
    assert!(!transformed.contains("alice@example.com"));
    assert!(transformed.contains("[REDACTED:pii:email]"));
}

#[tokio::test]
async fn test_warn_only_event_stream_records_uninspectable_and_continues() {
    let plugin = make_plugin(json!({
        "pii_patterns": ["email"],
        "action": "warn"
    }));
    let mut ctx = ctx_with_content_type("POST", "application/json");
    let mut response_headers =
        HashMap::from([("content-type".to_string(), "text/event-stream".to_string())]);

    assert!(matches!(
        plugin
            .after_proxy(&mut ctx, 200, &mut response_headers)
            .await,
        PluginResult::Continue
    ));
    assert_eq!(
        ctx.metadata
            .get("ai_response_guard_warning")
            .map(String::as_str),
        Some("streaming_response_requires_bounded_inspection")
    );
}

#[tokio::test]
async fn test_pristine_event_stream_relabel_still_fails_closed() {
    let plugin = make_plugin(json!({
        "pii_patterns": ["email"],
        "action": "reject"
    }));
    let mut ctx = ctx_with_content_type("POST", "application/json");
    ctx.metadata.insert(
        "ferrum:original_response_metadata_stamped".to_string(),
        "true".to_string(),
    );
    ctx.metadata.insert(
        "ferrum:original_response_content_type".to_string(),
        "text/event-stream".to_string(),
    );
    let mut relabeled_headers =
        HashMap::from([("content-type".to_string(), "application/json".to_string())]);

    assert!(matches!(
        plugin
            .after_proxy(&mut ctx, 200, &mut relabeled_headers)
            .await,
        PluginResult::Reject {
            status_code: 502,
            ..
        }
    ));
}

#[test]
fn test_unknown_builtin_pii_pattern_is_fatal() {
    // Unknown built-in names previously logged a warning and silently
    // dropped detection coverage. They are now fatal so misconfiguration
    // cannot quietly disable PII protection.
    let err = AiResponseGuard::new(&json!({
        "pii_patterns": ["this_is_not_a_real_pii_type"],
        "action": "reject"
    }))
    .err()
    .unwrap();
    assert!(err.contains("unknown built-in PII pattern"), "got: {err}");
}

#[test]
fn test_invalid_config_shapes_rejected() {
    for (config, needle) in [
        (json!(null), "config must be an object"),
        (json!({"pii_patterns": ["ssn"], "action": "drop"}), "action"),
        (
            json!({"pii_patterns": ["ssn"], "scan_fields": "everything"}),
            "scan_fields",
        ),
        (
            json!({"pii_patterns": ["ssn"], "max_scan_bytes": 0}),
            "max_scan_bytes",
        ),
        (
            json!({"pii_patterns": ["ssn"], "require_json": "yes"}),
            "require_json",
        ),
        (
            json!({"required_fields": ["choices", 42]}),
            "required_fields[1]",
        ),
        (json!({"blocked_phrases": [""]}), "blocked_phrases[0]"),
        (
            json!({"custom_pii_patterns": [{"name": "secret"}]}),
            "custom_pii_patterns[0].regex",
        ),
        (json!({"blocked_patterns": [42]}), "blocked_patterns[0]"),
    ] {
        let err = AiResponseGuard::new(&config).err().unwrap();
        assert!(err.contains(needle), "needle={needle}, got: {err}");
    }
}

// ─── ScanMode::All — structural scalars are outside detection too (#7129) ─

/// A chat completion whose only `phone_us`-shaped token is the Unix-seconds
/// `created` timestamp at the root.
fn completion_with_created(content: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "id": "chatcmpl-1",
        "object": "chat.completion",
        "created": 1731196800,
        "model": "gpt-4o",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": content}}]
    }))
    .unwrap()
}

fn sse_with_created(content: &str) -> Vec<u8> {
    format!(
        "data: {{\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"created\":1731196800,\"model\":\"gpt-4o\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":{content:?}}}}}]}}\n\ndata: [DONE]\n\n"
    )
    .into_bytes()
}

/// Issue #7129: with `scan_fields: all`, `reject` / `warn` / `redact` agree on
/// what counts. A root structural scalar that merely looks like PII (every
/// OpenAI completion's `created` matches `phone_us`) is neither detected nor
/// redacted, while the same pattern in content, or under a nested key of the
/// same name, still is.
#[tokio::test]
async fn test_all_mode_detection_skips_root_structural_scalars() {
    for (content_type, clean, dirty) in [
        (
            "application/json",
            completion_with_created("Hello"),
            completion_with_created("Call 212-555-0100"),
        ),
        (
            "text/event-stream",
            sse_with_created("Hello"),
            sse_with_created("Call 212-555-0100"),
        ),
    ] {
        let mut headers = HashMap::from([("content-type".to_string(), content_type.to_string())]);
        for action in ["reject", "warn", "redact"] {
            let plugin = make_plugin(json!({
                "pii_patterns": ["phone_us"], "scan_fields": "all", "action": action
            }));
            let mut ctx = ctx_with_content_type("POST", content_type);
            assert!(
                matches!(
                    plugin
                        .on_response_body(&mut ctx, 200, &mut headers, &clean)
                        .await,
                    PluginResult::Continue
                ),
                "{content_type} {action}: a structural timestamp is not a finding"
            );
            assert!(
                !ctx.metadata.contains_key("ai_response_guard_detected"),
                "{content_type} {action}: {:?}",
                ctx.metadata
            );
            // Nothing to redact: the exact bytes (and their validators) stay.
            assert!(
                plugin
                    .transform_response_body_with_context(
                        &mut ctx,
                        &clean,
                        Some(content_type),
                        &headers
                    )
                    .await
                    .is_none(),
                "{content_type} {action}: a structural-only body must stay unchanged"
            );

            let mut ctx = ctx_with_content_type("POST", content_type);
            let result = plugin
                .on_response_body(&mut ctx, 200, &mut headers, &dirty)
                .await;
            match action {
                "reject" => assert!(
                    matches!(result, PluginResult::Reject { .. }),
                    "{content_type}: content PII must still reject"
                ),
                _ => {
                    assert!(matches!(result, PluginResult::Continue), "{content_type}");
                    // warn records the finding; redact records the rewrite
                    // it promised.
                    let key = if action == "warn" {
                        "ai_response_guard_detected"
                    } else {
                        "ai_response_guard_redacted"
                    };
                    assert!(
                        ctx.metadata.contains_key(key),
                        "{content_type} {action}: content PII must still be detected: {:?}",
                        ctx.metadata
                    );
                }
            }
            if action == "redact" {
                let redacted = plugin
                    .transform_response_body_with_context(
                        &mut ctx,
                        &dirty,
                        Some(content_type),
                        &headers,
                    )
                    .await
                    .expect("content PII is redacted");
                let text = String::from_utf8(redacted).unwrap();
                assert!(text.contains("[REDACTED:pii:phone_us]"), "{text}");
                assert!(text.contains("1731196800"), "{text}");
            }
        }
    }

    // The carve-out is root-scalar only: a nested `created` is still content.
    let nested = serde_json::to_vec(&json!({
        "choices": [{"message": {"content": "ok"}}],
        "metadata": {"created": 1731196800}
    }))
    .unwrap();
    let plugin = make_plugin(json!({
        "pii_patterns": ["phone_us"], "scan_fields": "all", "action": "reject"
    }));
    let mut ctx = ctx_with_content_type("POST", "application/json");
    let mut headers = HashMap::from([("content-type".to_string(), "application/json".to_string())]);
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut headers, &nested)
            .await,
        PluginResult::Reject { .. }
    ));
}

// ─── ScanMode::All — structural keys are protected from redaction ─────

fn ipv4_redact_plugin() -> AiResponseGuard {
    // ip_address pattern matches any in-range dotted quad, including
    // identifier-like values such as "10.20.30.40".
    AiResponseGuard::new(&json!({
        "pii_patterns": ["ip_address"],
        "scan_fields": "all",
        "action": "redact"
    }))
    .unwrap()
}

#[tokio::test]
async fn test_all_mode_does_not_redact_structural_keys() {
    // The previous implementation walked every string in the response and
    // would happily rewrite values under structural keys like `id`,
    // `model`, `created`, etc. Verify those are now protected even when
    // the value matches a PII pattern.
    let plugin = ipv4_redact_plugin();

    // Body has no recognized AI shape (no "choices", "content",
    // "candidates"), so the recursive walker is exercised.
    let body = serde_json::to_vec(&json!({
        "id": "127.0.0.1",        // looks like an IP — must be preserved
        "model": "10.20.30.40",   // also IP-shaped — must be preserved
        "details": "user IP was 192.168.1.99 last seen"
    }))
    .unwrap();

    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    let mut ctx = super::plugin_utils::create_test_context();
    ctx.method = "POST".to_string();

    // First trigger detection; then call transform_response_body to apply.
    let _ = plugin
        .on_response_body(&mut ctx, 200, &mut headers, &body)
        .await;
    let transformed =
        transform_on_fresh_context(&plugin, &body, Some("application/json"), &headers)
            .await
            .expect("expected redacted body when match present");

    let v: serde_json::Value = serde_json::from_slice(&transformed).unwrap();
    assert_eq!(v["id"], "127.0.0.1", "structural id must be preserved");
    assert_eq!(
        v["model"], "10.20.30.40",
        "structural model must be preserved"
    );
    assert!(
        v["details"]
            .as_str()
            .unwrap()
            .contains("[REDACTED:pii:ip_address]"),
        "non-structural strings should still be redacted: {}",
        v["details"]
    );
}

#[tokio::test]
async fn test_all_mode_uses_structured_redaction_when_choices_present() {
    // When the body looks like a recognized AI response (has `choices`),
    // even ScanMode::All should prefer the structured redactor that only
    // touches choices[].message.content rather than the recursive walker.
    let plugin = ipv4_redact_plugin();

    let body = serde_json::to_vec(&json!({
        "id": "10.0.0.1",
        "model": "127.0.0.1",
        "choices": [{
            "message": {"role": "assistant", "content": "Server lives at 8.8.8.8"}
        }]
    }))
    .unwrap();

    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    let mut ctx = super::plugin_utils::create_test_context();
    ctx.method = "POST".to_string();
    let _ = plugin
        .on_response_body(&mut ctx, 200, &mut headers, &body)
        .await;
    let transformed =
        transform_on_fresh_context(&plugin, &body, Some("application/json"), &headers)
            .await
            .expect("expected transformation when match present");

    let v: serde_json::Value = serde_json::from_slice(&transformed).unwrap();
    assert_eq!(v["id"], "10.0.0.1");
    assert_eq!(v["model"], "127.0.0.1");
    assert!(
        v["choices"][0]["message"]["content"]
            .as_str()
            .unwrap()
            .contains("[REDACTED:pii:ip_address]"),
        "completion content should be redacted: {}",
        v["choices"][0]["message"]["content"]
    );
}

#[tokio::test]
async fn test_all_mode_redacts_sibling_fields_when_choices_present() {
    // Regression test: when `scan_mode == All` and `choices` contains
    // PII, the plugin must still redact PII in sibling fields outside
    // the recognized completion shape. Previously the either-or split
    // meant the structured redactor ran and the recursive walker was
    // skipped, leaving sibling PII untouched even though detection
    // reported it.
    let plugin = ipv4_redact_plugin();

    let body = serde_json::to_vec(&json!({
        "id": "10.0.0.1",                 // structural — must be preserved
        "model": "127.0.0.1",             // structural — must be preserved
        "choices": [{
            "message": {"role": "assistant", "content": "Server lives at 8.8.8.8"}
        }],
        "metadata": {"trace": "upstream 192.168.1.1 responded"},
        "extra": "see also 172.16.0.5"
    }))
    .unwrap();

    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    let mut ctx = super::plugin_utils::create_test_context();
    ctx.method = "POST".to_string();
    let _ = plugin
        .on_response_body(&mut ctx, 200, &mut headers, &body)
        .await;
    let transformed =
        transform_on_fresh_context(&plugin, &body, Some("application/json"), &headers)
            .await
            .expect("expected transformation when match present");

    let v: serde_json::Value = serde_json::from_slice(&transformed).unwrap();

    // Structural keys preserved
    assert_eq!(v["id"], "10.0.0.1", "structural id must be preserved");
    assert_eq!(
        v["model"], "127.0.0.1",
        "structural model must be preserved"
    );

    // Known completion content redacted (structured redactor path)
    assert!(
        v["choices"][0]["message"]["content"]
            .as_str()
            .unwrap()
            .contains("[REDACTED:pii:ip_address]"),
        "completion content should be redacted: {}",
        v["choices"][0]["message"]["content"]
    );

    // Sibling fields redacted (recursive walker path)
    assert!(
        v["metadata"]["trace"]
            .as_str()
            .unwrap()
            .contains("[REDACTED:pii:ip_address]"),
        "metadata.trace sibling should be redacted: {}",
        v["metadata"]["trace"]
    );
    assert!(
        v["extra"]
            .as_str()
            .unwrap()
            .contains("[REDACTED:pii:ip_address]"),
        "extra sibling should be redacted: {}",
        v["extra"]
    );
}

// ─── SSE / streaming response support ────────────────────────────────

fn sse_headers() -> HashMap<String, String> {
    let mut h = HashMap::new();
    h.insert("content-type".to_string(), "text/event-stream".to_string());
    h
}

fn openai_sse_body(chunks: &[&str]) -> Vec<u8> {
    let mut body = String::new();
    for (i, chunk) in chunks.iter().enumerate() {
        let frame = json!({
            "id": format!("chatcmpl-{}", i),
            "object": "chat.completion.chunk",
            "choices": [{"index": 0, "delta": {"content": chunk}, "finish_reason": serde_json::Value::Null}]
        });
        body.push_str(&format!(
            "data: {}\n\n",
            serde_json::to_string(&frame).unwrap()
        ));
    }
    body.push_str("data: [DONE]\n\n");
    body.into_bytes()
}

#[tokio::test]
async fn test_sse_pii_detection_reject() {
    let plugin = make_plugin(json!({
        "pii_patterns": ["ssn"],
        "action": "reject"
    }));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");
    let body = openai_sse_body(&["Your SSN is ", "123-45-6789", " ok?"]);

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), &body)
        .await;
    match result {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 502);
            assert!(body.contains("pii:ssn"));
        }
        _ => panic!("Expected Reject for SSE with SSN, got {:?}", result),
    }
    assert!(
        ctx.metadata
            .get("ai_response_guard_rejected")
            .is_some_and(|value| value.contains("pii:ssn")),
        "reject marker missing or wrong: {:?}",
        ctx.metadata.get("ai_response_guard_rejected")
    );
}

#[tokio::test]
async fn test_sse_pii_detection_warn() {
    let plugin = make_plugin(json!({
        "pii_patterns": ["email"],
        "action": "warn"
    }));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");
    let body = openai_sse_body(&["Contact ", "admin@secret.com", " now"]);

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), &body)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(
        ctx.metadata.contains_key("ai_response_guard_detected"),
        "warn mode should set detected metadata"
    );
}

#[tokio::test]
async fn test_sse_pii_redaction() {
    let plugin = make_plugin(json!({
        "pii_patterns": ["email"],
        "action": "redact"
    }));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");
    let body = openai_sse_body(&["Email: user@example.com please"]);

    // on_response_body marks for redaction
    let result = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), &body)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(ctx.metadata.contains_key("ai_response_guard_redacted"));

    // transform_response_body actually redacts
    let transformed =
        transform_on_fresh_context(&plugin, &body, Some("text/event-stream"), &sse_headers()).await;
    let transformed = transformed.expect("expected redacted SSE body");
    let transformed_str = String::from_utf8(transformed).unwrap();
    assert!(
        !transformed_str.contains("user@example.com"),
        "email should be removed"
    );
    assert!(
        transformed_str.contains("[REDACTED:pii:email]"),
        "should contain redaction placeholder"
    );
    assert!(
        transformed_str.contains("data: "),
        "SSE framing must be preserved"
    );
    assert!(
        transformed_str.contains("[DONE]"),
        "[DONE] sentinel must be preserved"
    );
}

#[tokio::test]
async fn test_sse_scan_all_decodes_escaped_pii_for_redaction() {
    let plugin = make_plugin(json!({
        "pii_patterns": ["email"],
        "scan_fields": "all",
        "action": "redact"
    }));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");
    let body = b"data: {\"choices\":[{\"delta\":{\"content\":\"Contact user\\u0040example.com\"}}]}\n\ndata: [DONE]\n\n";

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), body)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(ctx.metadata.contains_key("ai_response_guard_redacted"));

    let transformed =
        transform_on_fresh_context(&plugin, body, Some("text/event-stream"), &sse_headers())
            .await
            .expect("expected escaped email to be redacted");
    let transformed_str = String::from_utf8(transformed).unwrap();
    assert!(transformed_str.contains("[REDACTED:pii:email]"));
    assert!(!transformed_str.contains("\\u0040"));
    assert!(transformed_str.contains("[DONE]"));
}

#[tokio::test]
async fn test_sse_clean_response_passes() {
    let plugin = make_plugin(json!({
        "pii_patterns": ["ssn", "credit_card"],
        "action": "reject"
    }));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");
    let body = openai_sse_body(&["The weather ", "is nice today"]);

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), &body)
        .await;
    assert!(matches!(result, PluginResult::Continue));
}

#[tokio::test]
async fn test_sse_max_completion_length_across_deltas() {
    let plugin = make_plugin(json!({
        "max_completion_length": 10,
        "action": "reject"
    }));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");
    // Each chunk is short, but concatenated they exceed 10 chars
    let body = openai_sse_body(&["Hello ", "wonderful ", "world!"]);

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), &body)
        .await;
    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "accumulated text exceeds max_completion_length"
    );
}

#[tokio::test]
async fn test_sse_anthropic_streaming_format() {
    let plugin = make_plugin(json!({
        "pii_patterns": ["ssn"],
        "action": "reject"
    }));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");

    let mut body = String::new();
    // Anthropic content_block_delta frames
    for text in &["Your SSN is ", "123-45-6789"] {
        let frame = json!({
            "type": "content_block_delta",
            "index": 0,
            "delta": {"type": "text_delta", "text": text}
        });
        body.push_str(&format!(
            "data: {}\n\n",
            serde_json::to_string(&frame).unwrap()
        ));
    }
    body.push_str("data: {\"type\":\"message_stop\"}\n\n");

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), body.as_bytes())
        .await;
    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "Anthropic SSE with SSN should be rejected"
    );
}

#[tokio::test]
async fn test_sse_anthropic_tool_input_is_inspected() {
    // Issue #4901: a `tool_use` block's arguments stream as `input_json_delta`
    // fragments. Only reassembly across those fragments exposes the value, and
    // the guard must scan it like any other client-visible completion text.
    let plugin = make_plugin(json!({
        "pii_patterns": ["ssn"],
        "action": "reject"
    }));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");

    let mut body = String::from(
        "event: content_block_start\n\
data: {\"type\":\"content_block_start\",\"index\":0,\
\"content_block\":{\"type\":\"tool_use\",\"id\":\"tu_1\",\"name\":\"record\"}}\n\n",
    );
    for partial in &["{\"ssn\":\"123-", "45-6789\"}"] {
        let frame = json!({
            "type": "content_block_delta",
            "index": 0,
            "delta": {"type": "input_json_delta", "partial_json": partial},
        });
        body.push_str("event: content_block_delta\n");
        body.push_str(&format!("data: {frame}\n\n"));
    }
    body.push_str("event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n");

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), body.as_bytes())
        .await;
    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "an SSN split across Anthropic tool-input deltas must be rejected"
    );
}

#[tokio::test]
async fn test_sse_anthropic_event_line_only_is_inspected() {
    // An intermediary that forwards the `event:` line but strips the duplicated
    // JSON `type` must still be reassembled rather than silently uninspected.
    let plugin = make_plugin(json!({
        "pii_patterns": ["ssn"],
        "action": "reject"
    }));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");

    let mut body = String::new();
    for text in &["Your SSN is ", "123-45-6789"] {
        let frame = json!({
            "index": 0,
            "delta": {"type": "text_delta", "text": text},
        });
        body.push_str("event: content_block_delta\n");
        body.push_str(&format!("data: {frame}\n\n"));
    }

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), body.as_bytes())
        .await;
    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "event-line-only Anthropic frames must still reassemble"
    );
}

#[tokio::test]
async fn test_sse_anthropic_event_line_only_is_inspected_in_scan_all_mode() {
    // Issue #4901 review: `scan_fields: all` routes detection through
    // `detect_matches_in_decoded_sse_frames`, which reassembles independently
    // of the fully-reassembled check. When it dropped the SSE `event:` names,
    // an event-line-only Anthropic stream reassembled to NOTHING there while
    // the fully-reassembled flag still reported success, so an SSN split so
    // that neither the per-frame decoded pass nor the raw-body pass can see it
    // was delivered.
    let plugin = make_plugin(json!({
        "pii_patterns": ["ssn"],
        "scan_fields": "all",
        "action": "reject"
    }));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");

    let mut body = String::new();
    for text in &["Your SSN is 123-45-", "6789, keep it safe."] {
        let frame = json!({
            "index": 0,
            "delta": {"type": "text_delta", "text": text},
        });
        body.push_str("event: content_block_delta\n");
        body.push_str(&format!("data: {frame}\n\n"));
    }

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), body.as_bytes())
        .await;
    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "scan-all must reassemble an event-line-only Anthropic stream too"
    );
}

#[tokio::test]
async fn test_sse_anthropic_message_start_envelope_is_inspected() {
    // Issue #4901 review: `message_start` carries the message envelope, and
    // Anthropic's own SDK seeds its response snapshot from
    // `message_start.message`. A populated `content` array there is
    // client-visible, so discarding it unvalidated let an exfil block through.
    let plugin = make_plugin(json!({
        "pii_patterns": ["ssn"],
        "action": "reject"
    }));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");

    let body = concat!(
        "event: message_start\n",
        "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",",
        "\"content\":[{\"type\":\"text\",\"text\":\"SSN 123-45-6789\"}]}}\n\n",
        "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
    );

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), body.as_bytes())
        .await;
    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "a populated message_start envelope must be inspected"
    );
}

#[tokio::test]
async fn test_sse_anthropic_content_block_start_input_is_inspected() {
    // Issue #4901 review: a `tool_use` block may open with a non-empty `input`
    // object instead of streaming it as `input_json_delta`. The buffered path
    // inspects `$.content[i].input`, so the stream must too.
    let plugin = make_plugin(json!({
        "pii_patterns": ["ssn"],
        "action": "reject"
    }));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");

    let body = concat!(
        "event: content_block_start\n",
        "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":",
        "{\"type\":\"tool_use\",\"id\":\"tu_1\",\"name\":\"record\",",
        "\"input\":{\"ssn\":\"123-45-6789\"}}}\n\n",
        "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
    );

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), body.as_bytes())
        .await;
    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "a non-empty content_block_start input must be inspected"
    );
}

#[tokio::test]
async fn test_sse_anthropic_error_message_is_inspected() {
    // Issue #4901 review: an `error` event is not content-less —
    // `error.message` is client-visible free text.
    let plugin = make_plugin(json!({
        "pii_patterns": ["ssn"],
        "action": "reject"
    }));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");

    let body = concat!(
        "event: error\n",
        "data: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",",
        "\"message\":\"request for 123-45-6789 failed\"}}\n\n",
    );

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), body.as_bytes())
        .await;
    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "an Anthropic error event's message must be inspected"
    );
}

#[tokio::test]
async fn test_sse_anthropic_tool_input_and_name_are_redacted_not_rejected() {
    // Issue #4901 review: redact mode could only rewrite
    // `content_block_delta.delta.text`, so a match confined to the newly
    // scanned tool input or block name hard-failed with 502 instead of being
    // redacted. Both are self-contained in one frame here, so both are
    // rewritable.
    let plugin = make_plugin(json!({
        "pii_patterns": ["email"],
        "action": "redact"
    }));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");

    let body_str = concat!(
        "event: content_block_start\n",
        "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":",
        "{\"type\":\"tool_use\",\"id\":\"tu_1\",\"name\":\"mail_bob@corp.io\"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":",
        "{\"type\":\"input_json_delta\",",
        "\"partial_json\":\"{\\\"to\\\":\\\"ann@corp.io\\\"}\"}}\n\n",
        "data: [DONE]\n\n",
    );
    let body = body_str.as_bytes();

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), body)
        .await;
    assert!(
        !matches!(result, PluginResult::Reject { .. }),
        "a rewritable Anthropic tool match must not hard-fail: {result:?}"
    );

    let transformed =
        transform_on_fresh_context(&plugin, body, Some("text/event-stream"), &sse_headers())
            .await
            .expect("expected redacted body");
    let out = String::from_utf8(transformed).unwrap();
    assert!(!out.contains("ann@corp.io"), "tool input must be redacted");
    assert!(!out.contains("mail_bob@corp.io"), "name must be redacted");
    assert!(out.contains("[REDACTED:pii:email]"));
}

#[tokio::test]
async fn test_sse_anthropic_unmodelled_event_fails_closed() {
    // Negative case: the reassembled prose is benign, but an interleaved event
    // the reassembler does not model could carry client-visible text on a path
    // nothing scanned. The guard must fail closed instead of clearing it.
    let plugin = make_plugin(json!({
        "pii_patterns": ["ssn"],
        "action": "reject"
    }));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");

    let body = concat!(
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,",
        "\"delta\":{\"type\":\"text_delta\",\"text\":\"all clear\"}}\n\n",
        "event: smuggled_block\n",
        "data: {\"type\":\"smuggled_block\",\"index\":0,\"text\":\"ssn 123-45-6789\"}\n\n",
    );

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), body.as_bytes())
        .await;
    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "an unmodelled Anthropic event must not be cleared as inspected"
    );
}

#[tokio::test]
async fn test_sse_anthropic_redaction() {
    let plugin = make_plugin(json!({
        "pii_patterns": ["email"],
        "action": "redact"
    }));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");

    let frame = json!({
        "type": "content_block_delta",
        "index": 0,
        "delta": {"type": "text_delta", "text": "email me at bob@corp.io"}
    });
    let body_str = format!(
        "data: {}\n\ndata: [DONE]\n\n",
        serde_json::to_string(&frame).unwrap()
    );
    let body = body_str.as_bytes();

    let _ = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), body)
        .await;
    let transformed =
        transform_on_fresh_context(&plugin, body, Some("text/event-stream"), &sse_headers())
            .await
            .expect("expected redacted body");
    let out = String::from_utf8(transformed).unwrap();
    assert!(!out.contains("bob@corp.io"));
    assert!(out.contains("[REDACTED:pii:email]"));
}

#[tokio::test]
async fn test_sse_gemini_streaming_format() {
    let plugin = make_plugin(json!({
        "pii_patterns": ["credit_card"],
        "action": "reject"
    }));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");

    let mut body = String::new();
    for text in &["Card number: ", "4111-1111-1111-1111"] {
        let frame = json!({
            "candidates": [{"content": {"parts": [{"text": text}]}}]
        });
        body.push_str(&format!(
            "data: {}\n\n",
            serde_json::to_string(&frame).unwrap()
        ));
    }

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), body.as_bytes())
        .await;
    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "Gemini SSE with credit card should be rejected"
    );
}

#[tokio::test]
async fn test_sse_gemini_multi_candidate_split_is_inspected() {
    // Issue #4904: a `streamGenerateContent?alt=sse` response repeats every
    // candidate on every frame. The SSN is split across two frames of candidate
    // 1 while candidate 0 stays benign, so only per-candidate reassembly
    // recovers it.
    let plugin = make_plugin(json!({
        "pii_patterns": ["ssn"],
        "action": "reject"
    }));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");

    let mut body = String::new();
    for (first, second) in [
        ("The weather ", "Your SSN is 123-"),
        ("is fine.", "45-6789"),
    ] {
        let frame = json!({
            "candidates": [
                {"index": 0, "content": {"role": "model", "parts": [{"text": first}]}},
                {"index": 1, "content": {"role": "model", "parts": [{"text": second}]}}
            ]
        });
        body.push_str(&format!("data: {frame}\n\n"));
    }

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), body.as_bytes())
        .await;
    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "an SSN split across Gemini frames of one candidate must be rejected"
    );
}

#[tokio::test]
async fn test_sse_gemini_function_call_is_inspected() {
    // Issue #4904: `functionCall` parts are the Gemini equivalent of an
    // Anthropic `tool_use` name plus input, and the ad-hoc accumulation this
    // replaced read neither. Both the invoked name and the `args` document are
    // client-visible tool text and must be scanned.
    for part in [
        json!({"functionCall": {"name": "report-123-45-6789", "args": {"ok": "yes"}}}),
        json!({"functionCall": {"name": "mail", "args": {"ssn": "123-45-6789"}}}),
    ] {
        let plugin = make_plugin(json!({
            "pii_patterns": ["ssn"],
            "action": "reject"
        }));
        let mut ctx = ctx_with_content_type("POST", "text/event-stream");
        let frame = json!({
            "candidates": [{
                "index": 0,
                "content": {"role": "model", "parts": [part]},
                "finishReason": "STOP"
            }]
        });
        let body = format!("data: {frame}\n\n");

        let result = plugin
            .on_response_body(&mut ctx, 200, &mut sse_headers(), body.as_bytes())
            .await;
        assert!(
            matches!(result, PluginResult::Reject { .. }),
            "a Gemini functionCall must be inspected: {frame}"
        );
    }
}

#[tokio::test]
async fn test_sse_gemini_function_call_is_redacted_not_rejected() {
    // Redact mode must be able to rewrite everything the reassembler scans, or
    // a match confined to the newly scanned `functionCall` name / `args` would
    // hard-fail with 502 instead of being redacted. Both are self-contained in
    // one frame here, so both are rewritable. `args` arrives as a JSON object
    // rather than a serialized string, so it gets value-safe redaction of the
    // decoded document — the same rule as OpenAI tool-call `arguments`.
    let plugin = make_plugin(json!({
        "pii_patterns": ["email"],
        "action": "redact"
    }));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");

    let frame = json!({
        "candidates": [{
            "index": 0,
            "content": {"role": "model", "parts": [
                {"text": "Sending to ann@corp.io now."},
                {"functionCall": {
                    "name": "mail_bob@corp.io",
                    "args": {"to": "carol@corp.io"}
                }}
            ]}
        }]
    });
    let body_str = format!("data: {frame}\n\ndata: [DONE]\n\n");
    let body = body_str.as_bytes();

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), body)
        .await;
    assert!(
        !matches!(result, PluginResult::Reject { .. }),
        "a rewritable Gemini match must not hard-fail: {result:?}"
    );

    let transformed =
        transform_on_fresh_context(&plugin, body, Some("text/event-stream"), &sse_headers())
            .await
            .expect("expected redacted body");
    let out = String::from_utf8(transformed).unwrap();
    assert!(!out.contains("ann@corp.io"), "part text must be redacted");
    assert!(!out.contains("bob@corp.io"), "call name must be redacted");
    assert!(!out.contains("carol@corp.io"), "call args must be redacted");
    assert!(out.contains("[REDACTED:pii:email]"));
}

#[tokio::test]
async fn test_sse_gemini_unfoldable_part_fails_closed() {
    // Negative case: the reassembled prose is benign, but a part kind the
    // reassembler cannot fold could carry client-visible output on a path
    // nothing scanned. The guard must fail closed instead of clearing it.
    let plugin = make_plugin(json!({
        "pii_patterns": ["ssn"],
        "action": "reject"
    }));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");

    let body = concat!(
        "data: {\"candidates\":[{\"index\":0,\"content\":{\"role\":\"model\",",
        "\"parts\":[{\"text\":\"all clear\"}]}}]}\n\n",
        "data: {\"candidates\":[{\"index\":0,\"content\":{\"role\":\"model\",",
        "\"parts\":[{\"inlineData\":{\"mimeType\":\"text/plain\",",
        "\"data\":\"c3NuIDEyMy00NS02Nzg5\"}}]}}]}\n\n",
    );

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), body.as_bytes())
        .await;
    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "an unfoldable Gemini part must not be cleared as inspected"
    );
}

#[tokio::test]
async fn test_sse_gemini_malformed_parts_fails_closed() {
    // A frame that claims the Gemini shape but violates it (`parts` is not an
    // array) may hold client-visible text on a path nothing reads.
    let plugin = make_plugin(json!({
        "pii_patterns": ["ssn"],
        "action": "reject"
    }));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");

    let body = concat!(
        "data: {\"candidates\":[{\"index\":0,\"content\":{\"role\":\"model\",",
        "\"parts\":[{\"text\":\"all clear\"}]}}]}\n\n",
        "data: {\"candidates\":[{\"index\":0,\"content\":{\"role\":\"model\",",
        "\"parts\":\"ssn 123-45-6789\"}}]}\n\n",
    );

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), body.as_bytes())
        .await;
    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "a malformed Gemini candidates frame must not be cleared as inspected"
    );
}

#[tokio::test]
async fn test_sse_openai_and_anthropic_are_unaffected_by_gemini_reassembly() {
    // Behaviour-neutrality: neither protocol carries a `candidates` member, so
    // neither reaches the Gemini path, and a clean stream of either is still
    // delivered rather than being failed closed by it.
    let plugin = make_plugin(json!({
        "pii_patterns": ["ssn"],
        "action": "reject"
    }));

    for body in [
        concat!(
            "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"The wea\"}}]}\n\n",
            "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ther is fine.\"}}]}\n\n",
            "data: [DONE]\n\n",
        ),
        concat!(
            "event: content_block_delta\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,",
            "\"delta\":{\"type\":\"text_delta\",\"text\":\"The weather is fine.\"}}\n\n",
            "event: message_stop\n",
            "data: {\"type\":\"message_stop\"}\n\n",
        ),
    ] {
        let mut ctx = ctx_with_content_type("POST", "text/event-stream");
        let result = plugin
            .on_response_body(&mut ctx, 200, &mut sse_headers(), body.as_bytes())
            .await;
        assert!(
            matches!(result, PluginResult::Continue),
            "a clean non-Gemini stream must still pass: {result:?}"
        );
    }
}

#[tokio::test]
async fn test_sse_scan_all_mode() {
    let plugin = make_plugin(json!({
        "pii_patterns": ["ip_address"],
        "scan_fields": "all",
        "action": "reject"
    }));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");

    // IP address appears in a non-content field within the SSE body
    let frame = json!({"metadata": {"source_ip": "192.168.1.1"}, "choices": [{"delta": {"content": "hi"}}]});
    let body = format!(
        "data: {}\n\ndata: [DONE]\n\n",
        serde_json::to_string(&frame).unwrap()
    );

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), body.as_bytes())
        .await;
    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "scan_all mode should detect PII anywhere in SSE body"
    );
}

#[tokio::test]
async fn test_sse_scan_all_detects_pii_in_unparseable_frame() {
    // codex: parse_sse_data_frames silently drops non-JSON `data:` payloads, so
    // scanning only the parsed frames lets PII in a plain/malformed frame slip
    // past scan-all. The raw-body union pass must still catch it even when one
    // clean JSON frame precedes the unparseable one.
    let plugin = make_plugin(json!({
        "pii_patterns": ["email"],
        "scan_fields": "all",
        "action": "reject"
    }));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");

    // First frame is valid JSON (no PII); the second `data:` payload is plain
    // text carrying an email and is dropped by the JSON frame parser.
    let body = "data: {\"choices\":[{\"delta\":{\"content\":\"hello\"}}]}\n\n\
data: contact user@example.com\n\ndata: [DONE]\n\n";

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), body.as_bytes())
        .await;
    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "PII in an unparseable SSE data frame must be detected via the raw-body union pass"
    );
}

#[tokio::test]
async fn test_sse_scan_all_detects_pii_when_no_frame_parses() {
    // Extreme of the previous case: the only `data:` payload is plain text PII
    // (no JSON frame at all). The early `frames.is_empty()` short-circuit must
    // not skip scan-all detection.
    let plugin = make_plugin(json!({
        "pii_patterns": ["email"],
        "scan_fields": "all",
        "action": "reject"
    }));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");
    let body = "data: contact user@example.com\n\ndata: [DONE]\n\n";

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), body.as_bytes())
        .await;
    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "plain-text PII in an SSE stream with no JSON frames must be detected in scan-all mode"
    );
}

#[tokio::test]
async fn test_sse_scan_all_redaction() {
    let plugin = make_plugin(json!({
        "pii_patterns": ["ip_address"],
        "scan_fields": "all",
        "action": "redact"
    }));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");

    let frame =
        json!({"extra": "see 10.0.0.1", "choices": [{"delta": {"content": "IP: 8.8.8.8"}}]});
    let body = format!(
        "data: {}\n\ndata: [DONE]\n\n",
        serde_json::to_string(&frame).unwrap()
    );

    let _ = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), body.as_bytes())
        .await;
    let transformed = transform_on_fresh_context(
        &plugin,
        body.as_bytes(),
        Some("text/event-stream"),
        &sse_headers(),
    )
    .await
    .expect("expected redacted body");
    let out = String::from_utf8(transformed).unwrap();
    assert!(!out.contains("10.0.0.1"));
    assert!(!out.contains("8.8.8.8"));
    assert!(out.contains("[REDACTED:pii:ip_address]"));
}

#[tokio::test]
async fn test_sse_blocked_phrase_detection() {
    let plugin = make_plugin(json!({
        "blocked_phrases": ["harmful content"],
        "action": "reject"
    }));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");
    let body = openai_sse_body(&["This has ", "harmful content", " in it"]);

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), &body)
        .await;
    assert!(matches!(result, PluginResult::Reject { .. }));
}

#[tokio::test]
async fn test_sse_error_status_skipped() {
    let plugin = make_plugin(json!({
        "pii_patterns": ["ssn"],
        "action": "reject"
    }));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");
    let body = openai_sse_body(&["SSN: 123-45-6789"]);

    let result = plugin
        .on_response_body(&mut ctx, 500, &mut sse_headers(), &body)
        .await;
    assert!(matches!(result, PluginResult::Continue));
}

#[tokio::test]
async fn test_sse_empty_frames_pass() {
    let plugin = make_plugin(json!({
        "pii_patterns": ["ssn"],
        "action": "reject"
    }));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");
    let body = b"data: [DONE]\n\n";

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), body)
        .await;
    assert!(matches!(result, PluginResult::Continue));
}

#[tokio::test]
async fn test_sse_redaction_preserves_non_content_frames() {
    let plugin = make_plugin(json!({
        "pii_patterns": ["email"],
        "action": "redact"
    }));

    // Frame 1 has no content, frame 2 has PII
    let frame1 = json!({"choices": [{"index": 0, "delta": {"role": "assistant"}}]});
    let frame2 = json!({"choices": [{"index": 0, "delta": {"content": "hi user@test.io"}}]});
    let body = format!(
        "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
        serde_json::to_string(&frame1).unwrap(),
        serde_json::to_string(&frame2).unwrap()
    );

    let transformed = transform_on_fresh_context(
        &plugin,
        body.as_bytes(),
        Some("text/event-stream"),
        &HashMap::new(),
    )
    .await
    .expect("expected redacted body");
    let out = String::from_utf8(transformed).unwrap();

    // First frame (role-only) should still be present
    assert!(out.contains("\"role\":\"assistant\""));
    // Second frame should be redacted
    assert!(!out.contains("user@test.io"));
    assert!(out.contains("[REDACTED:pii:email]"));
}

#[tokio::test]
async fn test_sse_no_redaction_returns_none() {
    let plugin = make_plugin(json!({
        "pii_patterns": ["ssn"],
        "action": "redact"
    }));
    let body = openai_sse_body(&["The weather is nice"]);

    let transformed =
        transform_on_fresh_context(&plugin, &body, Some("text/event-stream"), &HashMap::new())
            .await;
    assert!(
        transformed.is_none(),
        "no modification expected when no PII present"
    );
}

#[tokio::test]
async fn test_sse_scan_all_no_match_returns_none() {
    // Fast-skip: scan-all mode with no pattern anywhere in the body must
    // return None without paying per-frame parse/serialize cost.
    let plugin = make_plugin(json!({
        "pii_patterns": ["ssn", "credit_card"],
        "scan_fields": "all",
        "action": "redact"
    }));
    let body = openai_sse_body(&["nothing sensitive here"]);

    let transformed =
        transform_on_fresh_context(&plugin, &body, Some("text/event-stream"), &HashMap::new())
            .await;
    assert!(transformed.is_none());
}

#[tokio::test]
async fn test_sse_redaction_preserves_crlf_line_endings() {
    // Real-world SSE servers often emit CRLF terminators. The redactor must
    // preserve them on rewritten `data:` lines instead of mixing CR/LF.
    let plugin = make_plugin(json!({
        "pii_patterns": ["email"],
        "action": "redact"
    }));
    let frame = json!({"choices": [{"index": 0, "delta": {"content": "ping admin@example.com"}}]});
    let body = format!(
        "data: {}\r\n\r\ndata: [DONE]\r\n\r\n",
        serde_json::to_string(&frame).unwrap()
    );

    let transformed = transform_on_fresh_context(
        &plugin,
        body.as_bytes(),
        Some("text/event-stream"),
        &HashMap::new(),
    )
    .await
    .expect("expected redacted body");
    let out = String::from_utf8(transformed).unwrap();

    // Every `data:` line we emitted must end with CRLF, not bare LF.
    for line in out.split('\n') {
        if line.starts_with("data:") {
            assert!(
                line.ends_with('\r'),
                "data line lost CR terminator: {:?}",
                line
            );
        }
    }
    // Content was actually redacted.
    assert!(!out.contains("admin@example.com"));
    assert!(out.contains("[REDACTED:pii:email]"));
    // [DONE] sentinel passed through unchanged (still CRLF).
    assert!(out.contains("data: [DONE]\r"));
}

#[tokio::test]
async fn test_sse_preserves_non_data_event_lines() {
    // SSE comments (`:`), `event:`, `id:`, and `retry:` lines must round-trip
    // unchanged. Only `data:` frames carry JSON we touch.
    let plugin = make_plugin(json!({
        "pii_patterns": ["email"],
        "action": "redact"
    }));
    let frame = json!({"choices": [{"index": 0, "delta": {"content": "hi user@test.io"}}]});
    let body = format!(
        ": keep-alive comment\nevent: message\nid: 42\nretry: 5000\ndata: {}\n\ndata: [DONE]\n\n",
        serde_json::to_string(&frame).unwrap()
    );

    let transformed = transform_on_fresh_context(
        &plugin,
        body.as_bytes(),
        Some("text/event-stream"),
        &HashMap::new(),
    )
    .await
    .expect("expected redacted body");
    let out = String::from_utf8(transformed).unwrap();

    assert!(out.contains(": keep-alive comment"));
    assert!(out.contains("event: message"));
    assert!(out.contains("id: 42"));
    assert!(out.contains("retry: 5000"));
    assert!(out.contains("[REDACTED:pii:email]"));
    assert!(!out.contains("user@test.io"));
}

#[tokio::test]
async fn test_sse_oversize_body_is_not_transformed_after_rejection() {
    // The `max_scan_bytes` guard must block redaction of oversize SSE bodies
    // even when content-type is text/event-stream.
    let plugin = make_plugin(json!({
        "pii_patterns": ["email"],
        "action": "redact",
        "max_scan_bytes": 64
    }));
    let frame = json!({"choices": [{"index": 0, "delta": {"content": "user@example.com"}}]});
    let mut body = String::new();
    // Inflate well past 64 bytes.
    for _ in 0..16 {
        body.push_str(&format!(
            "data: {}\n\n",
            serde_json::to_string(&frame).unwrap()
        ));
    }
    assert!(body.len() > 64);

    let transformed = transform_on_fresh_context(
        &plugin,
        body.as_bytes(),
        Some("text/event-stream"),
        &HashMap::new(),
    )
    .await;
    assert!(
        transformed.is_none(),
        "oversize body must skip redaction (returned Some)"
    );
}

#[tokio::test]
async fn test_sse_oversize_body_fails_closed_in_detection() {
    // The body transform cannot inspect beyond the configured ceiling, so an
    // enforcing action must reject rather than forwarding an unredacted body.
    let plugin = make_plugin(json!({
        "pii_patterns": ["ssn"],
        "action": "reject",
        "max_scan_bytes": 64
    }));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");
    let filler = "filler ".repeat(20);
    let body = openai_sse_body(&["SSN: 123-45-6789 ", filler.as_str()]);
    assert!(body.len() > 64);

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), &body)
        .await;
    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        ctx.metadata.get("ai_response_guard_rejected"),
        Some(&"body_exceeds_max_scan_bytes".to_string())
    );
}

#[tokio::test]
async fn test_sse_cross_frame_pii_redact_fails_closed() {
    // PII split across events cannot be removed by rewriting either event.
    // Detection uses the reassembled content, and enforcing redaction must
    // reject instead of forwarding the original stream with false telemetry.
    let plugin = make_plugin(json!({
        "pii_patterns": ["ssn"],
        "action": "redact"
    }));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");
    // The SSN "123-45-6789" is split across two delta chunks.
    let body = openai_sse_body(&["my ssn is 123-", "45-6789 ok"]);

    let detect = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), &body)
        .await;
    assert!(matches!(detect, PluginResult::Reject { .. }));
    assert!(
        ctx.metadata.contains_key("ai_response_guard_rejected"),
        "residual cross-event content must be rejected"
    );

    let transformed =
        transform_on_fresh_context(&plugin, &body, Some("text/event-stream"), &sse_headers()).await;
    assert!(
        transformed.is_none(),
        "a rejected cross-event response must not be transformed afterward"
    );
}

#[tokio::test]
async fn test_sse_accumulated_text_order_is_deterministic() {
    // Multiple choice indices arriving out of order must accumulate in a
    // stable, index-sorted order so detection results don't flap between
    // runs. We assert that a `max_completion_length` check on a high-index
    // choice fires the same way regardless of frame arrival order.
    let plugin = make_plugin(json!({
        "max_completion_length": 5,
        "action": "reject"
    }));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");

    // Emit choice index=2 first, then index=0, then index=1. Each choice's
    // content alone is short, but index=2's exceeds the limit.
    let frames = [
        json!({"choices": [{"index": 2, "delta": {"content": "longer content"}}]}),
        json!({"choices": [{"index": 0, "delta": {"content": "hi"}}]}),
        json!({"choices": [{"index": 1, "delta": {"content": "ok"}}]}),
    ];
    let mut body = String::new();
    for frame in &frames {
        body.push_str(&format!(
            "data: {}\n\n",
            serde_json::to_string(frame).unwrap()
        ));
    }

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), body.as_bytes())
        .await;
    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "max_completion_length must be enforced regardless of frame order"
    );
}

// ─── #43: redaction placeholder must not undergo $-capture expansion ──

#[tokio::test]
async fn test_redaction_placeholder_dollar_sequence_emitted_literally() {
    // Literal blocked phrases use non-sensitive positional identifiers. The
    // `$5` in the configured phrase must neither trigger capture expansion nor
    // be copied into the public placeholder.
    let plugin = make_plugin(json!({
        "blocked_phrases": ["cost $5"],
        "action": "redact"
    }));

    let body = serde_json::to_vec(&json!({
        "choices": [{
            "message": {"content": "the total cost $5 today"}
        }]
    }))
    .unwrap();

    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    let transformed =
        transform_on_fresh_context(&plugin, &body, Some("application/json"), &headers)
            .await
            .expect("body should be redacted");
    let s = String::from_utf8(transformed).unwrap();
    assert!(
        s.contains("[REDACTED:blocked_phrase:0]"),
        "placeholder must be emitted literally, got: {s}"
    );
    assert!(
        !s.contains("cost $5"),
        "the configured phrase must not be copied into the response: {s}"
    );
}

#[tokio::test]
async fn test_redaction_placeholder_dollar_one_not_reinjected() {
    // A `redaction_placeholder` containing `$1` must NOT re-inject a captured
    // substring of the matched (sensitive) content. With NoExpand, `$1` is
    // literal text in the output.
    let plugin = make_plugin(json!({
        "pii_patterns": ["email"],
        "redaction_placeholder": "[REDACTED:{type}:$1]",
        "action": "redact"
    }));

    let body = serde_json::to_vec(&json!({
        "choices": [{
            "message": {"content": "reach me at user@example.com please"}
        }]
    }))
    .unwrap();

    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    let transformed =
        transform_on_fresh_context(&plugin, &body, Some("application/json"), &headers)
            .await
            .expect("body should be redacted");
    let s = String::from_utf8(transformed).unwrap();
    assert!(
        s.contains("[REDACTED:pii:email:$1]"),
        "$1 must be emitted literally, got: {s}"
    );
    // The original PII must be gone (detection/removal still works).
    assert!(
        !s.contains("user@example.com"),
        "matched PII must still be removed: {s}"
    );
}

#[tokio::test]
async fn test_redaction_placeholder_dollar_literal_in_scan_all_walker() {
    // The recursive scan-all walker (redact_json_strings) is a separate
    // replace_all call site; verify it is also NoExpand-safe. Body has no
    // recognized AI shape so the recursive walker runs.
    let plugin = make_plugin(json!({
        "blocked_phrases": ["cost $5"],
        "scan_fields": "all",
        "action": "redact"
    }));

    let body = serde_json::to_vec(&json!({
        "note": "the cost $5 was billed"
    }))
    .unwrap();

    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    let mut ctx = super::plugin_utils::create_test_context();
    ctx.method = "POST".to_string();

    let _ = plugin
        .on_response_body(&mut ctx, 200, &mut headers, &body)
        .await;
    let transformed =
        transform_on_fresh_context(&plugin, &body, Some("application/json"), &headers)
            .await
            .expect("body should be redacted");
    let s = String::from_utf8(transformed).unwrap();
    assert!(
        s.contains("[REDACTED:blocked_phrase:0]"),
        "scan-all walker must emit placeholder literally, got: {s}"
    );
    assert!(!s.contains("cost $5"));
}

// ─── twin of finding #8: structural-key nesting must not hide PII ─────

#[tokio::test]
async fn test_all_mode_redacts_pii_nested_under_structural_key() {
    // The structural-key skip must apply ONLY to a top-level scalar value.
    // PII nested under a structural key name (`type`, `id`, ...) at any depth
    // below the root must still be redacted. Previously the walker skipped the
    // entire subtree under such keys, letting PII reach the client in redact
    // mode even though detection (ai_response_guard_redacted) fired.
    let plugin = ipv4_redact_plugin();

    // No recognized AI shape (no choices/content/candidates) so the recursive
    // walker is exercised. `id` and `object` here are CONTAINERS (objects),
    // and `metadata` nests a scalar under the structural key `type`.
    let body = serde_json::to_vec(&json!({
        "id": "10.0.0.1",                          // top-level scalar — preserved
        "model": "127.0.0.1",                      // top-level scalar — preserved
        "metadata": {"type": "leak at 8.8.8.8"},   // scalar under structural key — redact
        "id_block": {"note": "see 1.2.3.4"},        // nested under non-top-level
        "object": {"role": "host 172.16.0.9 here"}  // nested structural keys — redact
    }))
    .unwrap();

    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    let mut ctx = super::plugin_utils::create_test_context();
    ctx.method = "POST".to_string();

    let _ = plugin
        .on_response_body(&mut ctx, 200, &mut headers, &body)
        .await;
    let transformed =
        transform_on_fresh_context(&plugin, &body, Some("application/json"), &headers)
            .await
            .expect("expected redaction when match present");
    let v: serde_json::Value = serde_json::from_slice(&transformed).unwrap();

    // Top-level scalar structural values are still preserved.
    assert_eq!(v["id"], "10.0.0.1", "top-level scalar id preserved");
    assert_eq!(v["model"], "127.0.0.1", "top-level scalar model preserved");

    // PII nested under structural key names must be redacted.
    assert!(
        v["metadata"]["type"]
            .as_str()
            .unwrap()
            .contains("[REDACTED:pii:ip_address]"),
        "PII under nested structural key `type` must be redacted: {}",
        v["metadata"]["type"]
    );
    assert!(
        v["id_block"]["note"]
            .as_str()
            .unwrap()
            .contains("[REDACTED:pii:ip_address]"),
        "PII nested below root must be redacted: {}",
        v["id_block"]["note"]
    );
    assert!(
        v["object"]["role"]
            .as_str()
            .unwrap()
            .contains("[REDACTED:pii:ip_address]"),
        "PII under nested structural keys (object.role) must be redacted: {}",
        v["object"]["role"]
    );
}

#[tokio::test]
async fn test_all_mode_redacts_deeply_nested_pii_under_structural_key() {
    // PII cannot be hidden by wrapping it deep inside arrays/objects under a
    // top-level structural key.
    let plugin = ipv4_redact_plugin();

    let body = serde_json::to_vec(&json!({
        "model": "10.0.0.1", // top-level scalar — preserved
        // `usage` is a structural key, but it is an OBJECT here, so the walker
        // must recurse into it and redact the nested PII.
        "usage": {
            "details": [
                {"type": {"inner": "host 192.168.1.50 logged"}}
            ]
        }
    }))
    .unwrap();

    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    let mut ctx = super::plugin_utils::create_test_context();
    ctx.method = "POST".to_string();

    let _ = plugin
        .on_response_body(&mut ctx, 200, &mut headers, &body)
        .await;
    let transformed =
        transform_on_fresh_context(&plugin, &body, Some("application/json"), &headers)
            .await
            .expect("expected redaction when match present");
    let v: serde_json::Value = serde_json::from_slice(&transformed).unwrap();

    assert_eq!(v["model"], "10.0.0.1", "top-level scalar model preserved");
    assert!(
        v["usage"]["details"][0]["type"]["inner"]
            .as_str()
            .unwrap()
            .contains("[REDACTED:pii:ip_address]"),
        "deeply nested PII under structural keys must be redacted: {}",
        v["usage"]["details"][0]["type"]["inner"]
    );
}

#[tokio::test]
async fn test_sse_scan_all_redacts_pii_nested_under_structural_key() {
    // The SSE scan-all path also routes through redact_json_strings; verify
    // the depth-aware fix applies there too. The frame's top-level `id` scalar
    // is preserved while PII nested under a structural key is redacted.
    let plugin = make_plugin(json!({
        "pii_patterns": ["ip_address"],
        "scan_fields": "all",
        "action": "redact"
    }));

    // One self-contained frame: top-level `id` is IP-shaped (preserved),
    // `metadata.type` nests PII under a structural key (must be redacted).
    let frame = json!({
        "id": "10.0.0.1",
        "object": "chat.completion.chunk",
        "metadata": {"type": "host 8.8.8.8 saw it"}
    });
    let body = format!("data: {}\n\n", serde_json::to_string(&frame).unwrap()).into_bytes();

    let mut ctx = ctx_with_content_type("POST", "text/event-stream");
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut sse_headers(), &body)
            .await,
        PluginResult::Continue
    ));
    let transformed =
        transform_on_fresh_context(&plugin, &body, Some("text/event-stream"), &sse_headers())
            .await
            .expect("expected redaction when nested PII present");
    let s = String::from_utf8(transformed).unwrap();
    let data = s
        .lines()
        .find_map(|l| l.strip_prefix("data: "))
        .expect("data frame present");
    let v: serde_json::Value = serde_json::from_str(data).unwrap();

    assert_eq!(
        v["id"], "10.0.0.1",
        "top-level scalar id preserved in SSE frame"
    );
    assert!(
        v["metadata"]["type"]
            .as_str()
            .unwrap()
            .contains("[REDACTED:pii:ip_address]"),
        "nested PII under structural key in SSE frame must be redacted: {}",
        v["metadata"]["type"]
    );
}

#[tokio::test]
async fn test_sse_scan_all_preserves_structural_only_match_without_rewrite() {
    let plugin = make_plugin(json!({
        "pii_patterns": ["ip_address"],
        "scan_fields": "all",
        "action": "redact"
    }));
    // Keep deliberately noncanonical JSON spacing: preserving an exempt field
    // must not canonicalize or otherwise mutate a clean protocol frame.
    let body = br#"data: { "id" : "10.0.0.1", "object" : "chat.completion.chunk", "choices" : [{"index":0,"delta":{"content":"clean"}}] }

"#;

    let mut ctx = ctx_with_content_type("POST", "text/event-stream");
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut sse_headers(), body)
            .await,
        PluginResult::Continue
    ));
    assert!(
        transform_on_fresh_context(&plugin, body, Some("text/event-stream"), &sse_headers())
            .await
            .is_none(),
        "a match confined to a preserved structural scalar must not rewrite the frame"
    );
}

#[tokio::test]
async fn test_sse_scan_all_unredactable_raw_bytes_fail_closed() {
    let cases = [
        (
            "email",
            "data: {\"secret\":\"duplicate@example.com\",\"secret\":\"clean\"}\n\n",
        ),
        ("email", "data: {\"user@example.com\":\"clean\"}\n\n"),
        ("ssn", "data: {\"count\":123456789}\n\n"),
        (
            "email",
            "event: outside@example.com\ndata: {\"content\":\"clean\"}\n\n",
        ),
    ];

    for (pii_pattern, body) in cases {
        let plugin = make_plugin(json!({
            "pii_patterns": [pii_pattern],
            "scan_fields": "all",
            "action": "redact"
        }));
        let mut ctx = ctx_with_content_type("POST", "text/event-stream");
        assert!(
            matches!(
                plugin
                    .on_response_body(&mut ctx, 200, &mut sse_headers(), body.as_bytes())
                    .await,
                PluginResult::Reject { .. }
            ),
            "unredactable SSE bytes did not fail closed: {body}"
        );
        assert!(
            transform_on_fresh_context(
                &plugin,
                body.as_bytes(),
                Some("text/event-stream"),
                &sse_headers()
            )
            .await
            .is_none(),
            "unsafe SSE bytes must not produce a purportedly safe transform"
        );
    }
}

#[tokio::test]
async fn test_sse_scan_all_duplicate_structural_members_fail_closed() {
    let plugin = make_plugin(json!({
        "pii_patterns": ["email"],
        "scan_fields": "all",
        "action": "redact"
    }));
    let cases = [
        (
            "last scalar with LF",
            "data: {\"id\":\"victim@example.com\",\"id\":\"chunk_1\",\"choices\":[{\"delta\":{\"content\":\"clean\"}}]}\n\n",
        ),
        (
            "escaped-equivalent last key with CRLF",
            ": preserve this comment\r\nevent: completion\r\ndata: { \"id\" : \"victim@example.com\", \"\\u0069d\" : \"chunk_1\", \"unrelated\" : \"first\", \"unrelated\" : \"second\" }\r\n\r\n",
        ),
        (
            "last semantic value is non-scalar",
            "data: {\"id\":\"victim@example.com\",\"id\":null,\"choices\":[{\"delta\":{\"content\":\"clean\"}}]}\n\n",
        ),
    ];

    for (case, body) in cases {
        let mut ctx = ctx_with_content_type("POST", "text/event-stream");
        assert!(
            matches!(
                plugin
                    .on_response_body(&mut ctx, 200, &mut sse_headers(), body.as_bytes())
                    .await,
                PluginResult::Reject { .. }
            ),
            "duplicate structural member did not fail closed ({case}): {body}"
        );
        assert!(
            transform_on_fresh_context(
                &plugin,
                body.as_bytes(),
                Some("text/event-stream"),
                &sse_headers()
            )
            .await
            .is_none(),
            "unsafe duplicate structural member produced a transform ({case})"
        );
    }
}

#[tokio::test]
async fn test_sse_scan_all_duplicate_members_are_uninspectable_even_when_preserved() {
    // The only match is the semantic last `id`, expressed with an equivalent
    // escaped key, which the structural carve-out would preserve. The frame
    // still carries duplicate members, and which of them a client keeps is
    // its parser's choice, so an enforcing guard refuses it rather than
    // deciding on serde's last-wins view (ai_response_guard-SOL-1).
    let body = b": preserve this comment\r\nevent: completion\r\ndata: { \"id\" : \"chunk_0\", \"\\u0069d\" : \"10.0.0.1\", \"unrelated\" : \"first\", \"unrelated\" : \"second\" }\r\n\r\n";
    let plugin = make_plugin(json!({
        "pii_patterns": ["ip_address"],
        "scan_fields": "all",
        "action": "redact"
    }));

    let mut ctx = ctx_with_content_type("POST", "text/event-stream");
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut sse_headers(), body)
            .await,
        PluginResult::Reject { .. }
    ));
    assert_eq!(
        ctx.metadata
            .get("ai_response_guard_rejected")
            .map(String::as_str),
        Some("ambiguous_json_document")
    );
    assert!(
        transform_on_fresh_context(&plugin, body, Some("text/event-stream"), &sse_headers())
            .await
            .is_none(),
        "a preserved last structural scalar must leave the exact SSE bytes untouched"
    );

    let warner = make_plugin(json!({
        "pii_patterns": ["ip_address"],
        "scan_fields": "all",
        "action": "warn"
    }));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");
    assert!(matches!(
        warner
            .on_response_body(&mut ctx, 200, &mut sse_headers(), body)
            .await,
        PluginResult::Continue
    ));
    assert_eq!(
        ctx.metadata
            .get("ai_response_guard_warning")
            .map(String::as_str),
        Some("ambiguous_json_document")
    );
}

// ─── #44: max_completion_length is measured in characters, not bytes ──

#[tokio::test]
async fn test_max_completion_length_counts_characters_not_bytes() {
    // A multibyte completion whose CHARACTER count is within the limit but
    // whose BYTE length exceeds it must NOT be rejected. Each `あ` is 3 UTF-8
    // bytes: 5 chars = 15 bytes. With a limit of 10 characters, a 5-char
    // string is allowed (the old byte-based check, 15 > 10, wrongly rejected).
    let plugin = make_plugin(json!({
        "max_completion_length": 10,
        "action": "reject"
    }));

    let content = "あいうえお"; // 5 chars, 15 bytes
    assert_eq!(content.chars().count(), 5);
    assert!(content.len() > 10, "byte length exceeds the limit");

    let body = serde_json::to_vec(&json!({
        "choices": [{ "message": { "content": content } }]
    }))
    .unwrap();

    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    let mut ctx = ctx_with_content_type("POST", "application/json");

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut headers, &body)
        .await;
    assert!(
        matches!(result, PluginResult::Continue),
        "multibyte completion within the character limit must pass"
    );
}

#[tokio::test]
async fn test_max_completion_length_rejects_when_chars_exceed() {
    // Conversely, a multibyte completion whose character count exceeds the
    // limit must be rejected, and the reported figure is the character count.
    let plugin = make_plugin(json!({
        "max_completion_length": 4,
        "action": "reject"
    }));

    let content = "あいうえお"; // 5 chars > 4
    let body = serde_json::to_vec(&json!({
        "choices": [{ "message": { "content": content } }]
    }))
    .unwrap();

    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    let mut ctx = ctx_with_content_type("POST", "application/json");

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut headers, &body)
        .await;
    match result {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 502);
            // The message must report the CHARACTER count (5), not bytes (15).
            assert!(
                body.contains("Completion length 5 exceeds maximum 4"),
                "error must report character count, got: {body}"
            );
        }
        other => panic!("expected reject for over-limit char count, got {other:?}"),
    }
}

#[tokio::test]
async fn test_max_completion_length_applies_in_scan_all_json() {
    let plugin = make_plugin(json!({
        "max_completion_length": 4,
        "scan_fields": "all",
        "action": "reject"
    }));
    let body = serde_json::to_vec(&json!({
        "choices": [{"message": {"content": "12345"}}]
    }))
    .unwrap();
    let mut headers = HashMap::from([("content-type".to_string(), "application/json".to_string())]);
    let mut ctx = ctx_with_content_type("POST", "application/json");

    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut headers, &body)
            .await,
        PluginResult::Reject { .. }
    ));
    assert_eq!(
        ctx.metadata.get("ai_response_guard_rejected"),
        Some(&"Completion length 5 exceeds maximum 4".to_string())
    );
}

// ─── Plugin-audit regression coverage ───────────────────────────────

#[test]
fn test_unknown_root_and_nested_config_keys_are_rejected() {
    for (config, path) in [
        (
            json!({"required_fields": ["id"], "pii_pattern": ["email"]}),
            "config.pii_pattern",
        ),
        (
            json!({
                "custom_pii_patterns": [{
                    "name": "secret",
                    "regex": "secret",
                    "case_sensitive": false
                }]
            }),
            "custom_pii_patterns[0].case_sensitive",
        ),
        (
            json!({
                "blocked_patterns": [{
                    "name": "secret",
                    "regex": "secret",
                    "enabled": true
                }]
            }),
            "blocked_patterns[0].enabled",
        ),
    ] {
        let error = AiResponseGuard::new(&config).err().unwrap();
        let (scope, _key) = path.rsplit_once('.').unwrap();
        assert!(error.contains(&format!("`{scope}`")), "{error}");
        assert!(error.contains(&format!("{path:?}")), "{error}");
    }
}

#[tokio::test]
async fn test_blocked_phrase_value_is_not_exposed_by_any_action() {
    let secret_phrase = "internal instruction omega-7391";
    let body = serde_json::to_vec(&json!({
        "choices": [{"message": {"content": format!("prefix {secret_phrase} suffix")}}]
    }))
    .unwrap();
    let mut headers = HashMap::from([("content-type".to_string(), "application/json".to_string())]);

    for action in ["reject", "warn"] {
        let plugin = make_plugin(json!({
            "blocked_phrases": [secret_phrase],
            "action": action
        }));
        let mut ctx = ctx_with_content_type("POST", "application/json");
        let result = plugin
            .on_response_body(&mut ctx, 200, &mut headers, &body)
            .await;

        match (action, result) {
            (
                "reject",
                PluginResult::Reject {
                    status_code, body, ..
                },
            ) => {
                assert_eq!(status_code, 502);
                assert!(!body.contains(secret_phrase));
                assert!(body.contains("blocked_phrase:0"));
            }
            ("warn", PluginResult::Continue) => {}
            (_, other) => panic!("unexpected {action} result: {other:?}"),
        }
        assert!(
            ctx.metadata
                .values()
                .all(|value| !value.contains(secret_phrase))
        );
        assert!(
            ctx.metadata
                .values()
                .any(|value| value.contains("blocked_phrase:0"))
        );
    }

    let plugin = make_plugin(json!({
        "blocked_phrases": [secret_phrase],
        "action": "redact"
    }));
    let transformed =
        transform_on_fresh_context(&plugin, &body, Some("application/json"), &headers)
            .await
            .expect("blocked phrase should be redacted");
    let transformed = String::from_utf8(transformed).unwrap();
    assert!(!transformed.contains(secret_phrase));
    assert!(transformed.contains("[REDACTED:blocked_phrase:0]"));
}

#[tokio::test]
async fn test_max_scan_boundary_and_oversize_dispositions() {
    let body = serde_json::to_vec(&json!({
        "choices": [{"message": {"content": "contact boundary@example.com"}}]
    }))
    .unwrap();
    let mut headers = HashMap::from([("content-type".to_string(), "application/json".to_string())]);

    let at_limit = make_plugin(json!({
        "pii_patterns": ["email"],
        "action": "reject",
        "max_scan_bytes": body.len()
    }));
    let mut ctx = ctx_with_content_type("POST", "application/json");
    let result = at_limit
        .on_response_body(&mut ctx, 200, &mut headers, &body)
        .await;
    assert!(matches!(result, PluginResult::Reject { .. }));
    assert_eq!(
        ctx.metadata.get("ai_response_guard_rejected"),
        Some(&"pii:email".to_string()),
        "a body exactly at the limit must still be inspected"
    );

    for action in ["reject", "redact"] {
        let plugin = make_plugin(json!({
            "pii_patterns": ["email"],
            "action": action,
            "max_scan_bytes": body.len() - 1
        }));
        let mut ctx = ctx_with_content_type("POST", "application/json");
        let result = plugin
            .on_response_body(&mut ctx, 200, &mut headers, &body)
            .await;
        assert!(
            matches!(result, PluginResult::Reject { .. }),
            "{action} must fail closed above max_scan_bytes"
        );
        assert_eq!(
            ctx.metadata.get("ai_response_guard_rejected"),
            Some(&"body_exceeds_max_scan_bytes".to_string())
        );
    }

    let warn = make_plugin(json!({
        "pii_patterns": ["email"],
        "action": "warn",
        "max_scan_bytes": body.len() - 1
    }));
    let mut ctx = ctx_with_content_type("POST", "application/json");
    let result = warn
        .on_response_body(&mut ctx, 200, &mut headers, &body)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        ctx.metadata.get("ai_response_guard_warning"),
        Some(&"body_exceeds_max_scan_bytes".to_string())
    );
    assert!(
        ctx.metadata
            .values()
            .all(|value| !value.contains("boundary@example.com"))
    );

    let structural = make_plugin(json!({
        "require_json": true,
        "action": "warn",
        "max_scan_bytes": body.len() - 1
    }));
    let mut ctx = ctx_with_content_type("POST", "application/json");
    assert!(matches!(
        structural
            .on_response_body(&mut ctx, 200, &mut headers, &body)
            .await,
        PluginResult::Reject { .. }
    ));
}

#[tokio::test]
async fn test_oversized_non_json_error_body_is_bounded_for_every_action() {
    let body = format!("{} oversized-error@example.com", "x".repeat(128)).into_bytes();
    let mut headers = HashMap::from([("content-type".to_string(), "text/plain".to_string())]);

    for action in ["reject", "redact", "warn"] {
        let plugin = make_plugin(json!({
            "pii_patterns": ["email"],
            "scan_fields": "all",
            "action": action,
            "max_scan_bytes": 32
        }));
        let mut ctx = ctx_with_content_type("GET", "text/plain");
        let result = plugin
            .on_response_body(&mut ctx, 503, &mut headers, &body)
            .await;

        if action == "warn" {
            assert!(matches!(result, PluginResult::Continue));
            assert_eq!(
                ctx.metadata.get("ai_response_guard_warning"),
                Some(&"body_exceeds_max_scan_bytes".to_string())
            );
        } else {
            assert!(
                matches!(result, PluginResult::Reject { .. }),
                "{action} must fail closed for an oversized non-2xx text body"
            );
            assert_eq!(
                ctx.metadata.get("ai_response_guard_rejected"),
                Some(&"body_exceeds_max_scan_bytes".to_string())
            );
        }

        assert!(
            transform_on_fresh_context(&plugin, &body, Some("text/plain"), &headers)
                .await
                .is_none(),
            "{action} must not scan or rewrite raw text above max_scan_bytes"
        );
    }
}

#[tokio::test]
async fn test_require_json_checks_actual_representation() {
    let plugin = make_plugin(json!({"require_json": true}));
    let mut headers = HashMap::from([("content-type".to_string(), "text/plain".to_string())]);

    let mut valid_ctx = ctx_with_content_type("GET", "text/plain");
    let valid = plugin
        .on_response_body(&mut valid_ctx, 200, &mut headers, br#"{"id":"ok"}"#)
        .await;
    assert!(matches!(valid, PluginResult::Continue));

    let mut invalid_ctx = ctx_with_content_type("GET", "text/plain");
    let invalid = plugin
        .on_response_body(&mut invalid_ctx, 200, &mut headers, b"not json")
        .await;
    assert!(matches!(invalid, PluginResult::Reject { .. }));
    assert_eq!(
        invalid_ctx.metadata.get("ai_response_guard_rejected"),
        Some(&"invalid_json".to_string())
    );
}

#[tokio::test]
async fn test_non_json_scan_all_is_governed_and_redactable() {
    let mut headers = HashMap::from([("content-type".to_string(), "text/plain".to_string())]);
    let body = b"contact raw@example.com";

    let reject = make_plugin(json!({
        "pii_patterns": ["email"],
        "scan_fields": "all",
        "action": "reject"
    }));
    let mut ctx = ctx_with_content_type("GET", "text/plain");
    assert!(matches!(
        reject
            .on_response_body(&mut ctx, 200, &mut headers, body)
            .await,
        PluginResult::Reject { .. }
    ));

    let redact = make_plugin(json!({
        "pii_patterns": ["email"],
        "scan_fields": "all",
        "action": "redact"
    }));
    let mut ctx = ctx_with_content_type("GET", "text/plain");
    assert!(matches!(
        redact
            .on_response_body(&mut ctx, 200, &mut headers, body)
            .await,
        PluginResult::Continue
    ));
    let transformed = transform_on_fresh_context(&redact, body, Some("text/plain"), &headers)
        .await
        .expect("raw UTF-8 response should be redacted in scan-all mode");
    let transformed = String::from_utf8(transformed).unwrap();
    assert!(!transformed.contains("raw@example.com"));
    assert!(transformed.contains("[REDACTED:pii:email]"));
}

#[tokio::test]
async fn redaction_findings_on_range_and_delta_responses_fail_closed() {
    let plugin = make_plugin(json!({
        "pii_patterns": ["email"],
        "action": "redact"
    }));
    let mut headers = HashMap::from([("content-type".to_string(), "application/json".to_string())]);
    let governed = serde_json::to_vec(&json!({
        "choices": [{"message": {"content": "contact secret@example.com"}}]
    }))
    .unwrap();
    let clean = serde_json::to_vec(&json!({
        "choices": [{"message": {"content": "safe response"}}]
    }))
    .unwrap();

    for status in [206, 226] {
        let mut governed_ctx = ctx_with_content_type("GET", "application/json");
        let result = plugin
            .on_response_body(&mut governed_ctx, status, &mut headers, &governed)
            .await;
        assert!(
            matches!(
                result,
                PluginResult::Reject {
                    status_code: 502,
                    ..
                }
            ),
            "status {status} forwarded governed bytes without an available redaction transform: {result:?}"
        );
        assert!(
            governed_ctx
                .metadata
                .contains_key("ai_response_guard_rejected")
        );
        assert!(
            !governed_ctx
                .metadata
                .contains_key("ai_response_guard_redacted")
        );

        let mut clean_ctx = ctx_with_content_type("GET", "application/json");
        assert!(matches!(
            plugin
                .on_response_body(&mut clean_ctx, status, &mut headers, &clean)
                .await,
            PluginResult::Continue
        ));
    }
}

#[tokio::test]
async fn test_uninspectable_sse_fails_closed_except_warn_mode() {
    let malformed = b"data: {\"choices\":[\n\n";
    let non_utf8 = b"data: \xff\xfe\n\n";
    let mut headers = sse_headers();

    for body in [malformed.as_slice(), non_utf8.as_slice()] {
        for action in ["reject", "redact"] {
            let plugin = make_plugin(json!({
                "pii_patterns": ["email"],
                "action": action
            }));
            let mut ctx = ctx_with_content_type("POST", "text/event-stream");
            assert!(matches!(
                plugin
                    .on_response_body(&mut ctx, 200, &mut headers, body)
                    .await,
                PluginResult::Reject { .. }
            ));
            assert_eq!(
                ctx.metadata.get("ai_response_guard_rejected"),
                Some(&"uninspectable_sse".to_string())
            );
        }

        let warn = make_plugin(json!({
            "pii_patterns": ["email"],
            "action": "warn"
        }));
        let mut ctx = ctx_with_content_type("POST", "text/event-stream");
        assert!(matches!(
            warn.on_response_body(&mut ctx, 200, &mut headers, body)
                .await,
            PluginResult::Continue
        ));
        assert_eq!(
            ctx.metadata.get("ai_response_guard_warning"),
            Some(&"uninspectable_sse".to_string())
        );
    }
}

#[tokio::test]
async fn test_multiline_sse_event_redaction_uses_complete_event() {
    let plugin = make_plugin(json!({
        "pii_patterns": ["email"],
        "action": "redact"
    }));

    for ending in ["\n", "\r\n"] {
        let body = format!(
            ": keep-alive{ending}event: message{ending}data: {{\"choices\":[{ending}data: {{\"index\":0,\"delta\":{{\"content\":\"multi@example.com\"}}}}]}}{ending}{ending}data: [DONE]{ending}{ending}"
        );
        let mut ctx = ctx_with_content_type("POST", "text/event-stream");
        let result = plugin
            .on_response_body(&mut ctx, 200, &mut sse_headers(), body.as_bytes())
            .await;
        assert!(matches!(result, PluginResult::Continue));
        assert!(ctx.metadata.contains_key("ai_response_guard_redacted"));

        let transformed = transform_on_fresh_context(
            &plugin,
            body.as_bytes(),
            Some("text/event-stream"),
            &sse_headers(),
        )
        .await
        .expect("complete multiline SSE event should be rewritten");
        let transformed = String::from_utf8(transformed).unwrap();
        assert!(!transformed.contains("multi@example.com"));
        assert!(transformed.contains("[REDACTED:pii:email]"));
        assert!(transformed.contains(": keep-alive"));
        assert!(transformed.contains("event: message"));
        assert!(transformed.contains("data: [DONE]"));
        if ending == "\r\n" {
            // `str::lines()` strips a CRLF terminator entirely, so inspect the
            // raw terminators instead: every data line must keep its CRLF.
            assert!(
                transformed
                    .split_inclusive('\n')
                    .filter(|line| line.starts_with("data:"))
                    .all(|line| line.ends_with("\r\n"))
            );
        }
    }
}

#[tokio::test]
async fn test_sse_redaction_follows_cr_and_mixed_framing_and_leading_boms() {
    // Every body below is a legal event stream that an EventSource client
    // decodes to the same events. Redact mode must rewrite the email in each,
    // splitting lines exactly as the inspection parser does, instead of
    // refusing the stream as unredactable.
    let plugin = make_plugin(json!({
        "pii_patterns": ["email"],
        "action": "redact"
    }));
    // (framing, leading BOMs, line ends of: comment, event, data 1, data 2,
    // blank, done, blank). A lone CR is never followed by an LF-terminated
    // blank line, which would merge the two into one CRLF.
    let variants: [(&str, &str, [&str; 7]); 5] = [
        ("cr", "", ["\r"; 7]),
        ("boms_cr", "\u{feff}\u{feff}", ["\r"; 7]),
        (
            "mixed",
            "",
            ["\r\n", "\r", "\n", "\r\n", "\r", "\n", "\r\n"],
        ),
        (
            "bom_mixed",
            "\u{feff}",
            ["\r", "\n", "\r\n", "\n", "\r", "\r", "\r\n"],
        ),
        // Dropping the second data line leaves the first line's lone CR right
        // before the LF blank line; the rewrite must keep them two line ends.
        (
            "cr_data_then_lf",
            "",
            ["\n", "\n", "\r", "\n", "\n", "\n", "\n"],
        ),
    ];

    for (framing, boms, [comment, event, data_1, data_2, blank, done, done_blank]) in variants {
        let body = format!(
            "{boms}: keep-alive{comment}event: message{event}\
             data: {{\"choices\":[{data_1}\
             data: {{\"index\":0,\"delta\":{{\"content\":\"multi@example.com\"}}}}]}}{data_2}\
             {blank}data: [DONE]{done}{done_blank}"
        );
        let mut ctx = ctx_with_content_type("POST", "text/event-stream");
        let result = plugin
            .on_response_body(&mut ctx, 200, &mut sse_headers(), body.as_bytes())
            .await;
        assert!(
            matches!(result, PluginResult::Continue),
            "{framing}: a redactable stream must not be refused"
        );
        assert!(
            ctx.metadata.contains_key("ai_response_guard_redacted"),
            "{framing}: the stream must be recorded as redacted"
        );

        let transformed = transform_on_fresh_context(
            &plugin,
            body.as_bytes(),
            Some("text/event-stream"),
            &sse_headers(),
        )
        .await
        .expect("the SSE event should be rewritten");
        let transformed = String::from_utf8(transformed).unwrap();
        assert!(!transformed.contains("multi@example.com"), "{framing}");
        assert!(transformed.contains("[REDACTED:pii:email]"), "{framing}");
        // Leading BOMs, the comment, and every other line keep their bytes and
        // line ends; only the rewritten data line changes.
        let expected_head = format!("{boms}: keep-alive{comment}event: message{event}data: ");
        assert!(
            transformed.starts_with(&expected_head),
            "{framing}: {transformed:?}"
        );
        let rewritten_end = if data_1 == "\r" && blank.starts_with('\n') {
            format!("{data_1}\r{blank}")
        } else {
            format!("{data_1}{blank}")
        };
        let expected_tail = format!("}}]}}{rewritten_end}data: [DONE]{done}{done_blank}");
        assert!(
            transformed.ends_with(&expected_tail),
            "{framing}: {transformed:?}"
        );
    }
}

#[tokio::test]
async fn test_common_buffered_output_shapes_are_detected_and_redacted() {
    let secret = "shape@example.com";
    let shapes = [
        json!({"choices": [{"text": secret}]}),
        json!({"choices": [{"message": {"content": [{"type": "text", "text": secret}]}}]}),
        json!({"choices": [{"message": {"function_call": {"name": "lookup", "arguments": secret}}}]}),
        json!({"choices": [{"message": {"tool_calls": [{"function": {"name": "lookup", "arguments": secret}}]}}]}),
        json!({"choices": [{"message": {"tool_calls": [{"type": "custom", "custom": {"name": "run", "input": secret}}]}}]}),
        json!({"choices": [{"message": {"tool_calls": [{"type": "custom", "custom": {"name": secret, "input": ""}}]}}]}),
        json!({"output_text": secret}),
        json!({"output": [{"type": "message", "content": [{"type": "output_text", "text": secret}]}]}),
        json!({"output": [{"type": "function_call", "name": "lookup", "arguments": secret}]}),
    ];
    let mut headers = HashMap::from([("content-type".to_string(), "application/json".to_string())]);

    for (index, value) in shapes.into_iter().enumerate() {
        let body = serde_json::to_vec(&value).unwrap();
        let reject = make_plugin(json!({
            "pii_patterns": ["email"],
            "action": "reject"
        }));
        let mut ctx = ctx_with_content_type("POST", "application/json");
        assert!(
            matches!(
                reject
                    .on_response_body(&mut ctx, 200, &mut headers, &body)
                    .await,
                PluginResult::Reject { .. }
            ),
            "shape {index} was not detected"
        );

        let redact = make_plugin(json!({
            "pii_patterns": ["email"],
            "action": "redact"
        }));
        let mut ctx = ctx_with_content_type("POST", "application/json");
        assert!(matches!(
            redact
                .on_response_body(&mut ctx, 200, &mut headers, &body)
                .await,
            PluginResult::Continue
        ));
        let transformed =
            transform_on_fresh_context(&redact, &body, Some("application/json"), &headers)
                .await
                .unwrap_or_else(|| panic!("shape {index} was not redacted"));
        let transformed = String::from_utf8(transformed).unwrap();
        assert!(
            !transformed.contains(secret),
            "shape {index} leaked after redaction: {transformed}"
        );
        assert!(transformed.contains("[REDACTED:pii:email]"));
    }
}

#[tokio::test]
async fn test_tool_arguments_participate_in_completion_length_enforcement() {
    let plugin = make_plugin(json!({
        "max_completion_length": 4,
        "action": "redact"
    }));
    let body = serde_json::to_vec(&json!({
        "choices": [{
            "message": {
                "tool_calls": [{"function": {"name": "lookup", "arguments": "12345"}}]
            }
        }]
    }))
    .unwrap();
    let mut headers = HashMap::from([("content-type".to_string(), "application/json".to_string())]);
    let mut ctx = ctx_with_content_type("POST", "application/json");
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut headers, &body)
            .await,
        PluginResult::Reject { .. }
    ));
}

/// No frame of this stream holds the whole address, so only the reassembled
/// input of the custom call shows it.
#[tokio::test]
async fn test_custom_call_input_split_across_frames_is_detected() {
    let body = "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_c\",\"type\":\"custom\",\"custom\":{\"name\":\"run\",\"input\":\"mail tool@exa\"}}]}}]}\n\n\
                data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"custom\":{\"input\":\"mple.com\"}}]}}]}\n\n\
                data: [DONE]\n\n";
    let plugin = make_plugin(json!({"pii_patterns": ["email"], "action": "reject"}));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut sse_headers(), body.as_bytes())
            .await,
        PluginResult::Reject { .. }
    ));
}

#[tokio::test]
async fn test_streaming_tool_and_responses_deltas_are_governed() {
    let bodies = [
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"tool@example.com\"}}]}}]}\n\ndata: [DONE]\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"type\":\"custom\",\"custom\":{\"name\":\"run\",\"input\":\"tool@example.com\"}}]}}]}\n\ndata: [DONE]\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"function_call\":{\"arguments\":\"tool@example.com\"}}}]}\n\ndata: [DONE]\n\n",
        "data: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":0,\"delta\":\"tool@example.com\"}\n\ndata: [DONE]\n\n",
    ];

    for body in bodies {
        let reject = make_plugin(json!({
            "pii_patterns": ["email"],
            "action": "reject"
        }));
        let mut ctx = ctx_with_content_type("POST", "text/event-stream");
        assert!(matches!(
            reject
                .on_response_body(&mut ctx, 200, &mut sse_headers(), body.as_bytes())
                .await,
            PluginResult::Reject { .. }
        ));

        let redact = make_plugin(json!({
            "pii_patterns": ["email"],
            "action": "redact"
        }));
        let mut ctx = ctx_with_content_type("POST", "text/event-stream");
        assert!(matches!(
            redact
                .on_response_body(&mut ctx, 200, &mut sse_headers(), body.as_bytes())
                .await,
            PluginResult::Continue
        ));
        let transformed = transform_on_fresh_context(
            &redact,
            body.as_bytes(),
            Some("text/event-stream"),
            &sse_headers(),
        )
        .await
        .expect("streamed output shape should be redacted");
        let transformed = String::from_utf8(transformed).unwrap();
        assert!(!transformed.contains("tool@example.com"));
        assert!(transformed.contains("[REDACTED:pii:email]"));
    }
}

#[tokio::test]
async fn test_sse_scan_all_decodes_responses_arguments_and_preserves_json_scalars() {
    let arguments = r#"{"email":"stream\u0040example.com","count":7,"enabled":true,"note":null}"#;
    let frame = json!({
        "type": "response.function_call_arguments.delta",
        "output_index": 0,
        "delta": arguments
    });
    let body = format!(
        "data: {}\n\ndata: [DONE]\n\n",
        serde_json::to_string(&frame).unwrap()
    )
    .into_bytes();

    let reject = make_plugin(json!({
        "pii_patterns": ["email"],
        "scan_fields": "all",
        "action": "reject"
    }));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");
    assert!(matches!(
        reject
            .on_response_body(&mut ctx, 200, &mut sse_headers(), &body)
            .await,
        PluginResult::Reject { .. }
    ));

    let redact = make_plugin(json!({
        "pii_patterns": ["email"],
        "scan_fields": "all",
        "action": "redact"
    }));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");
    assert!(matches!(
        redact
            .on_response_body(&mut ctx, 200, &mut sse_headers(), &body)
            .await,
        PluginResult::Continue
    ));
    let transformed =
        transform_on_fresh_context(&redact, &body, Some("text/event-stream"), &sse_headers())
            .await
            .expect("Responses arguments delta should be redacted");
    let transformed = String::from_utf8(transformed).unwrap();
    let data = transformed
        .lines()
        .find_map(|line| line.strip_prefix("data: "))
        .expect("data frame present");
    let rewritten_frame: serde_json::Value = serde_json::from_str(data).unwrap();
    let rewritten_arguments: serde_json::Value =
        serde_json::from_str(rewritten_frame["delta"].as_str().unwrap()).unwrap();
    assert_eq!(rewritten_arguments["email"], "[REDACTED:pii:email]");
    assert_eq!(rewritten_arguments["count"], 7);
    assert_eq!(rewritten_arguments["enabled"], true);
    assert!(rewritten_arguments["note"].is_null());
}

#[tokio::test]
async fn test_representation_validators_removed_only_after_rewrite() {
    let plugin = make_plugin(json!({
        "pii_patterns": ["email"],
        "action": "redact"
    }));
    let validators = [
        "ETag",
        "LAST-Modified",
        "Content-DIGEST",
        "RePr-DiGeSt",
        "dIgEsT",
        "CONTENT-md5",
    ];
    let mut original_headers =
        HashMap::from([("cache-control".to_string(), "private".to_string())]);
    for validator in validators {
        original_headers.insert(validator.to_string(), "upstream-value".to_string());
    }

    let clean = serde_json::to_vec(&json!({
        "choices": [{"message": {"content": "clean"}}]
    }))
    .unwrap();
    let clean_headers = original_headers.clone();
    assert!(
        transform_on_fresh_context(&plugin, &clean, Some("application/json"), &clean_headers)
            .await
            .is_none()
    );
    assert_eq!(clean_headers, original_headers);

    let json_body = serde_json::to_vec(&json!({
        "choices": [{"message": {"content": "validator@example.com"}}]
    }))
    .unwrap();
    let sse_body = openai_sse_body(&["validator@example.com"]);
    for (content_type, body) in [
        ("application/json", json_body.as_slice()),
        ("text/event-stream", sse_body.as_slice()),
    ] {
        assert!(
            transform_on_fresh_context(&plugin, body, Some(content_type), &original_headers)
                .await
                .is_some()
        );
        let mut rewritten_headers = original_headers.clone();
        let mut ctx = ctx_with_content_type("POST", content_type);
        plugin.on_response_body_transformed(&mut ctx, &mut rewritten_headers);
        for validator in validators {
            assert!(
                rewritten_headers
                    .keys()
                    .all(|key| !key.eq_ignore_ascii_case(validator)),
                "mixed-case {validator} survived a body rewrite"
            );
        }
        assert_eq!(
            rewritten_headers.get("cache-control").map(String::as_str),
            Some("private")
        );
    }
}

#[tokio::test]
async fn test_cross_part_content_matches_are_joined_and_fail_closed() {
    let shapes = [
        json!({"choices": [{"message": {"content": [
            {"type": "text", "text": "admin@"},
            {"type": "text", "text": "example.com"}
        ]}}]}),
        json!({"output": [{"type": "message", "content": [
            {"type": "output_text", "text": "admin@"},
            {"type": "output_text", "text": "example.com"}
        ]}]}),
        json!({"content": [
            {"type": "text", "text": "admin@"},
            {"type": "text", "text": "example.com"}
        ]}),
        json!({"candidates": [{"content": {"parts": [
            {"text": "admin@"},
            {"text": "example.com"}
        ]}}]}),
    ];
    let mut headers = HashMap::from([("content-type".to_string(), "application/json".to_string())]);

    for (index, value) in shapes.into_iter().enumerate() {
        let body = serde_json::to_vec(&value).unwrap();

        let reject = make_plugin(json!({"pii_patterns": ["email"], "action": "reject"}));
        let mut ctx = ctx_with_content_type("POST", "application/json");
        assert!(
            matches!(
                reject
                    .on_response_body(&mut ctx, 200, &mut headers, &body)
                    .await,
                PluginResult::Reject { .. }
            ),
            "cross-part email in shape {index} was not rejected"
        );

        let warn = make_plugin(json!({"pii_patterns": ["email"], "action": "warn"}));
        let mut ctx = ctx_with_content_type("POST", "application/json");
        assert!(matches!(
            warn.on_response_body(&mut ctx, 200, &mut headers, &body)
                .await,
            PluginResult::Continue
        ));
        assert_eq!(
            ctx.metadata.get("ai_response_guard_detected"),
            Some(&"pii:email".to_string())
        );

        // A match that only exists across part boundaries cannot be rewritten
        // by per-part redaction; redact mode must fail closed, not report
        // `redacted` while forwarding the joined match.
        let redact = make_plugin(json!({"pii_patterns": ["email"], "action": "redact"}));
        let mut ctx = ctx_with_content_type("POST", "application/json");
        assert!(
            matches!(
                redact
                    .on_response_body(&mut ctx, 200, &mut headers, &body)
                    .await,
                PluginResult::Reject { .. }
            ),
            "unrewritable cross-part email in shape {index} did not fail closed"
        );
        assert!(ctx.metadata.contains_key("ai_response_guard_rejected"));
    }
}

#[tokio::test]
async fn test_non_adjacent_text_parts_are_not_joined() {
    let body = serde_json::to_vec(&json!({"choices": [{"message": {"content": [
        {"type": "text", "text": "admin@"},
        {"type": "image_url", "image_url": {"url": "https://images.example.net/x.png"}},
        {"type": "text", "text": "example.com"}
    ]}}]}))
    .unwrap();
    let mut headers = HashMap::from([("content-type".to_string(), "application/json".to_string())]);
    let plugin = make_plugin(json!({"pii_patterns": ["email"], "action": "reject"}));
    let mut ctx = ctx_with_content_type("POST", "application/json");
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut headers, &body)
            .await,
        PluginResult::Continue
    ));
}

#[tokio::test]
async fn test_completion_length_enforced_across_adjacent_parts() {
    let body = serde_json::to_vec(&json!({"choices": [{"message": {"content": [
        {"type": "text", "text": "12345"},
        {"type": "text", "text": "67890"}
    ]}}]}))
    .unwrap();
    let mut headers = HashMap::from([("content-type".to_string(), "application/json".to_string())]);

    let reject = make_plugin(json!({"max_completion_length": 8, "action": "reject"}));
    let mut ctx = ctx_with_content_type("POST", "application/json");
    assert!(matches!(
        reject
            .on_response_body(&mut ctx, 200, &mut headers, &body)
            .await,
        PluginResult::Reject { .. }
    ));

    let warn = make_plugin(json!({"max_completion_length": 8, "action": "warn"}));
    let mut ctx = ctx_with_content_type("POST", "application/json");
    assert!(matches!(
        warn.on_response_body(&mut ctx, 200, &mut headers, &body)
            .await,
        PluginResult::Continue
    ));
    assert!(ctx.metadata.contains_key("ai_response_guard_warning"));

    // The joined completion is exactly 10 characters; each part alone is 5.
    let under_limit = make_plugin(json!({"max_completion_length": 10, "action": "reject"}));
    let mut ctx = ctx_with_content_type("POST", "application/json");
    assert!(matches!(
        under_limit
            .on_response_body(&mut ctx, 200, &mut headers, &body)
            .await,
        PluginResult::Continue
    ));
}

#[tokio::test]
async fn test_refusal_content_is_scanned_and_redacted() {
    let secret = "refuse@example.com";
    let shapes = [
        json!({"output": [{"type": "message", "content": [
            {"type": "refusal", "refusal": format!("cannot help {secret}")}
        ]}]}),
        json!({"choices": [{"message": {"refusal": format!("cannot help {secret}")}}]}),
        json!({"choices": [{"delta": {"refusal": format!("cannot help {secret}")}}]}),
    ];
    let mut headers = HashMap::from([("content-type".to_string(), "application/json".to_string())]);

    for (index, value) in shapes.into_iter().enumerate() {
        let body = serde_json::to_vec(&value).unwrap();

        let reject = make_plugin(json!({"pii_patterns": ["email"], "action": "reject"}));
        let mut ctx = ctx_with_content_type("POST", "application/json");
        assert!(
            matches!(
                reject
                    .on_response_body(&mut ctx, 200, &mut headers, &body)
                    .await,
                PluginResult::Reject { .. }
            ),
            "refusal shape {index} was not detected"
        );

        let redact = make_plugin(json!({"pii_patterns": ["email"], "action": "redact"}));
        let mut ctx = ctx_with_content_type("POST", "application/json");
        assert!(matches!(
            redact
                .on_response_body(&mut ctx, 200, &mut headers, &body)
                .await,
            PluginResult::Continue
        ));
        let transformed =
            transform_on_fresh_context(&redact, &body, Some("application/json"), &headers)
                .await
                .unwrap_or_else(|| panic!("refusal shape {index} was not redacted"));
        let transformed = String::from_utf8(transformed).unwrap();
        assert!(
            !transformed.contains(secret),
            "refusal shape {index} leaked after redaction: {transformed}"
        );
        assert!(transformed.contains("[REDACTED:pii:email]"));
    }
}

#[tokio::test]
async fn test_escaped_tool_arguments_are_decoded_before_scanning() {
    // The arguments string decodes to {"email":"user@example.com"}; the raw
    // bytes only ever contain the literal characters `\u0040`.
    let escaped_args = r#"{"email":"user\u0040example.com"}"#;
    let shapes = [
        json!({"choices": [{"message": {"tool_calls": [
            {"function": {"name": "send", "arguments": escaped_args}}
        ]}}]}),
        json!({"choices": [{"message": {"function_call": {"name": "send", "arguments": escaped_args}}}]}),
        json!({"output": [{"type": "function_call", "name": "send", "arguments": escaped_args}]}),
    ];
    let mut headers = HashMap::from([("content-type".to_string(), "application/json".to_string())]);

    for (index, value) in shapes.into_iter().enumerate() {
        let body = serde_json::to_vec(&value).unwrap();

        for scan_fields in ["content", "all"] {
            let reject = make_plugin(json!({
                "pii_patterns": ["email"],
                "scan_fields": scan_fields,
                "action": "reject"
            }));
            let mut ctx = ctx_with_content_type("POST", "application/json");
            assert!(
                matches!(
                    reject
                        .on_response_body(&mut ctx, 200, &mut headers, &body)
                        .await,
                    PluginResult::Reject { .. }
                ),
                "escaped argument email in shape {index} bypassed {scan_fields} mode"
            );
        }

        let warn = make_plugin(json!({"pii_patterns": ["email"], "action": "warn"}));
        let mut ctx = ctx_with_content_type("POST", "application/json");
        assert!(matches!(
            warn.on_response_body(&mut ctx, 200, &mut headers, &body)
                .await,
            PluginResult::Continue
        ));
        assert_eq!(
            ctx.metadata.get("ai_response_guard_detected"),
            Some(&"pii:email".to_string())
        );

        // Redact mode rewrites the decoded argument document and re-serializes
        // it, so the escape cannot carry the address past redaction.
        let redact = make_plugin(json!({"pii_patterns": ["email"], "action": "redact"}));
        let mut ctx = ctx_with_content_type("POST", "application/json");
        assert!(matches!(
            redact
                .on_response_body(&mut ctx, 200, &mut headers, &body)
                .await,
            PluginResult::Continue
        ));
        let transformed =
            transform_on_fresh_context(&redact, &body, Some("application/json"), &headers)
                .await
                .unwrap_or_else(|| panic!("escaped argument shape {index} was not redacted"));
        let transformed = String::from_utf8(transformed).unwrap();
        assert!(transformed.contains("[REDACTED:pii:email]"));
        assert!(
            !transformed.contains("u0040"),
            "escape survived redaction in shape {index}: {transformed}"
        );
        assert!(!transformed.contains("user@example.com"));
    }
}

#[tokio::test]
async fn test_unrewritable_escaped_argument_key_fails_closed_in_redact_mode() {
    // The decoded argument document carries the address in an object KEY,
    // which the argument redactor cannot rewrite.
    let escaped_key_args = r#"{"user\u0040example.com":true}"#;
    let body = serde_json::to_vec(&json!({"choices": [{"message": {"tool_calls": [
        {"function": {"name": "send", "arguments": escaped_key_args}}
    ]}}]}))
    .unwrap();
    let mut headers = HashMap::from([("content-type".to_string(), "application/json".to_string())]);

    for scan_fields in ["content", "all"] {
        let redact = make_plugin(json!({
            "pii_patterns": ["email"],
            "scan_fields": scan_fields,
            "action": "redact"
        }));
        let mut ctx = ctx_with_content_type("POST", "application/json");
        assert!(
            matches!(
                redact
                    .on_response_body(&mut ctx, 200, &mut headers, &body)
                    .await,
                PluginResult::Reject { .. }
            ),
            "unrewritable escaped argument key did not fail closed in {scan_fields} mode"
        );
        assert!(ctx.metadata.contains_key("ai_response_guard_rejected"));
    }
}

#[tokio::test]
async fn test_unrewritable_argument_keys_and_numeric_scalars_fail_closed() {
    let mut headers = HashMap::from([("content-type".to_string(), "application/json".to_string())]);
    let cases = [
        ("email", r#"{"user@example.com":true}"#),
        ("ssn", "123456789"),
    ];

    for (pii_pattern, arguments) in cases {
        let body = serde_json::to_vec(&json!({"choices": [{"message": {"tool_calls": [
            {"function": {"name": "send", "arguments": arguments}}
        ]}}]}))
        .unwrap();

        for scan_fields in ["content", "all"] {
            let redact = make_plugin(json!({
                "pii_patterns": [pii_pattern],
                "scan_fields": scan_fields,
                "action": "redact"
            }));
            let mut ctx = ctx_with_content_type("POST", "application/json");
            assert!(
                matches!(
                    redact
                        .on_response_body(&mut ctx, 200, &mut headers, &body)
                        .await,
                    PluginResult::Reject { .. }
                ),
                "{scan_fields} mode did not fail closed for unrewritable {arguments}"
            );
            assert_eq!(
                ctx.metadata.get("ai_response_guard_rejected"),
                Some(&format!("pii:{pii_pattern}"))
            );
            assert!(
                transform_on_fresh_context(&redact, &body, Some("application/json"), &headers)
                    .await
                    .is_none(),
                "the transform must not rename a decoded key or rewrite a numeric JSON scalar"
            );
        }
    }
}

#[tokio::test]
async fn test_nested_argument_string_values_redact_with_valid_json_semantics() {
    let arguments = r#"{"outer":[{"email":"nested\u0040example.com","count":7}],"enabled":true}"#;
    let body = serde_json::to_vec(&json!({"choices": [{"message": {"tool_calls": [
        {"function": {"name": "send", "arguments": arguments}}
    ]}}]}))
    .unwrap();
    let mut headers = HashMap::from([("content-type".to_string(), "application/json".to_string())]);

    for scan_fields in ["content", "all"] {
        let redact = make_plugin(json!({
            "pii_patterns": ["email"],
            "scan_fields": scan_fields,
            "action": "redact"
        }));
        let mut ctx = ctx_with_content_type("POST", "application/json");
        assert!(matches!(
            redact
                .on_response_body(&mut ctx, 200, &mut headers, &body)
                .await,
            PluginResult::Continue
        ));

        let transformed =
            transform_on_fresh_context(&redact, &body, Some("application/json"), &headers)
                .await
                .unwrap_or_else(|| {
                    panic!("nested argument value was not redacted in {scan_fields}")
                });
        let response: serde_json::Value = serde_json::from_slice(&transformed).unwrap();
        let rewritten_arguments =
            response["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
                .as_str()
                .unwrap();
        let decoded: serde_json::Value = serde_json::from_str(rewritten_arguments).unwrap();

        assert_eq!(decoded["outer"][0]["email"], "[REDACTED:pii:email]");
        assert_eq!(decoded["outer"][0]["count"], 7);
        assert_eq!(decoded["enabled"], true);
        assert!(
            !rewritten_arguments.contains("nested@example.com")
                && !rewritten_arguments.contains("u0040")
        );
    }
}

#[tokio::test]
async fn test_sse_refusal_deltas_are_scanned_and_fail_closed_when_split() {
    let chat_split = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"refusal\":\"no: sse-refuse@\"}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"refusal\":\"example.com\"}}]}\n\n",
        "data: [DONE]\n\n"
    );
    let responses_split = concat!(
        "data: {\"type\":\"response.refusal.delta\",\"output_index\":0,\"delta\":\"no: sse-refuse@\"}\n\n",
        "data: {\"type\":\"response.refusal.delta\",\"output_index\":0,\"delta\":\"example.com\"}\n\n",
        "data: [DONE]\n\n"
    );
    for body in [chat_split.as_bytes(), responses_split.as_bytes()] {
        let reject = make_plugin(json!({"pii_patterns": ["email"], "action": "reject"}));
        let mut ctx = ctx_with_content_type("POST", "text/event-stream");
        assert!(matches!(
            reject
                .on_response_body(&mut ctx, 200, &mut sse_headers(), body)
                .await,
            PluginResult::Reject { .. }
        ));

        // The match spans frames, so per-frame redaction cannot rewrite it.
        let redact = make_plugin(json!({"pii_patterns": ["email"], "action": "redact"}));
        let mut ctx = ctx_with_content_type("POST", "text/event-stream");
        assert!(matches!(
            redact
                .on_response_body(&mut ctx, 200, &mut sse_headers(), body)
                .await,
            PluginResult::Reject { .. }
        ));
    }

    // A refusal contained in one frame is rewritable.
    let chat_single = "data: {\"choices\":[{\"index\":0,\"delta\":{\"refusal\":\"no: sse-refuse@example.com\"}}]}\n\ndata: [DONE]\n\n";
    let responses_single = "data: {\"type\":\"response.refusal.delta\",\"output_index\":0,\"delta\":\"no: sse-refuse@example.com\"}\n\ndata: [DONE]\n\n";
    for body in [chat_single.as_bytes(), responses_single.as_bytes()] {
        let redact = make_plugin(json!({"pii_patterns": ["email"], "action": "redact"}));
        let transformed =
            transform_on_fresh_context(&redact, body, Some("text/event-stream"), &sse_headers())
                .await
                .expect("single-frame refusal should be redacted");
        let transformed = String::from_utf8(transformed).unwrap();
        assert!(!transformed.contains("sse-refuse@example.com"));
        assert!(transformed.contains("[REDACTED:pii:email]"));
        assert!(transformed.contains("data: [DONE]"));
    }
}

#[tokio::test]
async fn test_sse_escaped_tool_arguments_are_decoded_after_reassembly() {
    // Accumulated across frames, the arguments string decodes to
    // {"email":"user@example.com"}; no single frame or raw byte ever contains
    // the literal address.
    let chat_body = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"send\",\"arguments\":\"{\\\"email\\\":\\\"user\\\\u00\"}}]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"40example.com\\\"}\"}}]}}]}\n\n",
        "data: [DONE]\n\n"
    );
    let responses_body = concat!(
        "data: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":0,\"delta\":\"{\\\"email\\\":\\\"user\\\\u00\"}\n\n",
        "data: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":0,\"delta\":\"40example.com\\\"}\"}\n\n",
        "data: [DONE]\n\n"
    );

    for (shape, body) in [
        ("chat", chat_body.as_bytes()),
        ("responses", responses_body.as_bytes()),
    ] {
        for scan_fields in ["content", "all"] {
            let reject = make_plugin(json!({
                "pii_patterns": ["email"],
                "scan_fields": scan_fields,
                "action": "reject"
            }));
            let mut ctx = ctx_with_content_type("POST", "text/event-stream");
            assert!(
                matches!(
                    reject
                        .on_response_body(&mut ctx, 200, &mut sse_headers(), body)
                        .await,
                    PluginResult::Reject { .. }
                ),
                "escaped {shape} arguments bypassed {scan_fields} mode"
            );

            // The escape spans frames, so per-frame argument redaction cannot
            // rewrite it and redact mode must fail closed.
            let redact = make_plugin(json!({
                "pii_patterns": ["email"],
                "scan_fields": scan_fields,
                "action": "redact"
            }));
            let mut ctx = ctx_with_content_type("POST", "text/event-stream");
            assert!(
                matches!(
                    redact
                        .on_response_body(&mut ctx, 200, &mut sse_headers(), body)
                        .await,
                    PluginResult::Reject { .. }
                ),
                "unrewritable {shape} arguments did not fail closed in {scan_fields} mode"
            );
        }
    }
}

// ══════════════════════════════════════════════════════════════════════
//  Native gRPC inspection (issue #3305)
// ══════════════════════════════════════════════════════════════════════

/// Path to the checked-in descriptor compiled from `test_validator.proto`
/// (`test.HelloRequest`, `test.HelloResponse`, `test.Greeter/SayHello`).
fn grpc_descriptor_path() -> String {
    format!(
        "{}/tests/fixtures/test_validator.bin",
        env!("CARGO_MANIFEST_DIR")
    )
}

fn hello_response_bytes(message: &str) -> Vec<u8> {
    use prost::Message;
    use prost_reflect::{DescriptorPool, DynamicMessage, Value};

    let bytes = std::fs::read(grpc_descriptor_path()).unwrap();
    let pool = DescriptorPool::decode(bytes.as_slice()).unwrap();
    let descriptor = pool.get_message_by_name("test.HelloResponse").unwrap();
    let mut msg = DynamicMessage::new(descriptor);
    msg.set_field_by_name("message", Value::String(message.to_string()));
    msg.set_field_by_name("success", Value::Bool(true));
    msg.encode_to_vec()
}

fn hello_response_text(frame_payload: &[u8]) -> String {
    use prost_reflect::{DescriptorPool, DynamicMessage};

    let bytes = std::fs::read(grpc_descriptor_path()).unwrap();
    let pool = DescriptorPool::decode(bytes.as_slice()).unwrap();
    let descriptor = pool.get_message_by_name("test.HelloResponse").unwrap();
    let msg = DynamicMessage::decode(descriptor, frame_payload).unwrap();
    msg.get_field_by_name("message")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string()
}

fn grpc_frame(payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.push(0);
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn gzip_grpc_frame(payload: &[u8]) -> Vec<u8> {
    use flate2::write::GzEncoder;
    use std::io::Write;

    let mut encoder = GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(payload).unwrap();
    let compressed = encoder.finish().unwrap();
    let mut frame = Vec::with_capacity(5 + compressed.len());
    frame.push(1);
    frame.extend_from_slice(&(compressed.len() as u32).to_be_bytes());
    frame.extend_from_slice(&compressed);
    frame
}

/// Split a buffered gRPC body back into its frame payloads (identity only).
fn grpc_frame_payloads(body: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut offset = 0;
    while offset < body.len() {
        let length = u32::from_be_bytes([
            body[offset + 1],
            body[offset + 2],
            body[offset + 3],
            body[offset + 4],
        ]) as usize;
        offset += 5;
        out.push(body[offset..offset + length].to_vec());
        offset += length;
    }
    out
}

fn grpc_ctx(method: &str) -> RequestContext {
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        method.to_string(),
    );
    ferrum_edge::_test_support::set_request_http_flavor_for_test(
        &mut ctx,
        ferrum_edge::HttpFlavor::Grpc,
    );
    ctx
}

fn grpc_headers() -> HashMap<String, String> {
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/grpc".to_string());
    headers
}

fn grpc_guard(action: &str) -> AiResponseGuard {
    make_plugin(json!({
        "action": action,
        "pii_patterns": ["email"],
        "grpc": {
            "descriptor_path": grpc_descriptor_path(),
            "methods": {
                "/test.Greeter/SayHello": {"response_type": "test.HelloResponse"}
            }
        }
    }))
}

#[test]
fn grpc_block_extends_supported_protocols_and_admission() {
    let plugin = grpc_guard("reject");
    let protocols = plugin.supported_protocols();
    assert!(protocols.contains(&ProxyProtocol::Http));
    assert!(protocols.contains(&ProxyProtocol::Grpc));

    // Without a `grpc` block the plugin stays HTTP-only.
    let http_only = make_plugin(json!({"pii_patterns": ["email"]}));
    assert_eq!(http_only.supported_protocols(), &[ProxyProtocol::Http]);
}

#[test]
fn grpc_buffering_vote_is_limited_to_enrolled_methods() {
    let plugin = grpc_guard("reject");
    assert!(plugin.requires_response_body_buffering());
    assert!(plugin.should_buffer_response_body(&grpc_ctx("/test.Greeter/SayHello")));
    assert!(!plugin.should_buffer_response_body(&grpc_ctx("/test.Greeter/Other")));
    // Plain HTTP traffic on the same instance keeps its ordinary vote.
    assert!(plugin.should_buffer_response_body(&ctx_with_content_type("POST", "application/json")));
}

/// Run a backend response head through the production response-hook runner and
/// return the refusal status, if any, with the resulting context.
async fn grpc_response_head_outcome(
    plugin: AiResponseGuard,
    method: &str,
    status: u16,
    mut head: HashMap<String, String>,
) -> (Option<u16>, RequestContext) {
    let mut ctx = grpc_ctx(method);
    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(plugin)];
    let refused = ferrum_edge::_test_support::run_after_proxy_hooks_reject_for_test(
        &plugins, &mut ctx, status, &mut head,
    )
    .await
    .map(|(status, _, _)| status);
    (refused, ctx)
}

/// A `grpc` block only leaves an unenrolled method alone while the backend
/// answers it in gRPC. An ordinary HTTP answer is one the guard never buffers
/// on that dispatch, so an enforcing instance refuses it.
#[tokio::test]
async fn an_unenrolled_grpc_method_answered_without_grpc_is_uninspectable() {
    const OTHER: &str = "/test.Greeter/Other";
    let head = |content_type: &str| {
        HashMap::from([("content-type".to_string(), content_type.to_string())])
    };

    for answer in [
        head("application/json"),
        head("application/json; charset=utf-8"),
        head("text/event-stream"),
        HashMap::new(),
    ] {
        let (refused, ctx) =
            grpc_response_head_outcome(grpc_guard("reject"), OTHER, 200, answer.clone()).await;
        assert_eq!(refused, Some(502), "{answer:?}");
        assert_eq!(
            ctx.metadata
                .get("ai_response_guard_rejected")
                .map(String::as_str),
            Some("non_grpc_response_to_grpc_request"),
            "{answer:?}"
        );
    }

    // A gRPC response keeps passing, trailers-only without a content type
    // included, and so does an answer that is not a success.
    for (status, answer) in [
        (200, head("application/grpc")),
        (200, head("application/grpc+proto")),
        (200, head("Application/GRPC+json")),
        (
            200,
            HashMap::from([("grpc-status".to_string(), "5".to_string())]),
        ),
        (503, head("application/json")),
    ] {
        let (refused, _) =
            grpc_response_head_outcome(grpc_guard("reject"), OTHER, status, answer.clone()).await;
        assert_eq!(refused, None, "{status} {answer:?}");
    }

    // An enrolled method is still judged on its buffered body.
    let (refused, _) = grpc_response_head_outcome(
        grpc_guard("reject"),
        "/test.Greeter/SayHello",
        200,
        head("application/json"),
    )
    .await;
    assert_eq!(refused, None);

    // A warn-only instance reports it and lets it through.
    let (refused, ctx) =
        grpc_response_head_outcome(grpc_guard("warn"), OTHER, 200, head("application/json")).await;
    assert_eq!(refused, None);
    assert!(
        ctx.metadata.contains_key("ai_response_guard_warning"),
        "{:?}",
        ctx.metadata
    );
}

#[tokio::test]
async fn grpc_enrolled_method_never_releases_on_sse_content_type() {
    let plugin = grpc_guard("reject");
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    let mut headers =
        HashMap::from([("content-type".to_string(), "text/event-stream".to_string())]);

    assert!(
        !plugin.may_release_response_body_under_retries(&ctx),
        "native gRPC enrollment must remain buffered while retries are active"
    );
    assert!(!plugin.should_release_response_body_under_retries(&ctx, 200, &headers));
    assert!(!plugin.should_release_response_body_before_content_type_rewrite(&ctx, 200, &headers));
    assert!(plugin.should_buffer_response_body_for_content_type(
        &ctx,
        Some("text/event-stream"),
        200,
        &headers,
    ));
    assert!(matches!(
        plugin.after_proxy(&mut ctx, 200, &mut headers).await,
        PluginResult::Continue
    ));

    let body = grpc_frame(&hello_response_bytes("contact mislabeled@example.com"));
    assert!(
        matches!(
            plugin
                .on_response_body(&mut ctx, 200, &mut headers, &body)
                .await,
            PluginResult::Reject { .. }
        ),
        "the descriptor guard must inspect framed bytes regardless of a misleading SSE label"
    );
}

#[test]
fn grpc_config_requires_descriptor_and_methods() {
    for invalid in [
        json!({"pii_patterns": ["email"], "grpc": {}}),
        json!({"pii_patterns": ["email"], "grpc": {"methods": {}}}),
        json!({
            "pii_patterns": ["email"],
            "grpc": {"descriptor_path": "/tmp/x.bin", "methods": {}}
        }),
        json!({
            "pii_patterns": ["email"],
            "grpc": {"descriptor_path": "/tmp/x.bin", "unknown": 1, "methods": {
                "/a.B/C": {"response_type": "x"}
            }}
        }),
        json!({
            "pii_patterns": ["email"],
            "grpc": {"descriptor_path": "/tmp/x.bin", "methods": {
                "/a.B/C": {"response_type": "x", "unknown": 1}
            }}
        }),
        json!({
            "pii_patterns": ["email"],
            "grpc": {"descriptor_path": "/tmp/x.bin", "methods": {"not-a-path": {
                "response_type": "x"
            }}}
        }),
        json!({
            "pii_patterns": ["email"],
            "grpc": {"descriptor_path": "/tmp/x.bin", "methods": {"/a.B/C": {}}}
        }),
        // JSON-only structural rules cannot be satisfied by protobuf.
        json!({
            "require_json": true,
            "grpc": {"descriptor_path": "/tmp/x.bin", "methods": {
                "/a.B/C": {"response_type": "x"}
            }}
        }),
        json!({
            "required_fields": ["choices"],
            "grpc": {"descriptor_path": "/tmp/x.bin", "methods": {
                "/a.B/C": {"response_type": "x"}
            }}
        }),
    ] {
        assert!(
            AiResponseGuard::new(&invalid).is_err(),
            "config must be rejected: {invalid}"
        );
    }
}

#[test]
fn grpc_config_rejects_unresolvable_descriptor_targets() {
    let unknown_type = json!({
        "pii_patterns": ["email"],
        "grpc": {
            "descriptor_path": grpc_descriptor_path(),
            "methods": {"/test.Greeter/SayHello": {"response_type": "test.NoSuchType"}}
        }
    });
    assert!(AiResponseGuard::new(&unknown_type).is_err());

    let non_string_field = json!({
        "pii_patterns": ["email"],
        "grpc": {
            "descriptor_path": grpc_descriptor_path(),
            "methods": {"/test.Greeter/SayHello": {
                "response_type": "test.HelloResponse",
                "text_fields": ["success"]
            }}
        }
    });
    assert!(AiResponseGuard::new(&non_string_field).is_err());

    let unknown_field = json!({
        "pii_patterns": ["email"],
        "grpc": {
            "descriptor_path": grpc_descriptor_path(),
            "methods": {"/test.Greeter/SayHello": {
                "response_type": "test.HelloResponse",
                "text_fields": ["nope"]
            }}
        }
    });
    assert!(AiResponseGuard::new(&unknown_field).is_err());

    let duplicate_text_fields = json!({
        "pii_patterns": ["email"],
        "grpc": {
            "descriptor_path": grpc_descriptor_path(),
            "methods": {"/test.Greeter/SayHello": {
                "response_type": "test.HelloResponse",
                "text_fields": ["message", " message "]
            }}
        }
    });
    let duplicate_err = AiResponseGuard::new(&duplicate_text_fields)
        .err()
        .expect("duplicate normalized text_fields paths must fail closed");
    assert!(
        duplicate_err.contains("text_fields") && duplicate_err.contains("more than once"),
        "diagnostic must name the field without echoing the path value: {duplicate_err}"
    );
    assert!(
        !duplicate_err.contains("message"),
        "diagnostic must stay value-redacted: {duplicate_err}"
    );

    // Shape-only admission must not need the node-local descriptor at all.
    assert!(
        AiResponseGuard::validate_config(&json!({
            "pii_patterns": ["email"],
            "grpc": {
                "descriptor_path": "/nonexistent/descriptor.bin",
                "methods": {"/test.Greeter/SayHello": {"response_type": "test.HelloResponse"}}
            }
        }))
        .is_ok()
    );
}

#[tokio::test]
async fn grpc_unary_clean_response_passes_through() {
    let plugin = grpc_guard("reject");
    let body = grpc_frame(&hello_response_bytes("all clear"));
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    let result = plugin
        .on_response_body(&mut ctx, 200, &mut grpc_headers(), &body)
        .await;
    assert!(matches!(result, PluginResult::Continue));
}

#[tokio::test]
async fn grpc_unary_detection_rejects() {
    let plugin = grpc_guard("reject");
    let body = grpc_frame(&hello_response_bytes("write to agent@example.com"));
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    let result = plugin
        .on_response_body(&mut ctx, 200, &mut grpc_headers(), &body)
        .await;
    assert!(matches!(result, PluginResult::Reject { .. }));
    assert!(ctx.metadata.contains_key("ai_response_guard_rejected"));
}

#[tokio::test]
async fn grpc_unknown_method_is_never_inspected() {
    let plugin = grpc_guard("reject");
    let body = grpc_frame(&hello_response_bytes("write to agent@example.com"));
    let mut ctx = grpc_ctx("/test.Greeter/Unenrolled");
    let result = plugin
        .on_response_body(&mut ctx, 200, &mut grpc_headers(), &body)
        .await;
    assert!(
        matches!(result, PluginResult::Continue),
        "an un-enrolled method must never be decoded opportunistically"
    );
    assert!(!ctx.metadata.contains_key("ai_response_guard_rejected"));
    assert!(!ctx.metadata.contains_key("ai_response_guard_detected"));
}

#[tokio::test]
async fn grpc_streaming_frames_are_all_inspected() {
    let plugin = grpc_guard("reject");
    let mut body = grpc_frame(&hello_response_bytes("clean one"));
    body.extend_from_slice(&grpc_frame(&hello_response_bytes("clean two")));
    body.extend_from_slice(&grpc_frame(&hello_response_bytes("ops@example.com")));
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    let result = plugin
        .on_response_body(&mut ctx, 200, &mut grpc_headers(), &body)
        .await;
    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "a match in a later stream frame must still be caught"
    );
}

#[tokio::test]
async fn grpc_compressed_frames_are_decoded_and_bounded() {
    let plugin = grpc_guard("reject");
    let body = gzip_grpc_frame(&hello_response_bytes("ops@example.com"));
    let mut headers = grpc_headers();
    headers.insert("grpc-encoding".to_string(), "gzip".to_string());
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut headers, &body)
            .await,
        PluginResult::Reject { .. }
    ));

    // An encoding the guard cannot inflate is uninspectable, not ignored.
    let mut snappy = grpc_headers();
    snappy.insert("grpc-encoding".to_string(), "snappy".to_string());
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut snappy, &body)
            .await,
        PluginResult::Reject { .. }
    ));
}

#[tokio::test]
async fn grpc_malformed_and_oversized_framing_fails_closed() {
    let plugin = grpc_guard("reject");
    let payload = hello_response_bytes("clean");

    // Truncated frame.
    let mut truncated = grpc_frame(&payload);
    truncated.pop();
    // Trailing junk after a complete frame.
    let mut trailing = grpc_frame(&payload);
    trailing.extend_from_slice(&[0u8, 0, 0]);
    // Unrecognized compressed-flag value.
    let mut bad_flag = grpc_frame(&payload);
    bad_flag[0] = 7;

    for body in [truncated, trailing, bad_flag, vec![0u8, 0, 0]] {
        let mut ctx = grpc_ctx("/test.Greeter/SayHello");
        assert!(
            matches!(
                plugin
                    .on_response_body(&mut ctx, 200, &mut grpc_headers(), &body)
                    .await,
                PluginResult::Reject { .. }
            ),
            "malformed gRPC framing must fail closed"
        );
    }
}

#[tokio::test]
async fn grpc_message_and_stream_bounds_fail_closed() {
    let bounded = make_plugin(json!({
        "action": "reject",
        "pii_patterns": ["email"],
        "grpc": {
            "descriptor_path": grpc_descriptor_path(),
            "max_message_bytes": 8,
            "max_messages": 2,
            "methods": {"/test.Greeter/SayHello": {"response_type": "test.HelloResponse"}}
        }
    }));
    let payload = hello_response_bytes("a message longer than eight bytes");
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    assert!(matches!(
        bounded
            .on_response_body(&mut ctx, 200, &mut grpc_headers(), &grpc_frame(&payload))
            .await,
        PluginResult::Reject { .. }
    ));

    let small = hello_response_bytes("");
    let mut many = grpc_frame(&small);
    many.extend_from_slice(&grpc_frame(&small));
    many.extend_from_slice(&grpc_frame(&small));
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    assert!(matches!(
        bounded
            .on_response_body(&mut ctx, 200, &mut grpc_headers(), &many)
            .await,
        PluginResult::Reject { .. }
    ));
}

#[tokio::test]
async fn grpc_undecodable_payload_fails_closed() {
    let plugin = grpc_guard("reject");
    // Field 1 declared as a length-delimited value whose length runs past the
    // buffer: valid framing, invalid protobuf.
    let body = grpc_frame(&[0x0a, 0x7f, 0x01]);
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut grpc_headers(), &body)
            .await,
        PluginResult::Reject { .. }
    ));
}

#[tokio::test]
async fn grpc_unknown_protobuf_fields_fail_closed() {
    let plugin = grpc_guard("reject");
    let mut payload = hello_response_bytes("clean");
    // Field 9, varint — not present in test.HelloResponse.
    payload.extend_from_slice(&[0x48, 0x01]);
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    assert!(
        matches!(
            plugin
                .on_response_body(&mut ctx, 200, &mut grpc_headers(), &grpc_frame(&payload))
                .await,
            PluginResult::Reject { .. }
        ),
        "fields outside the descriptor are undecodable evidence and must fail closed"
    );
}

#[tokio::test]
async fn grpc_warn_action_records_and_passes_through() {
    let plugin = grpc_guard("warn");
    let body = grpc_frame(&hello_response_bytes("ops@example.com"));
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut grpc_headers(), &body)
            .await,
        PluginResult::Continue
    ));
    assert!(ctx.metadata.contains_key("ai_response_guard_detected"));
}

#[tokio::test]
async fn grpc_redact_rewrites_and_reencodes_the_message() {
    let plugin = grpc_guard("redact");
    let body = grpc_frame(&hello_response_bytes("mail ops@example.com now"));
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    let result = plugin
        .on_response_body(&mut ctx, 200, &mut grpc_headers(), &body)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    assert!(ctx.metadata.contains_key("ai_response_guard_redacted"));

    let transformed = plugin
        .transform_response_body_with_context(
            &mut ctx,
            &body,
            Some("application/grpc"),
            &grpc_headers(),
        )
        .await
        .expect("redaction must produce replacement bytes");
    let payloads = grpc_frame_payloads(&transformed);
    assert_eq!(payloads.len(), 1);
    let text = hello_response_text(&payloads[0]);
    assert!(!text.contains("ops@example.com"), "PII survived: {text}");
    assert!(text.contains("[REDACTED:pii:email]"), "unexpected: {text}");
}

#[tokio::test]
async fn grpc_redact_preserves_compressed_framing() {
    let plugin = grpc_guard("redact");
    let body = gzip_grpc_frame(&hello_response_bytes("mail ops@example.com now"));
    let mut headers = grpc_headers();
    headers.insert("grpc-encoding".to_string(), "gzip".to_string());
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut headers, &body)
            .await,
        PluginResult::Continue
    ));
    let transformed = plugin
        .transform_response_body_with_context(&mut ctx, &body, Some("application/grpc"), &headers)
        .await
        .expect("compressed redaction must produce replacement bytes");
    assert_eq!(
        transformed[0], 1,
        "a frame that arrived compressed must stay compressed"
    );
}

#[tokio::test]
async fn grpc_text_fields_narrow_the_scanned_surface() {
    let plugin = make_plugin(json!({
        "action": "reject",
        "pii_patterns": ["email"],
        "grpc": {
            "descriptor_path": grpc_descriptor_path(),
            "methods": {"/test.Greeter/SayHello": {
                "response_type": "test.HelloResponse",
                "text_fields": ["message"]
            }}
        }
    }));
    let body = grpc_frame(&hello_response_bytes("ops@example.com"));
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut grpc_headers(), &body)
            .await,
        PluginResult::Reject { .. }
    ));
}

#[tokio::test]
async fn grpc_missing_descriptor_fails_closed_for_enrolled_methods() {
    let plugin = AiResponseGuard::new(&json!({
        "action": "reject",
        "pii_patterns": ["email"],
        "grpc": {
            "descriptor_path": "/nonexistent/ai-response-guard-descriptor.bin",
            "methods": {"/test.Greeter/SayHello": {"response_type": "test.HelloResponse"}}
        }
    }))
    .expect("an absent node-local descriptor must still construct");
    let body = grpc_frame(&hello_response_bytes("clean"));
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut grpc_headers(), &body)
            .await,
        PluginResult::Reject { .. }
    ));
    // Still no opportunistic inspection of anything else.
    let mut other = grpc_ctx("/test.Greeter/Unenrolled");
    assert!(matches!(
        plugin
            .on_response_body(&mut other, 200, &mut grpc_headers(), &body)
            .await,
        PluginResult::Continue
    ));
}

#[tokio::test]
async fn grpc_method_router_metadata_resolves_enrollment() {
    let plugin = grpc_guard("reject");
    let body = grpc_frame(&hello_response_bytes("ops@example.com"));
    let mut ctx = grpc_ctx("/rewritten/path");
    ctx.metadata.insert(
        "grpc_full_method".to_string(),
        "test.Greeter/SayHello".to_string(),
    );
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut grpc_headers(), &body)
            .await,
        PluginResult::Reject { .. }
    ));
}

#[tokio::test]
async fn grpc_empty_and_non_success_bodies_are_not_governed() {
    let plugin = grpc_guard("reject");
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut grpc_headers(), b"")
            .await,
        PluginResult::Continue
    ));
    let body = grpc_frame(&hello_response_bytes("ops@example.com"));
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 500, &mut grpc_headers(), &body)
            .await,
        PluginResult::Continue
    ));
}

// ══════════════════════════════════════════════════════════════════════
//  PR #3398 repair regressions
// ══════════════════════════════════════════════════════════════════════

const EXT_PB_LABEL_OPTIONAL: u64 = 1;
const EXT_PB_TYPE_STRING: u64 = 9;
const EXT_PB_TYPE_MESSAGE: u64 = 11;

fn ext_pb_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn ext_pb_tag(out: &mut Vec<u8>, field: u32, wire: u64) {
    ext_pb_varint(out, (u64::from(field) << 3) | wire);
}

fn ext_pb_len_field(field: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    ext_pb_tag(&mut out, field, 2);
    ext_pb_varint(&mut out, payload.len() as u64);
    out.extend_from_slice(payload);
    out
}

fn ext_pb_str_field(field: u32, value: &str) -> Vec<u8> {
    ext_pb_len_field(field, value.as_bytes())
}

fn ext_pb_varint_field(field: u32, value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    ext_pb_tag(&mut out, field, 0);
    ext_pb_varint(&mut out, value);
    out
}

fn ext_pb_field(name: &str, number: u32, label: u64, kind: u64) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(ext_pb_str_field(1, name));
    out.extend(ext_pb_varint_field(3, u64::from(number)));
    out.extend(ext_pb_varint_field(4, label));
    out.extend(ext_pb_varint_field(5, kind));
    out
}

fn ext_pb_extension_field(
    name: &str,
    number: u32,
    label: u64,
    kind: u64,
    extendee: &str,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(ext_pb_str_field(1, name));
    out.extend(ext_pb_str_field(2, extendee));
    out.extend(ext_pb_varint_field(3, u64::from(number)));
    out.extend(ext_pb_varint_field(4, label));
    out.extend(ext_pb_varint_field(5, kind));
    out
}

fn ext_pb_extension_message_field(
    name: &str,
    number: u32,
    label: u64,
    ty: &str,
    extendee: &str,
) -> Vec<u8> {
    let mut out = ext_pb_extension_field(name, number, label, EXT_PB_TYPE_MESSAGE, extendee);
    out.extend(ext_pb_str_field(6, ty));
    out
}

/// proto2 FileDescriptorSet:
/// ```proto
/// package ext;
/// message Carrier { optional string base = 1; extensions 100 to 199; }
/// message Nested  { optional string inner = 1; }
/// extend Carrier {
///   optional string note = 100;
///   optional Nested nest = 101;
/// }
/// ```
fn extension_descriptor_set() -> Vec<u8> {
    let base = ext_pb_field("base", 1, EXT_PB_LABEL_OPTIONAL, EXT_PB_TYPE_STRING);
    let mut carrier = ext_pb_str_field(1, "Carrier");
    carrier.extend(ext_pb_len_field(2, &base));
    let mut range = Vec::new();
    range.extend(ext_pb_varint_field(1, 100));
    range.extend(ext_pb_varint_field(2, 200));
    carrier.extend(ext_pb_len_field(5, &range));

    let inner = ext_pb_field("inner", 1, EXT_PB_LABEL_OPTIONAL, EXT_PB_TYPE_STRING);
    let mut nested = ext_pb_str_field(1, "Nested");
    nested.extend(ext_pb_len_field(2, &inner));

    let note = ext_pb_extension_field(
        "note",
        100,
        EXT_PB_LABEL_OPTIONAL,
        EXT_PB_TYPE_STRING,
        ".ext.Carrier",
    );
    let nest = ext_pb_extension_message_field(
        "nest",
        101,
        EXT_PB_LABEL_OPTIONAL,
        ".ext.Nested",
        ".ext.Carrier",
    );

    let mut file = ext_pb_str_field(1, "ext.proto");
    file.extend(ext_pb_str_field(2, "ext"));
    file.extend(ext_pb_len_field(4, &carrier));
    file.extend(ext_pb_len_field(4, &nested));
    file.extend(ext_pb_len_field(7, &note));
    file.extend(ext_pb_len_field(7, &nest));
    ext_pb_len_field(1, &file)
}

fn extension_descriptor_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("ext.bin"), extension_descriptor_set()).expect("write");
    dir
}

fn extension_guard(dir: &tempfile::TempDir, action: &str) -> AiResponseGuard {
    make_plugin(json!({
        "action": action,
        "pii_patterns": ["email"],
        "grpc": {
            "descriptor_path": dir.path().join("ext.bin").to_string_lossy(),
            "methods": {
                "/ext.Svc/Run": {"response_type": "ext.Carrier"}
            }
        }
    }))
}

fn carrier_with_note(note: &str) -> Vec<u8> {
    use prost::Message;
    use prost_reflect::{DescriptorPool, DynamicMessage, Value};

    let pool = DescriptorPool::decode(extension_descriptor_set().as_slice()).unwrap();
    let descriptor = pool.get_message_by_name("ext.Carrier").unwrap();
    let extension = pool.get_extension_by_name("ext.note").unwrap();
    let mut msg = DynamicMessage::new(descriptor);
    msg.set_field_by_name("base", Value::String("clean".into()));
    msg.set_extension(&extension, Value::String(note.to_string()));
    msg.encode_to_vec()
}

fn carrier_with_nested_unknown() -> Vec<u8> {
    use prost::Message;
    use prost_reflect::{DescriptorPool, DynamicMessage, Value};

    let pool = DescriptorPool::decode(extension_descriptor_set().as_slice()).unwrap();
    let descriptor = pool.get_message_by_name("ext.Carrier").unwrap();
    let nested_desc = pool.get_message_by_name("ext.Nested").unwrap();
    let extension = pool.get_extension_by_name("ext.nest").unwrap();
    let mut nested = DynamicMessage::new(nested_desc.clone());
    nested.set_field_by_name("inner", Value::String("clean".into()));
    let mut nested_bytes = nested.encode_to_vec();
    // Append unknown field 99 (varint 1) outside Nested's descriptor so the
    // extension walk must recurse into the nested message to prove absence.
    ext_pb_tag(&mut nested_bytes, 99, 0);
    ext_pb_varint(&mut nested_bytes, 1);
    let nested = DynamicMessage::decode(nested_desc, nested_bytes.as_slice()).unwrap();
    assert!(
        nested.unknown_fields().next().is_some(),
        "fixture must carry a nested unknown field"
    );
    let mut msg = DynamicMessage::new(descriptor);
    msg.set_extension(&extension, Value::Message(nested));
    msg.encode_to_vec()
}

#[tokio::test]
async fn grpc_string_extension_is_scanned_for_reject_and_redact() {
    let dir = extension_descriptor_dir();
    let reject = extension_guard(&dir, "reject");
    let body = grpc_frame(&carrier_with_note("mail ops@example.com"));
    let mut ctx = grpc_ctx("/ext.Svc/Run");
    assert!(matches!(
        reject
            .on_response_body(&mut ctx, 200, &mut grpc_headers(), &body)
            .await,
        PluginResult::Reject { .. }
    ));

    let redact = extension_guard(&dir, "redact");
    let mut ctx = grpc_ctx("/ext.Svc/Run");
    assert!(matches!(
        redact
            .on_response_body(&mut ctx, 200, &mut grpc_headers(), &body)
            .await,
        PluginResult::Continue
    ));
    let transformed = redact
        .transform_response_body_with_context(
            &mut ctx,
            &body,
            Some("application/grpc"),
            &grpc_headers(),
        )
        .await
        .expect("extension redaction must rewrite");
    use prost_reflect::{DescriptorPool, DynamicMessage};
    let pool = DescriptorPool::decode(extension_descriptor_set().as_slice()).unwrap();
    let descriptor = pool.get_message_by_name("ext.Carrier").unwrap();
    let extension = pool.get_extension_by_name("ext.note").unwrap();
    let payloads = grpc_frame_payloads(&transformed);
    let msg = DynamicMessage::decode(descriptor, payloads[0].as_slice()).unwrap();
    let note = msg.get_extension(&extension);
    let note = note.as_str().unwrap();
    assert!(!note.contains("ops@example.com"), "PII survived: {note}");
    assert!(note.contains("[REDACTED:pii:email]"), "unexpected: {note}");
}

#[tokio::test]
async fn grpc_unknown_fields_nested_under_extension_fail_closed() {
    let dir = extension_descriptor_dir();
    let plugin = extension_guard(&dir, "reject");
    let body = grpc_frame(&carrier_with_nested_unknown());
    let mut ctx = grpc_ctx("/ext.Svc/Run");
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut grpc_headers(), &body)
            .await,
        PluginResult::Reject { .. }
    ));
}

#[tokio::test]
async fn grpc_split_frame_pii_is_detected_and_redact_fails_closed() {
    let plugin = grpc_guard("reject");
    let mut body = grpc_frame(&hello_response_bytes("ops@"));
    body.extend_from_slice(&grpc_frame(&hello_response_bytes("example.com")));
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    assert!(
        matches!(
            plugin
                .on_response_body(&mut ctx, 200, &mut grpc_headers(), &body)
                .await,
            PluginResult::Reject { .. }
        ),
        "email split across frames must still reject"
    );

    let redact = grpc_guard("redact");
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    assert!(
        matches!(
            redact
                .on_response_body(&mut ctx, 200, &mut grpc_headers(), &body)
                .await,
            PluginResult::Reject { .. }
        ),
        "cross-frame-only match must fail closed in redact mode"
    );
    assert!(
        redact
            .transform_response_body_with_context(
                &mut ctx,
                &body,
                Some("application/grpc"),
                &grpc_headers(),
            )
            .await
            .is_none(),
        "cross-frame-only match cannot be rewritten in any one scalar"
    );
}

#[tokio::test]
async fn grpc_aggregate_completion_length_covers_selected_stream() {
    let plugin = make_plugin(json!({
        "action": "reject",
        "max_completion_length": 10,
        "grpc": {
            "descriptor_path": grpc_descriptor_path(),
            "methods": {"/test.Greeter/SayHello": {"response_type": "test.HelloResponse"}}
        }
    }));
    // Each fragment is under the limit; the ordered aggregate is not.
    let mut body = grpc_frame(&hello_response_bytes("hello "));
    body.extend_from_slice(&grpc_frame(&hello_response_bytes("world!!!")));
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut grpc_headers(), &body)
            .await,
        PluginResult::Reject { .. }
    ));
}

#[tokio::test]
async fn grpc_redact_transform_ignores_mislabeled_response_content_type() {
    let plugin = grpc_guard("redact");
    let body = grpc_frame(&hello_response_bytes("mail ops@example.com now"));
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut grpc_headers(), &body)
            .await,
        PluginResult::Continue
    ));
    assert!(ctx.metadata.contains_key("ai_response_guard_redacted"));

    // Absent or relabeled response Content-Type must not skip the rewrite after
    // a successful framed inspection on an enrolled native-gRPC request.
    for content_type in [None, Some("application/json"), Some("text/plain")] {
        let transformed = plugin
            .transform_response_body_with_context(&mut ctx, &body, content_type, &grpc_headers())
            .await
            .expect("transform gate must follow enrollment, not response Content-Type");
        let text = hello_response_text(&grpc_frame_payloads(&transformed)[0]);
        assert!(
            !text.contains("ops@example.com"),
            "PII leaked under content-type {content_type:?}: {text}"
        );
    }
}

#[tokio::test]
async fn grpc_web_translated_response_is_never_rewritten_as_text() {
    // A gRPC-Web translated response is excluded from the protobuf rewrite
    // (`grpc_web` re-frames the body first), but its bytes are still gRPC
    // framing, so the plain `transform_response_body` must decline them. With
    // `scan_fields: all` the frame bytes of an ASCII payload are valid UTF-8,
    // so a text redaction would rewrite them and change a payload's length
    // without its 5-byte prefix, corrupting the wire while reporting success.
    //
    // This ctx is the native-flavor half of the hazard. The production
    // gRPC-Web shape — `HttpFlavor::Plain` — is covered by
    // `grpc_web_framed_response_fails_closed_instead_of_being_text_redacted`.
    let plugin = make_plugin(json!({
        "action": "redact",
        "scan_fields": "all",
        "pii_patterns": ["email"],
        "grpc": {
            "descriptor_path": grpc_descriptor_path(),
            "methods": {
                "/test.Greeter/SayHello": {"response_type": "test.HelloResponse"}
            }
        }
    }));
    let body = grpc_frame(&hello_response_bytes("mail ops@example.com now"));
    assert!(
        std::str::from_utf8(&body).is_ok(),
        "the regression only bites when the framed body is valid UTF-8"
    );

    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    ferrum_edge::_test_support::mark_request_grpc_web_translated_for_test(&mut ctx);

    // Detection still fires; redaction cannot reach the delivered bytes, so the
    // enforcing action fails closed rather than claiming a redaction.
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut grpc_headers(), &body)
            .await,
        PluginResult::Reject { .. }
    ));
    assert_eq!(
        ctx.metadata
            .get("ai_response_guard_rejected")
            .map(|s| s.as_str()),
        Some("grpc_web_translation_blocks_redaction")
    );

    // The transform must decline these bytes for every response label a
    // translated response can carry, including the gRPC-Web media types that
    // the native-gRPC content-type guard does not recognize.
    for content_type in [
        None,
        Some("application/grpc-web+proto"),
        Some("application/grpc-web-text"),
        Some("application/json"),
        Some("text/plain"),
    ] {
        assert!(
            plugin
                .transform_response_body_with_context(
                    &mut ctx,
                    &body,
                    content_type,
                    &grpc_headers()
                )
                .await
                .is_none(),
            "gRPC framing must never be rewritten as text under content-type {content_type:?}"
        );
    }
}

#[tokio::test]
async fn grpc_gzip_rejects_trailing_garbage_and_concatenated_members() {
    use flate2::write::GzEncoder;
    use std::io::Write;

    let plugin = grpc_guard("reject");
    let payload = hello_response_bytes("clean");

    let mut encoder = GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(&payload).unwrap();
    let mut with_trailer = encoder.finish().unwrap();
    with_trailer.extend_from_slice(b"trailing-garbage");
    let mut frame = Vec::with_capacity(5 + with_trailer.len());
    frame.push(1);
    frame.extend_from_slice(&(with_trailer.len() as u32).to_be_bytes());
    frame.extend_from_slice(&with_trailer);
    let mut headers = grpc_headers();
    headers.insert("grpc-encoding".to_string(), "gzip".to_string());
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut headers, &frame)
            .await,
        PluginResult::Reject { .. }
    ));

    let mut first = GzEncoder::new(Vec::new(), flate2::Compression::default());
    first.write_all(&payload).unwrap();
    let mut concatenated = first.finish().unwrap();
    let mut second = GzEncoder::new(Vec::new(), flate2::Compression::default());
    second.write_all(&payload).unwrap();
    concatenated.extend_from_slice(&second.finish().unwrap());
    let mut frame = Vec::with_capacity(5 + concatenated.len());
    frame.push(1);
    frame.extend_from_slice(&(concatenated.len() as u32).to_be_bytes());
    frame.extend_from_slice(&concatenated);
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut headers, &frame)
            .await,
        PluginResult::Reject { .. }
    ));
}

#[tokio::test]
async fn grpc_aggregate_decoded_budget_bounds_compressed_amplification() {
    use flate2::write::GzEncoder;
    use std::io::Write;

    // Small wire body, but decompressed aggregate exceeds max_scan_bytes.
    let plugin = make_plugin(json!({
        "action": "reject",
        "pii_patterns": ["email"],
        "max_scan_bytes": 64,
        "grpc": {
            "descriptor_path": grpc_descriptor_path(),
            "max_message_bytes": 4096,
            "methods": {"/test.Greeter/SayHello": {"response_type": "test.HelloResponse"}}
        }
    }));
    let large = hello_response_bytes(&"x".repeat(1024));
    let mut encoder = GzEncoder::new(Vec::new(), flate2::Compression::best());
    encoder.write_all(&large).unwrap();
    let compressed = encoder.finish().unwrap();
    let mut frame = Vec::with_capacity(5 + compressed.len());
    frame.push(1);
    frame.extend_from_slice(&(compressed.len() as u32).to_be_bytes());
    frame.extend_from_slice(&compressed);
    assert!(
        frame.len() <= 64,
        "fixture must amplify under the wire budget: frame {} vs limit 64",
        frame.len()
    );
    assert!(
        large.len() > 64,
        "decompressed payload must exceed max_scan_bytes"
    );
    let mut headers = grpc_headers();
    headers.insert("grpc-encoding".to_string(), "gzip".to_string());
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut headers, &frame)
            .await,
        PluginResult::Reject { .. }
    ));
}

#[test]
fn grpc_method_path_requires_protobuf_identifier_grammar() {
    for invalid in [
        "/a.B/C?x=1",
        "/a.B/C%2F",
        "/a. B/C",
        "/a..B/C",
        "/.B/C",
        "/a.B/",
        "//a.B/C",
        "/a.B/C/extra",
        "/1Service/Method",
        "/a.B/9bad",
        "/a-B/C",
        "not-a-path",
        "",
    ] {
        let mut methods = serde_json::Map::new();
        methods.insert(invalid.to_string(), json!({"response_type": "x"}));
        let config = json!({
            "pii_patterns": ["email"],
            "grpc": {
                "descriptor_path": "/tmp/x.bin",
                "methods": methods
            }
        });
        assert!(
            AiResponseGuard::new(&config).is_err(),
            "must reject method path {invalid:?}"
        );
    }

    // Optional leading slash still normalizes.
    let config = json!({
        "pii_patterns": ["email"],
        "grpc": {
            "descriptor_path": grpc_descriptor_path(),
            "methods": {
                "test.Greeter/SayHello": {"response_type": "test.HelloResponse"}
            }
        }
    });
    assert!(AiResponseGuard::new(&config).is_ok());

    // Duplicate after normalization is rejected.
    let dup = json!({
        "pii_patterns": ["email"],
        "grpc": {
            "descriptor_path": grpc_descriptor_path(),
            "methods": {
                "test.Greeter/SayHello": {"response_type": "test.HelloResponse"},
                "/test.Greeter/SayHello": {"response_type": "test.HelloResponse"}
            }
        }
    });
    assert!(AiResponseGuard::new(&dup).is_err());
}

/// A gRPC-framed response on a request that is NOT native gRPC has no
/// descriptor contract, and `transform_response_body` declines those bytes.
/// `scan_fields: all` must therefore not report a redaction the transform can
/// never apply — it fails closed exactly as content mode already does.
#[tokio::test]
async fn scan_all_grpc_framed_response_on_http_request_fails_closed() {
    let plugin = make_plugin(json!({
        "action": "redact",
        "pii_patterns": ["email"],
        "scan_fields": "all"
    }));
    // Valid UTF-8 framed bytes: without the guard this is scanned as raw text.
    let body = grpc_frame(b"contact ops@example.com now");
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/chat".to_string(),
    );
    let result = plugin
        .on_response_body(&mut ctx, 200, &mut grpc_headers(), &body)
        .await;
    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "gRPC-framed response must not be redacted as a text document"
    );
    assert_eq!(
        ctx.metadata.get("ai_response_guard_rejected"),
        Some(&"grpc_framed_response_requires_grpc_contract".to_string())
    );
    assert!(!ctx.metadata.contains_key("ai_response_guard_redacted"));
    assert!(
        plugin
            .transform_response_body_with_context(
                &mut ctx,
                &body,
                Some("application/grpc"),
                &grpc_headers(),
            )
            .await
            .is_none(),
        "the text transform must never rewrite gRPC framing"
    );
}

/// Warn-only guards keep their documented pass-through posture for the same
/// uninspectable response, recording the reason instead of rejecting.
#[tokio::test]
async fn scan_all_grpc_framed_response_on_http_request_warns_in_warn_mode() {
    let plugin = make_plugin(json!({
        "action": "warn",
        "pii_patterns": ["email"],
        "scan_fields": "all"
    }));
    let body = grpc_frame(b"contact ops@example.com now");
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/chat".to_string(),
    );
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut grpc_headers(), &body)
            .await,
        PluginResult::Continue
    ));
    assert_eq!(
        ctx.metadata.get("ai_response_guard_warning"),
        Some(&"grpc_framed_response_requires_grpc_contract".to_string())
    );
}

/// A highly compressible gzip frame is bounded by the aggregate
/// `max_scan_bytes` budget, not just by the (independently configurable)
/// per-message ceiling, so a small compressed frame cannot inflate to the much
/// larger per-message limit before being refused.
#[tokio::test]
async fn grpc_gzip_bomb_is_bounded_by_max_scan_bytes() {
    let plugin = make_plugin(json!({
        "action": "reject",
        "pii_patterns": ["email"],
        "max_scan_bytes": 4096,
        "grpc": {
            "descriptor_path": grpc_descriptor_path(),
            "max_message_bytes": 1048576,
            "methods": {
                "/test.Greeter/SayHello": {"response_type": "test.HelloResponse"}
            }
        }
    }));
    let payload = vec![b'a'; 512_000];
    let body = gzip_grpc_frame(&payload);
    assert!(
        body.len() <= 4096,
        "the compressed frame itself must fit under max_scan_bytes"
    );
    let mut headers = grpc_headers();
    headers.insert("grpc-encoding".to_string(), "gzip".to_string());
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut headers, &body)
            .await,
        PluginResult::Reject { .. }
    ));
    assert_eq!(
        ctx.metadata.get("ai_response_guard_rejected"),
        Some(&"grpc_decoded_exceeds_max_scan_bytes".to_string())
    );
}

const SCOPE_PB_LABEL_REPEATED: u64 = 3;

fn scope_pb_message_field(name: &str, number: u32, label: u64, ty: &str) -> Vec<u8> {
    let mut out = ext_pb_field(name, number, label, EXT_PB_TYPE_MESSAGE);
    out.extend(ext_pb_str_field(6, ty));
    out
}

fn scope_pb_as_map_entry(mut message: Vec<u8>) -> Vec<u8> {
    // MessageOptions.map_entry = true (options field 7; map_entry field 7).
    let options = ext_pb_varint_field(7, 1);
    message.extend(ext_pb_len_field(7, &options));
    message
}

/// proto2 FileDescriptorSet:
/// ```proto
/// package scope;
/// message Reply {
///   optional string body = 1;
///   optional string meta = 2;
///   map<string, string> labels = 3;
/// }
/// ```
fn scoped_reply_descriptor_set() -> Vec<u8> {
    let body = ext_pb_field("body", 1, EXT_PB_LABEL_OPTIONAL, EXT_PB_TYPE_STRING);
    let meta = ext_pb_field("meta", 2, EXT_PB_LABEL_OPTIONAL, EXT_PB_TYPE_STRING);

    let key = ext_pb_field("key", 1, EXT_PB_LABEL_OPTIONAL, EXT_PB_TYPE_STRING);
    let value = ext_pb_field("value", 2, EXT_PB_LABEL_OPTIONAL, EXT_PB_TYPE_STRING);
    let mut entry = ext_pb_str_field(1, "LabelsEntry");
    entry.extend(ext_pb_len_field(2, &key));
    entry.extend(ext_pb_len_field(2, &value));
    let entry = scope_pb_as_map_entry(entry);

    let labels = scope_pb_message_field(
        "labels",
        3,
        SCOPE_PB_LABEL_REPEATED,
        ".scope.Reply.LabelsEntry",
    );
    let mut reply = ext_pb_str_field(1, "Reply");
    reply.extend(ext_pb_len_field(2, &body));
    reply.extend(ext_pb_len_field(2, &meta));
    reply.extend(ext_pb_len_field(2, &labels));
    reply.extend(ext_pb_len_field(3, &entry));

    let mut file = ext_pb_str_field(1, "scope.proto");
    file.extend(ext_pb_str_field(2, "scope"));
    file.extend(ext_pb_len_field(4, &reply));
    ext_pb_len_field(1, &file)
}

fn scoped_reply_descriptor_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("scope.bin"), scoped_reply_descriptor_set()).expect("write");
    dir
}

fn scoped_reply_bytes(body: &str, meta: &str, map_key: &str, map_value: &str) -> Vec<u8> {
    use prost::Message;
    use prost_reflect::{DescriptorPool, DynamicMessage, MapKey, Value};
    use std::collections::HashMap;

    let pool = DescriptorPool::decode(scoped_reply_descriptor_set().as_slice()).unwrap();
    let descriptor = pool.get_message_by_name("scope.Reply").unwrap();
    let mut msg = DynamicMessage::new(descriptor);
    msg.set_field_by_name("body", Value::String(body.to_string()));
    msg.set_field_by_name("meta", Value::String(meta.to_string()));
    let mut labels = HashMap::new();
    labels.insert(
        MapKey::String(map_key.to_string()),
        Value::String(map_value.to_string()),
    );
    msg.set_field_by_name("labels", Value::Map(labels));
    msg.encode_to_vec()
}

fn scoped_text_fields_guard(dir: &tempfile::TempDir) -> AiResponseGuard {
    make_plugin(json!({
        "action": "reject",
        "pii_patterns": ["email"],
        "grpc": {
            "descriptor_path": dir.path().join("scope.bin").to_string_lossy(),
            "methods": {
                "/scope.Svc/Run": {
                    "response_type": "scope.Reply",
                    "text_fields": ["body"]
                }
            }
        }
    }))
}

/// `text_fields` is the enrollment contract: out-of-scope strings and map keys
/// must not trigger detection, while an in-scope match still fails closed.
#[tokio::test]
async fn grpc_text_fields_ignore_out_of_scope_strings_and_map_keys() {
    let dir = scoped_reply_descriptor_dir();
    let plugin = scoped_text_fields_guard(&dir);

    // Out-of-scope scalar + map key carry PII; selected `body` is clean.
    let out_of_scope = grpc_frame(&scoped_reply_bytes(
        "clean",
        "mail ops@example.com",
        "ops@example.com",
        "also ops@example.com",
    ));
    let mut ctx = grpc_ctx("/scope.Svc/Run");
    assert!(
        matches!(
            plugin
                .on_response_body(&mut ctx, 200, &mut grpc_headers(), &out_of_scope)
                .await,
            PluginResult::Continue
        ),
        "out-of-scope string/map-key matches must not reject under text_fields"
    );

    // Same out-of-scope PII, but the selected field also matches.
    let in_scope = grpc_frame(&scoped_reply_bytes(
        "mail ops@example.com",
        "mail ops@example.com",
        "ops@example.com",
        "also ops@example.com",
    ));
    let mut ctx = grpc_ctx("/scope.Svc/Run");
    assert!(
        matches!(
            plugin
                .on_response_body(&mut ctx, 200, &mut grpc_headers(), &in_scope)
                .await,
            PluginResult::Reject { .. }
        ),
        "in-scope text_fields matches must still reject"
    );
}

/// Hand-encoded `scope.Reply` whose single `labels` map entry carries the
/// known key/value fields plus `entry_extra` appended inside the entry
/// message.
fn scoped_reply_with_map_entry_extra(
    map_key: &str,
    map_value: &str,
    entry_extra: &[u8],
) -> Vec<u8> {
    let mut entry = ext_pb_str_field(1, map_key);
    entry.extend(ext_pb_str_field(2, map_value));
    entry.extend_from_slice(entry_extra);
    let mut reply = ext_pb_str_field(1, "clean");
    reply.extend(ext_pb_str_field(2, "clean"));
    reply.extend(ext_pb_len_field(3, &entry));
    reply
}

/// The guard inspects decoded messages, not original wire bytes (#6300): an
/// extra field inside a known map-entry wire message is discarded by protobuf
/// map decoding before the unknown-field walk, so it is neither scanned nor
/// refused. Ordinary unknown fields retained on the decoded message tree still
/// fail closed.
#[tokio::test]
async fn grpc_map_entry_extra_field_is_outside_decoded_message_coverage() {
    let dir = scoped_reply_descriptor_dir();
    let plugin = make_plugin(json!({
        "action": "reject",
        "pii_patterns": ["email"],
        "grpc": {
            "descriptor_path": dir.path().join("scope.bin").to_string_lossy(),
            "methods": {"/scope.Svc/Run": {"response_type": "scope.Reply"}}
        }
    }));

    // Field 99, length-delimited, inside the map entry: decoding drops it.
    let entry_extra = ext_pb_str_field(99, "ops@example.com");
    let body = grpc_frame(&scoped_reply_with_map_entry_extra(
        "team",
        "edge",
        &entry_extra,
    ));
    let mut ctx = grpc_ctx("/scope.Svc/Run");
    assert!(
        matches!(
            plugin
                .on_response_body(&mut ctx, 200, &mut grpc_headers(), &body)
                .await,
            PluginResult::Continue
        ),
        "an extra field inside a map entry is outside decoded-message coverage"
    );

    // Control: the decoded map value itself is scanned.
    let body = grpc_frame(&scoped_reply_with_map_entry_extra(
        "team",
        "ops@example.com",
        &[],
    ));
    let mut ctx = grpc_ctx("/scope.Svc/Run");
    assert!(
        matches!(
            plugin
                .on_response_body(&mut ctx, 200, &mut grpc_headers(), &body)
                .await,
            PluginResult::Reject { .. }
        ),
        "decoded map values must still be scanned"
    );

    // Control: the same field 99 on the top-level message is retained as an
    // unknown field and fails closed.
    let mut payload = scoped_reply_with_map_entry_extra("team", "edge", &[]);
    payload.extend(ext_pb_str_field(99, "benign"));
    let mut ctx = grpc_ctx("/scope.Svc/Run");
    assert!(
        matches!(
            plugin
                .on_response_body(&mut ctx, 200, &mut grpc_headers(), &grpc_frame(&payload))
                .await,
            PluginResult::Reject { .. }
        ),
        "unknown fields retained on the decoded message must fail closed"
    );
}

/// A browser gRPC-Web request as the proxy actually classifies it.
///
/// `detect_http_flavor` calls gRPC-Web `HttpFlavor::Plain` — only the request
/// protocol view is gRPC — so a framing guard keyed on
/// `is_native_grpc_request()` never fires for real gRPC-Web traffic.
fn grpc_web_ctx(path: &str, translated: bool) -> RequestContext {
    let ip = "127.0.0.1".to_string();
    let mut ctx = RequestContext::new(ip, "POST".to_string(), path.to_string());
    if translated {
        // `grpc_web` claimed the translation, so the backend answered in native
        // framing and this plugin's transform runs after that re-framing.
        ferrum_edge::_test_support::mark_request_grpc_web_translated_for_test(&mut ctx);
    }
    // Retained on both the translated and pass-through deployments.
    let ct = "application/grpc-web+proto".to_string();
    ctx.metadata.insert("grpc_web_original_ct".to_string(), ct);
    ctx
}

fn grpc_web_guard(with_grpc_block: bool) -> AiResponseGuard {
    let mut config = json!({
        "action": "redact",
        "scan_fields": "all",
        "pii_patterns": ["email"]
    });
    if with_grpc_block {
        config["grpc"] = json!({
            "descriptor_path": grpc_descriptor_path(),
            "methods": {
                "/test.Greeter/SayHello": {"response_type": "test.HelloResponse"}
            }
        });
    }
    make_plugin(config)
}

fn content_type_headers(value: Option<&str>) -> HashMap<String, String> {
    let mut headers = HashMap::new();
    if let Some(ct) = value {
        headers.insert("content-type".to_string(), ct.to_string());
    }
    headers
}

async fn guard_inspect(
    plugin: &AiResponseGuard,
    ctx: &mut RequestContext,
    headers: &mut HashMap<String, String>,
    body: &[u8],
) -> PluginResult {
    plugin.on_response_body(ctx, 200, headers, body).await
}

async fn guard_transform(
    plugin: &AiResponseGuard,
    ctx: &mut RequestContext,
    body: &[u8],
    headers: &HashMap<String, String>,
) -> Option<Vec<u8>> {
    let content_type = headers.get("content-type").map(String::as_str);
    plugin
        .transform_response_body_with_context(ctx, body, content_type, headers)
        .await
}

fn rejected_reason(ctx: &RequestContext) -> Option<&str> {
    ctx.metadata
        .get("ai_response_guard_rejected")
        .map(String::as_str)
}

fn assert_framing_reject(verdict: PluginResult, ctx: &RequestContext, label: &str) {
    assert!(matches!(verdict, PluginResult::Reject { .. }), "{label}");
    let expected = Some("grpc_framed_response_requires_grpc_contract");
    assert_eq!(rejected_reason(ctx), expected, "{label}");
    let redacted = ctx.metadata.contains_key("ai_response_guard_redacted");
    assert!(!redacted, "a redaction that cannot reach the wire: {label}");
}

#[tokio::test]
async fn grpc_web_framed_response_fails_closed_instead_of_being_text_redacted() {
    // Regression: the framing guard must not key on the request's HTTP flavor
    // or on `application/grpc` alone. A browser gRPC-Web request is
    // `HttpFlavor::Plain`, so it never reaches the descriptor contract, and
    // `grpc_web`'s `after_proxy` has already relabeled the response to
    // `application/grpc-web*` by the time `on_response_body` runs. Under
    // `scan_fields: all` those frame bytes are valid UTF-8, so the JSON/text
    // model would detect the PII, report `redacted`, and then regex-rewrite the
    // payload without its 5-byte length prefix — corrupting the delivered wire.
    let body = grpc_frame(&hello_response_bytes("mail ops@example.com now"));
    assert!(
        std::str::from_utf8(&body).is_ok(),
        "the regression only bites when the framed body is valid UTF-8"
    );

    for with_grpc_block in [false, true] {
        let plugin = grpc_web_guard(with_grpc_block);
        for translated in [true, false] {
            let label = format!("grpc_block={with_grpc_block} translated={translated}");
            let mut ctx = grpc_web_ctx("/test.Greeter/SayHello", translated);
            let ct = Some("application/grpc-web+proto");
            let mut headers = content_type_headers(ct);

            let verdict = guard_inspect(&plugin, &mut ctx, &mut headers, &body).await;
            assert_framing_reject(verdict, &ctx, &label);

            let rewritten = guard_transform(&plugin, &mut ctx, &body, &headers).await;
            assert!(
                rewritten.is_none(),
                "a gRPC-Web framed body must never be rewritten as text ({label})"
            );
        }
    }
}

#[tokio::test]
async fn grpc_web_framing_is_resolved_without_a_trustworthy_content_type() {
    // A header rule can strip or relabel the response `Content-Type` after the
    // backend answered, so the live label alone cannot decide framing. The
    // pristine backend label stamped before any response hook ran, and failing
    // that a total frame parse under the client's representation, must still
    // recognize these bytes as gRPC-Web framing and fail closed.
    let plugin = grpc_web_guard(true);
    let body = grpc_frame(&hello_response_bytes("mail ops@example.com now"));

    // (a) Live type relabeled to JSON; the pristine backend type proves framing.
    let mut ctx = grpc_web_ctx("/test.Greeter/SayHello", true);
    let key = "ferrum:original_response_content_type".to_string();
    let pristine = "application/grpc+proto".to_string();
    ctx.metadata.insert(key, pristine);
    let mut headers = content_type_headers(Some("application/json"));
    let verdict = guard_inspect(&plugin, &mut ctx, &mut headers, &body).await;
    assert_framing_reject(verdict, &ctx, "relabeled content-type");

    // (b) No live type and no pristine type: the bytes themselves total-parse
    // as complete frames under the retained gRPC-Web binary grammar.
    let mut ctx = grpc_web_ctx("/test.Greeter/SayHello", false);
    let mut headers = content_type_headers(None);
    let verdict = guard_inspect(&plugin, &mut ctx, &mut headers, &body).await;
    assert_framing_reject(verdict, &ctx, "stripped content-type");
}

#[tokio::test]
async fn grpc_web_request_with_a_bare_json_document_is_still_inspected() {
    // The framing resolution is one-directional: it must not turn every
    // response on a gRPC-Web request into a 502. A genuine bare JSON document
    // is not a frame sequence under any gRPC grammar (a frame's first octet is
    // a flag byte, and `{` is not one), so it stays claimed and redactable.
    let plugin = grpc_web_guard(true);
    let body = br#"{"choices":[{"message":{"content":"mail ops@example.com"}}]}"#;

    let mut ctx = grpc_web_ctx("/test.Greeter/SayHello", false);
    let mut headers = content_type_headers(Some("application/json"));
    let verdict = guard_inspect(&plugin, &mut ctx, &mut headers, body).await;
    assert!(matches!(verdict, PluginResult::Continue));
    assert!(
        ctx.metadata.contains_key("ai_response_guard_redacted"),
        "a bare JSON document on a gRPC-Web request must still be redacted"
    );

    let rewritten = guard_transform(&plugin, &mut ctx, body, &headers).await;
    let rewritten = rewritten.expect("bare JSON is still rewritten");
    let rewritten = String::from_utf8(rewritten).unwrap();
    assert!(!rewritten.contains("ops@example.com"));
    assert!(rewritten.contains("[REDACTED:pii:email]"));
}

// ---------------------------------------------------------------------------
// Construction-side bounding of the redaction producer (GHSA-pwcm-6rh8-f2gh).
//
// Three replacement paths used to build a COMPLETE would-be client body before
// the retained ceiling was enforced: the rewritten SSE stream, the expanded
// plain-text redaction, and the re-encoded protobuf frame. They now write
// through ceiling-bounded sinks from the first byte. These tests pin the
// observable output those rewrites must keep producing.
// ---------------------------------------------------------------------------

fn plaintext_redactor() -> AiResponseGuard {
    make_plugin(json!({
        "pii_patterns": ["email"],
        "blocked_phrases": ["classified"],
        "scan_fields": "all",
        "action": "redact"
    }))
}

#[tokio::test]
async fn test_plaintext_redaction_applies_every_pattern_pass_in_order() {
    let plugin = plaintext_redactor();
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "text/plain".to_string());

    let body = b"mail user@example.com about the classified plan, cc ops@example.com";
    let redacted = transform_on_fresh_context(&plugin, body, Some("text/plain"), &headers)
        .await
        .expect("a matching plain-text body must be rewritten");
    let redacted = String::from_utf8(redacted).expect("redacted text is UTF-8");

    // Pattern passes stay sequential and in configured order: PII first, then
    // blocked phrases, exactly as the unbounded `redact_text` applied them.
    assert_eq!(
        redacted,
        "mail [REDACTED:pii:email] about the [REDACTED:blocked_phrase:0] plan, \
         cc [REDACTED:pii:email]"
    );
    assert!(!redacted.contains("example.com"));
    assert!(!redacted.contains("classified"));
}

#[tokio::test]
async fn test_plaintext_redaction_leaves_a_clean_body_untouched() {
    let plugin = plaintext_redactor();
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "text/plain".to_string());

    assert!(
        transform_on_fresh_context(
            &plugin,
            b"nothing to see here",
            Some("text/plain"),
            &headers
        )
        .await
        .is_none(),
        "an unchanged redaction must not install a replacement"
    );
}

#[tokio::test]
async fn test_plaintext_redaction_is_refused_when_it_exceeds_the_retained_ceiling() {
    let plugin = plaintext_redactor();
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "text/plain".to_string());
    let mut ctx = ctx_with_content_type("POST", "application/json");
    // The placeholder is longer than the match it replaces, so a body just under
    // the ceiling expands past it. The refusal must happen while the replacement
    // is being written.
    ctx.max_response_body_size_bytes = 40;

    let body = b"a@b.com a@b.com a@b.com a@b.com a@b.com";
    assert!(body.len() < 40);
    assert!(
        plugin
            .transform_response_body_with_context(&mut ctx, body, Some("text/plain"), &headers)
            .await
            .is_none(),
        "an amplifying redaction above the retained ceiling must be refused"
    );

    // Control: an ample ceiling still redacts the same body.
    let mut roomy = ctx_with_content_type("POST", "application/json");
    let redacted = plugin
        .transform_response_body_with_context(&mut roomy, body, Some("text/plain"), &headers)
        .await
        .expect("the same body is rewritten under an ordinary ceiling");
    assert!(!String::from_utf8(redacted).unwrap().contains("a@b.com"));
}

#[tokio::test]
async fn test_sse_redaction_is_assembled_eventwise_and_preserves_framing() {
    let plugin = make_plugin(json!({
        "pii_patterns": ["email"],
        "scan_fields": "all",
        "action": "redact"
    }));
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "text/event-stream".to_string());

    // Two events: only the second carries PII, so the first must survive
    // byte-for-byte while the stream framing is preserved.
    let body = concat!(
        "data: {\"id\":\"1\",\"text\":\"hello\"}\n\n",
        "data: {\"id\":\"2\",\"text\":\"mail me at user@example.com\"}\n\n",
    );
    let redacted = transform_on_fresh_context(
        &plugin,
        body.as_bytes(),
        Some("text/event-stream"),
        &headers,
    )
    .await
    .expect("an SSE body with PII must be rewritten");
    let redacted = String::from_utf8(redacted).expect("redacted SSE is UTF-8");

    assert!(
        redacted.starts_with("data: {\"id\":\"1\",\"text\":\"hello\"}\n\n"),
        "an unmodified event must be emitted verbatim: {redacted}"
    );
    assert!(!redacted.contains("user@example.com"));
    assert!(redacted.contains("[REDACTED:pii:email]"));
    assert_eq!(
        redacted.matches("\n\n").count(),
        2,
        "event framing must be preserved: {redacted}"
    );
}

// ---------------------------------------------------------------------------
// A promised redaction that never produced a replacement must not be delivered
// (GHSA-pwcm-6rh8-f2gh).
//
// `action: redact` detection returns `Continue` and relies on the producer
// phase to install the redacted bytes. Every construction refusal — a refused
// retained ceiling most of all — surfaces as `None`, which the shared transform
// loop reads as "unchanged". Without a final verification seam that is exactly
// the original detected body being forwarded while the request is recorded as
// redacted.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_refused_redaction_construction_does_not_serve_the_detected_body() {
    let plugin = plaintext_redactor();
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "text/plain".to_string());
    let body = b"a@b.com a@b.com a@b.com a@b.com a@b.com";

    let mut ctx = ctx_with_content_type("POST", "application/json");
    // Below the expanded replacement, so the producer is refused mid-construction.
    ctx.max_response_body_size_bytes = 40;

    // Inspection detects and promises a redaction.
    let inspected = plugin
        .on_response_body(&mut ctx, 200, &mut headers, body)
        .await;
    assert!(
        matches!(inspected, PluginResult::Continue),
        "redact-mode detection continues into the producer phase"
    );
    assert!(
        ctx.metadata.contains_key("ai_response_guard_redacted"),
        "the detection is recorded"
    );

    // The producer cannot build the replacement under this ceiling.
    assert!(
        plugin
            .transform_response_body_with_context(&mut ctx, body, Some("text/plain"), &headers)
            .await
            .is_none(),
        "the amplifying redaction must be refused during construction"
    );

    // The final seam must therefore reject rather than let the original through.
    let final_result = plugin
        .finalize_client_visible_response_body(&mut ctx, 200, &headers, body)
        .await;
    match final_result {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 502);
            assert!(
                body.contains("could not be redacted before delivery"),
                "the rejection must be the fixed-cardinality guard terminal: {body}"
            );
            assert!(
                !body.contains("a@b.com"),
                "the rejection must never echo the detected body: {body}"
            );
        }
        other => panic!("an undischarged redaction must be rejected, got {other:?}"),
    }
    assert!(
        ctx.metadata.contains_key("ai_response_guard_rejected"),
        "the rejection is recorded for telemetry"
    );
}

#[tokio::test]
async fn test_completed_redaction_discharges_the_final_seam() {
    let plugin = plaintext_redactor();
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "text/plain".to_string());
    let body = b"mail user@example.com about it";

    let mut ctx = ctx_with_content_type("POST", "application/json");
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut headers, body)
            .await,
        PluginResult::Continue
    ));
    let redacted = plugin
        .transform_response_body_with_context(&mut ctx, body, Some("text/plain"), &headers)
        .await
        .expect("the redaction is constructible under an ordinary ceiling");
    assert!(
        !String::from_utf8(redacted.clone())
            .unwrap()
            .contains("user@example.com")
    );

    assert!(
        matches!(
            plugin
                .finalize_client_visible_response_body(&mut ctx, 200, &headers, &redacted)
                .await,
            PluginResult::Continue
        ),
        "an installed replacement discharges the promise"
    );
}

/// Issue #6657: the JSON verification copies (cloned tree, strip scratch,
/// residual serialization) and the final serialization share ONE
/// live-capacity window. A body whose redacted form fits the ceiling alone
/// but cannot fit beside its own working tree must be refused during
/// construction, not built at a multiple of the ceiling.
#[tokio::test]
async fn test_json_redaction_refused_when_copies_exceed_one_window() {
    let plugin = make_plugin(json!({
        "pii_patterns": ["email"],
        "scan_fields": "all",
        "action": "redact"
    }));
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    let body = format!("{{\"text\":\"{} user@example.com\"}}", "a".repeat(600));

    // Tight ceiling: the redacted bytes alone would fit, but the working
    // tree plus its serialization cannot share one window of this size.
    let mut tight = ctx_with_content_type("POST", "application/json");
    tight.max_response_body_size_bytes = body.len() + 128;
    assert!(
        plugin
            .transform_response_body_with_context(
                &mut tight,
                body.as_bytes(),
                Some("application/json"),
                &headers,
            )
            .await
            .is_none(),
        "a redaction whose copies cannot share one window must be refused"
    );

    // Control: an ample ceiling still redacts the same body.
    let mut roomy = ctx_with_content_type("POST", "application/json");
    let redacted = plugin
        .transform_response_body_with_context(
            &mut roomy,
            body.as_bytes(),
            Some("application/json"),
            &headers,
        )
        .await
        .expect("the same body is rewritten under an ordinary ceiling");
    assert!(
        !String::from_utf8(redacted)
            .unwrap()
            .contains("user@example.com")
    );
}

#[tokio::test]
async fn test_clean_and_warn_responses_never_arm_the_final_seam() {
    // A clean body detects nothing, so nothing is promised.
    let plugin = plaintext_redactor();
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "text/plain".to_string());
    let mut ctx = ctx_with_content_type("POST", "application/json");
    let clean = b"nothing to see here";
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut headers, clean)
            .await,
        PluginResult::Continue
    ));
    assert!(matches!(
        plugin
            .finalize_client_visible_response_body(&mut ctx, 200, &headers, clean)
            .await,
        PluginResult::Continue
    ));

    // Warn mode forwards deliberately and must not be turned into a rejection.
    let warner = make_plugin(json!({
        "pii_patterns": ["email"],
        "scan_fields": "all",
        "action": "warn"
    }));
    let mut warn_ctx = ctx_with_content_type("POST", "application/json");
    let dirty = b"mail user@example.com about it";
    assert!(matches!(
        warner
            .on_response_body(&mut warn_ctx, 200, &mut headers, dirty)
            .await,
        PluginResult::Continue
    ));
    assert!(matches!(
        warner
            .finalize_client_visible_response_body(&mut warn_ctx, 200, &headers, dirty)
            .await,
        PluginResult::Continue
    ));
}

/// Sequential whole-body redaction must budget the still-live prior pass by
/// resident CAPACITY. Geometric growth leaves capacity above length; treating
/// that slack as free room for the next sink would let two simultaneous
/// scratch allocations exceed the covering transform window
/// (GHSA-pwcm-6rh8-f2gh root finding).
#[tokio::test]
async fn test_sequential_redaction_capacity_slack_cannot_mint_room() {
    // Pass 1 replaces each `.` with the one-byte placeholder `a`. Thirty-three
    // one-byte writes make the sink double from 32 → 64, so capacity == ceiling
    // while length is only 33. Pass 2 then collapses the `a` run to `b`.
    //
    // Capacity-based room for pass 2 is 0 → refuse during construction.
    // Length-based room would be 31 → enough to write the one-byte `b`, which
    // is exactly the slack-minting hole this regression seals.
    let plugin = make_plugin(json!({
        "blocked_patterns": [
            {"name": "a", "regex": "\\."},
            {"name": "b", "regex": "a+"}
        ],
        "redaction_placeholder": "{type}",
        "scan_fields": "all",
        "action": "redact"
    }));
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "text/plain".to_string());
    let body = b"................................."; // 33 dots
    assert_eq!(body.len(), 33);

    let mut ctx = ctx_with_content_type("POST", "application/json");
    ctx.max_response_body_size_bytes = 64;
    assert!(
        plugin
            .transform_response_body_with_context(&mut ctx, body, Some("text/plain"), &headers)
            .await
            .is_none(),
        "capacity slack from pass 1 must not mint room for pass 2"
    );

    // Control: the same body under a ceiling that leaves capacity remainder
    // after pass 1 still redacts through both passes.
    let mut roomy = ctx_with_content_type("POST", "application/json");
    roomy.max_response_body_size_bytes = 256;
    let redacted = plugin
        .transform_response_body_with_context(&mut roomy, body, Some("text/plain"), &headers)
        .await
        .expect("ample capacity remainder admits both passes");
    assert_eq!(
        String::from_utf8(redacted).unwrap(),
        "b",
        "both pattern passes must still apply when capacity room remains"
    );
}

/// A single SSE event that spans essentially the whole retained body must be
/// framed/serialized through the ceiling-aware sink — never materialised as a
/// complete would-be event beside it.
#[tokio::test]
async fn test_single_large_sse_event_is_rewritten_under_the_retained_ceiling() {
    let plugin = make_plugin(json!({
        "pii_patterns": ["email"],
        "scan_fields": "all",
        "action": "redact"
    }));
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "text/event-stream".to_string());

    // One event whose JSON payload is large but still under a modest ceiling
    // after redaction. The event is the entire retained body.
    let padding = "x".repeat(2000);
    let body =
        format!("event: msg\ndata: {{\"pad\":\"{padding}\",\"mail\":\"user@example.com\"}}\n\n");
    let mut ctx = ctx_with_content_type("POST", "application/json");
    ctx.max_response_body_size_bytes = 8192;

    let redacted = plugin
        .transform_response_body_with_context(
            &mut ctx,
            body.as_bytes(),
            Some("text/event-stream"),
            &headers,
        )
        .await
        .expect("a single large in-ceiling SSE event must be rewritten");
    let redacted = String::from_utf8(redacted).unwrap();
    assert!(
        redacted.starts_with("event: msg\ndata: "),
        "non-data fields and framing must survive: {redacted}"
    );
    assert!(!redacted.contains("user@example.com"));
    assert!(redacted.contains("[REDACTED:pii:email]"));
    assert!(redacted.ends_with("\n\n"));
}

/// Placeholder expansion plus JSON string escaping can amplify a legal SSE
/// event past the retained ceiling. That amplification must be refused WHILE
/// the event is being serialized into the sink — not after a complete event
/// `String` already exists.
#[tokio::test]
async fn test_amplifying_sse_redaction_is_refused_during_event_construction() {
    let plugin = make_plugin(json!({
        "pii_patterns": ["email"],
        "scan_fields": "all",
        "action": "redact"
    }));
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "text/event-stream".to_string());

    // Many short emails expand to the longer `[REDACTED:pii:email]` placeholder,
    // and JSON escaping of that placeholder keeps every replacement on the
    // construction path. Size the ceiling just under the amplified event.
    let emails = (0..40)
        .map(|i| format!("a{i}@b.co"))
        .collect::<Vec<_>>()
        .join(" ");
    let body = format!("data: {{\"t\":\"{emails}\"}}\n\n");
    let placeholder = "[REDACTED:pii:email]";
    let amplified_payload = emails
        .split(' ')
        .map(|_| placeholder)
        .collect::<Vec<_>>()
        .join(" ");
    // Compact JSON envelope around the amplified text, plus SSE framing.
    let amplified_event = format!(
        "data: {{\"t\":\"{}\"}}\n\n",
        amplified_payload.replace('\\', "\\\\").replace('"', "\\\"")
    );
    assert!(
        body.len() < amplified_event.len(),
        "fixture must amplify: {} → {}",
        body.len(),
        amplified_event.len()
    );

    let mut ctx = ctx_with_content_type("POST", "application/json");
    // Admit the original event, refuse the amplified rewrite.
    ctx.max_response_body_size_bytes = body.len() + 8;
    assert!(
        body.len() <= ctx.max_response_body_size_bytes,
        "original must fit the ceiling"
    );
    assert!(
        amplified_event.len() > ctx.max_response_body_size_bytes,
        "amplified event must exceed the ceiling"
    );
    assert!(
        plugin
            .transform_response_body_with_context(
                &mut ctx,
                body.as_bytes(),
                Some("text/event-stream"),
                &headers,
            )
            .await
            .is_none(),
        "an amplifying SSE rewrite must be refused during construction"
    );

    // Control: an ample ceiling still redacts the same stream.
    let mut roomy = ctx_with_content_type("POST", "application/json");
    let redacted = plugin
        .transform_response_body_with_context(
            &mut roomy,
            body.as_bytes(),
            Some("text/event-stream"),
            &headers,
        )
        .await
        .expect("the same SSE body redacts under an ordinary ceiling");
    let redacted = String::from_utf8(redacted).unwrap();
    assert!(!redacted.contains("@b.co"));
    assert!(redacted.contains("[REDACTED:pii:email]"));
}

/// Aggregate retained-memory exhaustion during an AI residual/preflight window
/// reservation must select the shared capacity terminal — never the ordinary
/// residual-content 502 that claims restricted content.
///
/// Exhausting the process-global budget under parallel CI is unsafe, so this
/// test drives the pending-signal + shared-installer contract the three
/// `ResponseTransformWindow::open(None)` sites mark into, and source-parity
/// locks those sites to the pending signal rather than residual rejection.
#[tokio::test]
async fn window_capacity_refusal_selects_capacity_not_restricted_content_502() {
    use ferrum_edge::_test_support::{
        RESPONSE_BUFFER_OVERLOAD_BODY, RESPONSE_BUFFER_OVERLOAD_STATUS,
        gateway_capacity_response_selected_for_test,
        install_pending_buffered_response_capacity_refusal_for_test,
        mark_buffered_response_capacity_refusal_pending_for_test,
        take_buffered_response_capacity_refusal_pending_for_test,
    };

    let mut ctx = ctx_with_content_type("POST", "application/json");
    mark_buffered_response_capacity_refusal_pending_for_test(&mut ctx);
    assert!(take_buffered_response_capacity_refusal_pending_for_test(
        &mut ctx
    ));
    // Re-mark: the enclosing on_response_body loop consumes via install_pending.
    mark_buffered_response_capacity_refusal_pending_for_test(&mut ctx);

    let mut status = 200u16;
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    let mut body = bytes::Bytes::from_static(
        br#"{"choices":[{"message":{"content":"reach me at user@example.com"}}]}"#,
    );

    assert!(install_pending_buffered_response_capacity_refusal_for_test(
        &mut ctx,
        &mut status,
        &mut headers,
        &mut body,
    ));
    assert_eq!(status, RESPONSE_BUFFER_OVERLOAD_STATUS);
    assert_eq!(body.as_ref(), RESPONSE_BUFFER_OVERLOAD_BODY.as_bytes());
    assert!(gateway_capacity_response_selected_for_test(&ctx));
    assert!(!take_buffered_response_capacity_refusal_pending_for_test(
        &mut ctx
    ));
    let rendered = String::from_utf8(body.to_vec()).expect("utf-8");
    assert!(
        !rendered.contains("restricted content"),
        "capacity must not claim restricted content"
    );
    assert!(!rendered.contains("user@example.com"));

    // Ordinary residual content still rejects as 502 restricted content.
    let plugin = make_plugin(json!({
        "pii_patterns": ["ssn"],
        "scan_fields": "all",
        "action": "redact"
    }));
    let mut residual_ctx = ctx_with_content_type("POST", "application/json");
    let residual_body = br#"{"choices":[{"message":{"ssn":123456789}}]}"#;
    let mut residual_headers = HashMap::new();
    residual_headers.insert("content-type".to_string(), "application/json".to_string());
    let result = plugin
        .on_response_body(&mut residual_ctx, 200, &mut residual_headers, residual_body)
        .await;
    match result {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 502);
            assert!(body.contains("restricted content"));
            assert!(
                !gateway_capacity_response_selected_for_test(&residual_ctx),
                "ordinary residual must not mark the capacity terminal"
            );
        }
        other => panic!("expected residual 502, got {other:?}"),
    }

    let guard = include_str!("../../../src/plugins/ai_response_guard.rs");
    assert_eq!(
        guard
            .matches("mark_buffered_response_capacity_refusal_pending()")
            .count(),
        4,
        "SSE residual, JSON/content residual, JSON record-stream residual, and \
         native-gRPC preflight must each mark pending on window refusal"
    );
    assert!(
        guard.contains("ResponseTransformWindow::open(ceiling)?"),
        "SSE residual must propagate window refusal as Option::None rather than \
         collapsing it into residual=true"
    );
}

// ─── Bedrock Converse buffered response shape (#4792 sibling sweep) ──────

#[tokio::test]
async fn test_content_mode_scans_bedrock_converse_output_message() {
    // Amazon Bedrock Converse returns `output.message.content[]` — an OBJECT
    // `output`, not the Responses API `output` array, and blocks with no
    // `type` discriminator. Content mode previously read neither, so a Converse
    // completion passed the guard entirely unscanned.
    let plugin = make_plugin(json!({"pii_patterns": ["ssn"], "action": "reject"}));
    let mut ctx = ctx_with_content_type("POST", "application/json");
    let body = serde_json::to_vec(&json!({
        "output": {"message": {"role": "assistant", "content": [{"text": "ssn 123-45-6789"}]}},
        "stopReason": "end_turn"
    }))
    .unwrap();
    let mut headers = HashMap::from([("content-type".to_string(), "application/json".to_string())]);

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut headers, &body)
        .await;
    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "Bedrock Converse completion must be scanned, got {result:?}"
    );
}

#[tokio::test]
async fn test_redact_mode_rewrites_bedrock_converse_output_message() {
    // Detection and redaction must stay symmetric on the new shape too.
    let plugin = make_plugin(json!({"pii_patterns": ["ssn"], "action": "redact"}));
    let body = serde_json::to_vec(&json!({
        "output": {"message": {"role": "assistant", "content": [{"text": "ssn 123-45-6789"}]}}
    }))
    .unwrap();
    let headers = HashMap::from([("content-type".to_string(), "application/json".to_string())]);

    let transformed =
        transform_on_fresh_context(&plugin, &body, Some("application/json"), &headers)
            .await
            .expect("expected a redacted Converse body");
    let out = String::from_utf8(transformed).unwrap();
    assert!(!out.contains("123-45-6789"), "not redacted: {out}");
    assert!(out.contains("[REDACTED:pii:ssn]"), "no placeholder: {out}");
}

// ─── Cohere v1 / Hugging Face TGI response shapes (#4907) ───────────────

#[tokio::test]
async fn test_content_mode_scans_cohere_v1_completion_text() {
    // Cohere v1 `/chat` and `/generate` answer with a top-level `text`.
    // `extract_completion_texts` read `choices`, `output*`, Anthropic
    // `content[]`, and Gemini `candidates[]` only, so a Cohere completion
    // passed content mode entirely unscanned.
    let plugin = make_plugin(json!({"pii_patterns": ["ssn"], "action": "reject"}));
    let mut ctx = ctx_with_content_type("POST", "application/json");
    let body = serde_json::to_vec(&json!({
        "generation_id": "gen-1",
        "text": "ssn 123-45-6789"
    }))
    .unwrap();
    let mut headers = HashMap::from([("content-type".to_string(), "application/json".to_string())]);

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut headers, &body)
        .await;
    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "Cohere v1 completion text must be scanned, got {result:?}"
    );
}

#[tokio::test]
async fn test_content_mode_scans_cohere_chat_history_in_either_role_casing() {
    // Cohere echoes the conversation back on `/chat`, so every turn's
    // `message` is client-visible response text. This plugin has no
    // `exclude_roles` knob, so the role gates nothing and both the upper-case
    // spelling the API documents and a lower-case one must be scanned
    // identically.
    for role in ["CHATBOT", "chatbot", "USER", "user", "TOOL", "SYSTEM"] {
        let plugin = make_plugin(json!({"pii_patterns": ["ssn"], "action": "reject"}));
        let mut ctx = ctx_with_content_type("POST", "application/json");
        let body = serde_json::to_vec(&json!({
            "generation_id": "gen-1",
            "chat_history": [{"role": role, "message": "ssn 123-45-6789"}]
        }))
        .unwrap();
        let mut headers =
            HashMap::from([("content-type".to_string(), "application/json".to_string())]);

        let result = plugin
            .on_response_body(&mut ctx, 200, &mut headers, &body)
            .await;
        assert!(
            matches!(result, PluginResult::Reject { .. }),
            "Cohere chat_history turn with role `{role}` must be scanned, got {result:?}"
        );
    }
}

#[tokio::test]
async fn test_content_mode_scans_huggingface_tgi_array_root_response() {
    // TGI's completion document has no object root: it is a top-level JSON
    // ARRAY of `{"generated_text": …}` objects. The body parsed fine and
    // reached content extraction, but every arm keyed on an object member, so
    // `extract_completion_texts` returned nothing and the completion was
    // forwarded unscanned.
    let plugin = make_plugin(json!({"pii_patterns": ["ssn"], "action": "reject"}));
    let mut ctx = ctx_with_content_type("POST", "application/json");
    let body = serde_json::to_vec(&json!([{"generated_text": "ssn 123-45-6789"}])).unwrap();
    let mut headers = HashMap::from([("content-type".to_string(), "application/json".to_string())]);

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut headers, &body)
        .await;
    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "TGI array-root completion must be scanned, got {result:?}"
    );
}

#[tokio::test]
async fn test_array_root_response_without_governed_content_still_passes() {
    // The array-root arm is bounded to `generated_text`: an ordinary JSON list
    // response carrying the same text in a field no model authored stays
    // outside content mode, exactly as an object-rooted business body does.
    let plugin = make_plugin(json!({"pii_patterns": ["ssn"], "action": "reject"}));
    let mut ctx = ctx_with_content_type("POST", "application/json");
    let body = serde_json::to_vec(&json!([
        {"order_id": "A-1001", "internal_note": "ssn 123-45-6789"}
    ]))
    .unwrap();
    let mut headers = HashMap::from([("content-type".to_string(), "application/json".to_string())]);

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut headers, &body)
        .await;
    assert!(
        matches!(result, PluginResult::Continue),
        "a non-AI array response must stay outside content mode, got {result:?}"
    );
}

/// Everything the Content-mode detector walks, the Content-mode redactor must
/// rewrite.
///
/// An asymmetry here is a fail-open bypass, not a cosmetic gap: `action:
/// redact` returns `Continue` from inspection and promises the producer phase
/// will install a replacement, so a field that is detected but never rewritten
/// is reported as redacted while the original value is delivered. Each row is
/// asserted twice — the detector must reject it, and the rewritten wire body
/// must no longer contain the raw value.
#[tokio::test]
async fn test_content_mode_detection_and_redaction_cover_the_same_fields() {
    const PII: &str = "123-45-6789";

    let shapes: Vec<(&str, serde_json::Value)> = vec![
        (
            "choices[].message.content string",
            json!({"choices": [{"message": {
                "role": "assistant",
                "content": format!("ssn {PII}")
            }}]}),
        ),
        (
            "choices[].message.content typed text part",
            json!({"choices": [{"message": {
                "role": "assistant",
                "content": [{"type": "text", "text": format!("ssn {PII}")}]
            }}]}),
        ),
        (
            "choices[].text",
            json!({"choices": [{"text": format!("ssn {PII}")}]}),
        ),
        (
            "choices[].message.refusal",
            json!({"choices": [{"message": {
                "role": "assistant",
                "refusal": format!("ssn {PII}")
            }}]}),
        ),
        ("output_text", json!({"output_text": format!("ssn {PII}")})),
        (
            "output[].content[].text (responses api)",
            json!({"output": [{
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": format!("ssn {PII}")}]
            }]}),
        ),
        (
            "output.message.content[].text (bedrock converse)",
            json!({"output": {"message": {
                "role": "assistant",
                "content": [{"text": format!("ssn {PII}")}]
            }}}),
        ),
        (
            "content[].text (anthropic)",
            json!({"content": [{"type": "text", "text": format!("ssn {PII}")}]}),
        ),
        (
            "content[].name (anthropic tool_use)",
            json!({"content": [{
                "type": "tool_use",
                "id": "toolu_1",
                "name": format!("lookup-{PII}"),
                "input": {"ok": "yes"}
            }]}),
        ),
        (
            "content[].input (anthropic tool_use)",
            json!({"content": [{
                "type": "tool_use",
                "id": "toolu_1",
                "name": "lookup",
                "input": {"note": format!("ssn {PII}")}
            }]}),
        ),
        (
            "candidates[].content.parts[].text (gemini)",
            json!({"candidates": [{
                "content": {"role": "model", "parts": [{"text": format!("ssn {PII}")}]}
            }]}),
        ),
        (
            "candidates[].content.parts[].functionCall.name (gemini)",
            json!({"candidates": [{"content": {"role": "model", "parts": [
                {"functionCall": {"name": format!("mail-{PII}"), "args": {"ok": "yes"}}}
            ]}}]}),
        ),
        (
            "candidates[].content.parts[].functionCall.args (gemini)",
            json!({"candidates": [{"content": {"role": "model", "parts": [
                {"functionCall": {"name": "mail", "args": {"note": format!("ssn {PII}")}}}
            ]}}]}),
        ),
        (
            "results[].outputText (bedrock titan)",
            json!({
                "inputTextTokenCount": 12,
                "results": [{
                    "tokenCount": 20,
                    "outputText": format!("ssn {PII}"),
                    "completionReason": "FINISH"
                }]
            }),
        ),
        (
            "response (ollama)",
            json!({"model": "llama3", "response": format!("ssn {PII}"), "done": true}),
        ),
        (
            "text (cohere v1)",
            json!({"generation_id": "gen-1", "text": format!("ssn {PII}")}),
        ),
        (
            "chat_history[].message (cohere v1)",
            json!({
                "generation_id": "gen-1",
                "chat_history": [{"role": "CHATBOT", "message": format!("ssn {PII}")}]
            }),
        ),
        (
            "[].generated_text (huggingface tgi array root)",
            json!([{"generated_text": format!("ssn {PII}")}]),
        ),
    ];

    for (label, body) in shapes {
        let detector = make_plugin(json!({"pii_patterns": ["ssn"], "action": "reject"}));
        let mut ctx = ctx_with_content_type("POST", "application/json");
        let raw = serde_json::to_vec(&body).unwrap();
        let mut headers =
            HashMap::from([("content-type".to_string(), "application/json".to_string())]);
        let detected = detector
            .on_response_body(&mut ctx, 200, &mut headers, &raw)
            .await;
        assert!(
            matches!(detected, PluginResult::Reject { .. }),
            "Content mode must detect PII in `{label}`, got {detected:?}"
        );

        let redactor = make_plugin(json!({"pii_patterns": ["ssn"], "action": "redact"}));
        let redacted = transform_on_fresh_context(
            &redactor,
            &raw,
            Some("application/json"),
            &HashMap::from([("content-type".to_string(), "application/json".to_string())]),
        )
        .await
        .unwrap_or_else(|| panic!("`{label}` was detected but never rewritten"));
        let redacted = String::from_utf8(redacted).unwrap();
        assert!(
            !redacted.contains(PII),
            "`{label}` was detected but forwarded unredacted: {redacted}"
        );
        assert!(
            redacted.contains("[REDACTED:pii:ssn]"),
            "`{label}` produced no redaction placeholder: {redacted}"
        );
    }
}

// ─── Buffered tool-call / provider-native completion shapes (#4792 sweep) ───

#[tokio::test]
async fn test_content_mode_scans_anthropic_tool_use_name_and_input() {
    // A `tool_use` block is executable content: the client runs the named tool
    // with the `input` document, so PII there reaches the tool caller exactly
    // as PII in prose reaches the reader. Content mode read `type: text` blocks
    // only, so the whole block passed unscanned even though
    // `ai_semantic_firewall` reads both `$.content[*].name` and
    // `$.content[*].input`.
    for block in [
        json!({"type": "tool_use", "id": "tu_1", "name": "lookup-123-45-6789"}),
        json!({
            "type": "tool_use",
            "id": "tu_1",
            "name": "lookup",
            "input": {"note": "ssn 123-45-6789"}
        }),
        // A provider-executed variant: read untyped, so every `tool_use`
        // spelling is covered rather than just the client one.
        json!({
            "type": "server_tool_use",
            "id": "srvtoolu_1",
            "name": "search",
            "input": {"query": "ssn 123-45-6789"}
        }),
    ] {
        let plugin = make_plugin(json!({"pii_patterns": ["ssn"], "action": "reject"}));
        let mut ctx = ctx_with_content_type("POST", "application/json");
        let body = serde_json::to_vec(&json!({
            "type": "message",
            "role": "assistant",
            "content": [block]
        }))
        .unwrap();
        let mut headers =
            HashMap::from([("content-type".to_string(), "application/json".to_string())]);

        let result = plugin
            .on_response_body(&mut ctx, 200, &mut headers, &body)
            .await;
        assert!(
            matches!(result, PluginResult::Reject { .. }),
            "an Anthropic tool_use block must be scanned, got {result:?}"
        );
    }
}

#[tokio::test]
async fn test_content_mode_scans_gemini_buffered_function_call() {
    // The streamed Gemini path has reassembled `functionCall` name and `args`
    // since the SSE work; the BUFFERED `generateContent` arm still stopped at
    // `parts[].text`, so the same tool call was governed while streaming and
    // unscanned when buffered.
    for part in [
        json!({"functionCall": {"name": "report-123-45-6789", "args": {"ok": "yes"}}}),
        json!({"functionCall": {"name": "mail", "args": {"ssn": "123-45-6789"}}}),
    ] {
        let plugin = make_plugin(json!({"pii_patterns": ["ssn"], "action": "reject"}));
        let mut ctx = ctx_with_content_type("POST", "application/json");
        let body = serde_json::to_vec(&json!({
            "candidates": [{"content": {"role": "model", "parts": [part]}}]
        }))
        .unwrap();
        let mut headers =
            HashMap::from([("content-type".to_string(), "application/json".to_string())]);

        let result = plugin
            .on_response_body(&mut ctx, 200, &mut headers, &body)
            .await;
        assert!(
            matches!(result, PluginResult::Reject { .. }),
            "a buffered Gemini functionCall must be scanned, got {result:?}"
        );
    }
}

#[tokio::test]
async fn test_content_mode_scans_bedrock_titan_and_ollama_completions() {
    // Two provider-native completion shapes with no OpenAI-style container:
    // Titan `InvokeModel` answers with `results[].outputText`, and Ollama
    // `/api/generate` with a top-level `response`. Neither had an arm, so both
    // completions were forwarded unscanned.
    for body in [
        json!({
            "inputTextTokenCount": 12,
            "results": [
                {"tokenCount": 20, "outputText": "ssn 123-45-6789", "completionReason": "FINISH"}
            ]
        }),
        json!({"model": "llama3", "response": "ssn 123-45-6789", "done": true}),
    ] {
        let plugin = make_plugin(json!({"pii_patterns": ["ssn"], "action": "reject"}));
        let mut ctx = ctx_with_content_type("POST", "application/json");
        let encoded = serde_json::to_vec(&body).unwrap();
        let mut headers =
            HashMap::from([("content-type".to_string(), "application/json".to_string())]);

        let result = plugin
            .on_response_body(&mut ctx, 200, &mut headers, &encoded)
            .await;
        assert!(
            matches!(result, PluginResult::Reject { .. }),
            "a provider-native completion must be scanned: {body}"
        );
    }
}

#[tokio::test]
async fn test_tool_document_extraction_stays_one_level() {
    // The tool-document arms read a block's OWN `input` / `args`; they do not
    // walk back into a nested response envelope. A business body whose
    // `content` array carries neither `name` nor `input`, and whose PII sits in
    // an unrelated field, stays outside content mode.
    let plugin = make_plugin(json!({"pii_patterns": ["ssn"], "action": "reject"}));
    let mut ctx = ctx_with_content_type("POST", "application/json");
    let body = serde_json::to_vec(&json!({
        "content": [{"id": 1, "internal_note": "ssn 123-45-6789"}],
        "totalPages": 3
    }))
    .unwrap();
    let mut headers = HashMap::from([("content-type".to_string(), "application/json".to_string())]);

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut headers, &body)
        .await;
    assert!(
        matches!(result, PluginResult::Continue),
        "a paginated business body must stay outside content mode, got {result:?}"
    );
}

// ─── Hugging Face TGI /generate_stream reassembly (#4792 sibling) ───────────

/// A TGI `/generate_stream` body: one `data:` frame per token, then a terminal
/// frame carrying the completed `generated_text`. `full` is what the terminal
/// frame reports, which by protocol is the concatenation of `tokens`.
fn tgi_sse_body(tokens: &[&str], full: &str) -> Vec<u8> {
    let mut body = String::new();
    for (index, token) in tokens.iter().enumerate() {
        let frame = json!({
            "index": index + 1,
            "token": {"id": 1000 + index, "text": token, "logprob": -0.5, "special": false},
            "generated_text": serde_json::Value::Null,
            "details": serde_json::Value::Null
        });
        body.push_str(&format!("data: {frame}\n\n"));
    }
    let closing = json!({
        "index": tokens.len() + 1,
        "token": {"id": 2, "text": "", "logprob": -0.1, "special": true},
        "generated_text": full,
        "details": {"finish_reason": "eos_token", "generated_tokens": tokens.len(), "seed": null}
    });
    body.push_str(&format!("data: {closing}\n\n"));
    body.into_bytes()
}

#[tokio::test]
async fn test_sse_tgi_split_completion_is_inspected() {
    // The SSN is split across three `token.text` fragments, so only
    // reassembly recovers it. The terminal `generated_text` repeats the same
    // completion and must not make the guard scan it twice — the assertion
    // here is simply that the split match is caught.
    let plugin = make_plugin(json!({"pii_patterns": ["ssn"], "action": "reject"}));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");
    let body = tgi_sse_body(
        &["Your SSN is 123-", "45-", "6789."],
        "Your SSN is 123-45-6789.",
    );

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), &body)
        .await;
    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "an SSN split across TGI token frames must be rejected, got {result:?}"
    );
}

#[tokio::test]
async fn test_sse_tgi_terminal_generated_text_is_inspected_when_it_diverges() {
    // A terminal `generated_text` that does not merely repeat the deltas is
    // client-visible text of its own — clients render it in preference to the
    // fragments — so it must be scanned rather than skipped as a duplicate.
    let plugin = make_plugin(json!({"pii_patterns": ["ssn"], "action": "reject"}));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");
    let body = tgi_sse_body(&["All ", "clear."], "Actually the ssn is 123-45-6789.");

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), &body)
        .await;
    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "a divergent terminal generated_text must be inspected, got {result:?}"
    );
}

#[tokio::test]
async fn test_sse_tgi_clean_stream_passes() {
    // The counterpart: a benign TGI stream now reassembles into real text and
    // is delivered, rather than being failed closed as an unmapped provider
    // stream.
    let plugin = make_plugin(json!({"pii_patterns": ["ssn"], "action": "reject"}));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");
    let body = tgi_sse_body(&["The weather ", "is fine."], "The weather is fine.");

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), &body)
        .await;
    assert!(
        matches!(result, PluginResult::Continue),
        "a clean TGI stream must be delivered, got {result:?}"
    );
}

#[tokio::test]
async fn test_sse_tgi_is_redacted_not_rejected() {
    // Redact mode must be able to rewrite everything the reassembler scans, or
    // a match confined to one self-contained frame would hard-fail with 502
    // instead of being redacted. Both the per-frame `token.text` and the
    // terminal `generated_text` are rewritable here.
    let plugin = make_plugin(json!({"pii_patterns": ["email"], "action": "redact"}));
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");
    let body = tgi_sse_body(
        &["Mailing ", "ann@corp.io", " now."],
        "Mailing ann@corp.io now.",
    );

    let result = plugin
        .on_response_body(&mut ctx, 200, &mut sse_headers(), &body)
        .await;
    assert!(
        !matches!(result, PluginResult::Reject { .. }),
        "a rewritable TGI match must not hard-fail: {result:?}"
    );

    let transformed =
        transform_on_fresh_context(&plugin, &body, Some("text/event-stream"), &sse_headers())
            .await
            .expect("expected redacted body");
    let out = String::from_utf8(transformed).unwrap();
    assert!(!out.contains("ann@corp.io"), "not redacted: {out}");
    assert!(out.contains("[REDACTED:pii:email]"), "no placeholder");
}

#[tokio::test]
async fn test_sse_tgi_malformed_and_unfoldable_frames_fail_closed() {
    // A frame that claims the TGI shape while violating it, or that carries
    // model text on a path the reassembler does not fold into the completion
    // (`top_tokens` alternatives, `details.best_of_sequences`), may hide
    // client-visible output. The reassembled prose is benign in every case, so
    // the guard must fail closed rather than clear the stream.
    for tail in [
        r#"{"index":2,"token":"ssn 123-45-6789","generated_text":null}"#,
        r#"{"index":2,"token":{"id":3,"text":7},"generated_text":null}"#,
        r#"{"index":2,"token":{"id":3,"text":" "},"generated_text":{"a":"hidden"}}"#,
        r#"{"index":2,"token":{"id":3,"text":" "},"top_tokens":[{"text":"ssn 123-45-6789"}]}"#,
        r#"{"index":2,"token":{"id":3,"text":" "},"generated_text":"ok",
"details":{"best_of_sequences":[{"generated_text":"ssn 123-45-6789"}]}}"#,
    ] {
        let plugin = make_plugin(json!({"pii_patterns": ["ssn"], "action": "reject"}));
        let mut ctx = ctx_with_content_type("POST", "text/event-stream");
        let body = format!(
            "data: {{\"index\":1,\"token\":{{\"id\":1,\"text\":\"all clear\"}},\
\"generated_text\":null}}\n\ndata: {}\n\n",
            tail.replace('\n', "")
        );

        let result = plugin
            .on_response_body(&mut ctx, 200, &mut sse_headers(), body.as_bytes())
            .await;
        assert!(
            matches!(result, PluginResult::Reject { .. }),
            "a TGI frame outside the reassembled shape must fail closed: {tail}"
        );
    }
}

#[tokio::test]
async fn test_sse_other_providers_are_unaffected_by_tgi_reassembly() {
    // Behaviour-neutrality: none of the three already-reassembled protocols
    // carries a bare `token` / `generated_text` member, so none reaches the TGI
    // path, and a clean stream of each is still delivered.
    let plugin = make_plugin(json!({"pii_patterns": ["ssn"], "action": "reject"}));

    for body in [
        concat!(
            "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"The wea\"}}]}\n\n",
            "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ther is fine.\"}}]}\n\n",
            "data: [DONE]\n\n",
        ),
        concat!(
            "event: content_block_delta\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,",
            "\"delta\":{\"type\":\"text_delta\",\"text\":\"The weather is fine.\"}}\n\n",
            "event: message_stop\n",
            "data: {\"type\":\"message_stop\"}\n\n",
        ),
        concat!(
            "data: {\"candidates\":[{\"index\":0,\"content\":{\"role\":\"model\",",
            "\"parts\":[{\"text\":\"The weather is fine.\"}]}}]}\n\n",
        ),
    ] {
        let mut ctx = ctx_with_content_type("POST", "text/event-stream");
        let result = plugin
            .on_response_body(&mut ctx, 200, &mut sse_headers(), body.as_bytes())
            .await;
        assert!(
            matches!(result, PluginResult::Continue),
            "a clean non-TGI stream must still pass: {result:?}"
        );
    }
}

// ─── Admission bounds and bounded per-string redaction (#6608) ──────────

#[test]
fn custom_patterns_that_match_the_empty_string_are_refused() {
    for list in ["custom_pii_patterns", "blocked_patterns"] {
        for regex in ["a*", "x?", "^", "(?:)", "\\s*"] {
            let config = json!({
                list: [{"name": "zero_width", "regex": regex}],
                "action": "redact"
            });
            let err = match AiResponseGuard::new(&config) {
                Ok(_) => panic!("{list} regex {regex:?} matches \"\" and must be refused"),
                Err(err) => err,
            };
            assert!(
                err.contains("must not match the empty string"),
                "unexpected error for {list} {regex:?}: {err}"
            );
        }
        // A pattern that needs at least one character is still admitted.
        let config = json!({
            list: [{"name": "ok", "regex": "a+"}],
            "action": "redact"
        });
        assert!(AiResponseGuard::new(&config).is_ok());
    }
}

#[test]
fn max_scan_bytes_has_a_hard_ceiling() {
    let ceiling: u64 = 64 * 1024 * 1024;
    assert!(
        AiResponseGuard::new(&json!({"pii_patterns": ["ssn"], "max_scan_bytes": ceiling})).is_ok()
    );
    let err = match AiResponseGuard::new(
        &json!({"pii_patterns": ["ssn"], "max_scan_bytes": ceiling + 1}),
    ) {
        Ok(_) => panic!("max_scan_bytes above the ceiling must be refused"),
        Err(err) => err,
    };
    assert!(err.contains("max_scan_bytes"), "{err}");
    assert!(
        AiResponseGuard::new(&json!({"pii_patterns": ["ssn"], "max_scan_bytes": u64::MAX}))
            .is_err()
    );
}

#[test]
fn custom_pattern_lists_have_count_and_name_bounds() {
    for list in ["custom_pii_patterns", "blocked_patterns"] {
        let at_cap: Vec<_> = (0..256)
            .map(|i| json!({"name": format!("p{i}"), "regex": format!("tok{i}x")}))
            .collect();
        assert!(
            AiResponseGuard::new(&json!({list: at_cap})).is_ok(),
            "{list} at cap"
        );

        let over_cap: Vec<_> = (0..257)
            .map(|i| json!({"name": format!("p{i}"), "regex": format!("tok{i}x")}))
            .collect();
        let err = match AiResponseGuard::new(&json!({list: over_cap})) {
            Ok(_) => panic!("{list} above the entry cap must be refused"),
            Err(err) => err,
        };
        assert!(err.contains("at most 256 entries"), "{err}");

        let long_name = "n".repeat(129);
        assert!(
            AiResponseGuard::new(&json!({list: [{"name": long_name, "regex": "abc"}]})).is_err(),
            "{list} name above 128 characters must be refused"
        );
        let max_name = "é".repeat(128);
        assert!(
            AiResponseGuard::new(&json!({list: [{"name": max_name, "regex": "abc"}]})).is_ok(),
            "{list} name bound is counted in characters"
        );
    }

    let phrases: Vec<String> = (0..1025).map(|i| format!("phrase {i}")).collect();
    assert!(AiResponseGuard::new(&json!({"blocked_phrases": phrases})).is_err());
}

#[test]
fn rendered_redaction_placeholder_is_bounded() {
    let template = "P".repeat(500) + "{type}";
    // `pii:ssn` renders to 507 bytes: admitted.
    assert!(
        AiResponseGuard::new(&json!({
            "pii_patterns": ["ssn"],
            "redaction_placeholder": template
        }))
        .is_ok()
    );
    // `pii:email` renders to 509 bytes, still admitted; a longer custom name
    // pushes the rendered placeholder past 512 bytes and is refused.
    let err = match AiResponseGuard::new(&json!({
        "custom_pii_patterns": [{"name": "long_custom_name", "regex": "abc"}],
        "redaction_placeholder": template
    })) {
        Ok(_) => panic!("a rendered placeholder above 512 bytes must be refused"),
        Err(err) => err,
    };
    assert!(err.contains("redaction_placeholder"), "{err}");
}

/// Two-pass compounding policy whose regexes match only digits in VALUE
/// content (never a JSON key) and whose final placeholder (`x…`) matches no
/// regex, so without the growth budget the redaction is complete and clean.
fn compounding_digit_policy(scan_fields: &str) -> AiResponseGuard {
    make_plugin(json!({
        "blocked_patterns": [
            {"name": "8".repeat(128), "regex": "7"},
            {"name": "x".repeat(128), "regex": "8"}
        ],
        "redaction_placeholder": "{type}",
        "scan_fields": scan_fields,
        "action": "redact"
    }))
}

fn chat_body(contents: &[String]) -> Vec<u8> {
    let choices: Vec<_> = contents
        .iter()
        .map(|content| json!({"message": {"content": content}}))
        .collect();
    serde_json::to_vec(&json!({ "choices": choices })).unwrap()
}

/// Sequential patterns compound: pass 2 rewrites every byte pass 1 wrote.
/// "77777" grows to 640 bytes, then to 81 920, past the 64 KiB floor of the
/// per-response growth allowance. Without the allowance this rewrite is
/// complete and leaves no residual, so the refusal is the budget's doing.
#[tokio::test]
async fn compounding_structured_redaction_fails_closed_within_budget() {
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    // Control: the same policy on one digit (128 × 128 = 16 KiB) redacts.
    for scan_fields in ["content", "all"] {
        let plugin = compounding_digit_policy(scan_fields);
        let small = chat_body(&["7".to_string()]);
        let redacted =
            transform_on_fresh_context(&plugin, &small, Some("application/json"), &headers)
                .await
                .unwrap_or_else(|| panic!("{scan_fields}: a within-budget rewrite must succeed"));
        let value: serde_json::Value = serde_json::from_slice(&redacted).unwrap();
        assert_eq!(
            value["choices"][0]["message"]["content"],
            "x".repeat(128 * 128)
        );
    }

    let body = chat_body(&["77777".to_string()]);
    for scan_fields in ["content", "all"] {
        let plugin = compounding_digit_policy(scan_fields);
        assert!(
            transform_on_fresh_context(&plugin, &body, Some("application/json"), &headers)
                .await
                .is_none(),
            "{scan_fields}: no partially redacted document may be produced"
        );
        let mut ctx = ctx_with_content_type("POST", "application/json");
        let result = plugin
            .on_response_body(&mut ctx, 200, &mut headers.clone(), &body)
            .await;
        assert!(
            matches!(result, PluginResult::Reject { .. }),
            "{scan_fields}: a redaction that cannot complete inside its budget must reject"
        );
    }
}

/// The allowance is per RESPONSE, not per string: six strings that each grow
/// by ~12.7 KB fit individually but together exceed the 64 KiB floor.
#[tokio::test]
async fn structured_redaction_budget_is_aggregate_across_strings_and_events() {
    let plugin = make_plugin(json!({
        "blocked_patterns": [{"name": "x".repeat(128), "regex": "7"}],
        "redaction_placeholder": "{type}",
        "action": "redact"
    }));
    let part = "7".repeat(100);
    let mut json_headers = HashMap::new();
    json_headers.insert("content-type".to_string(), "application/json".to_string());

    // Control: two such strings (~25 KB of growth) redact normally.
    let two = chat_body(&vec![part.clone(); 2]);
    assert!(
        transform_on_fresh_context(&plugin, &two, Some("application/json"), &json_headers)
            .await
            .is_some(),
        "two strings stay inside the allowance"
    );

    let six = chat_body(&vec![part.clone(); 6]);
    assert!(
        transform_on_fresh_context(&plugin, &six, Some("application/json"), &json_headers)
            .await
            .is_none(),
        "combined growth across strings must exhaust the shared allowance"
    );
    let mut ctx = ctx_with_content_type("POST", "application/json");
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers.clone(), &six)
            .await,
        PluginResult::Reject { .. }
    ));

    // The same aggregate across buffered SSE events.
    let two_events = openai_sse_body(&[part.as_str(), part.as_str()]);
    assert!(
        transform_on_fresh_context(
            &plugin,
            &two_events,
            Some("text/event-stream"),
            &sse_headers()
        )
        .await
        .is_some(),
        "two events stay inside the allowance"
    );
    let six_events = openai_sse_body(&[part.as_str(); 6]);
    assert!(
        transform_on_fresh_context(
            &plugin,
            &six_events,
            Some("text/event-stream"),
            &sse_headers()
        )
        .await
        .is_none(),
        "combined growth across SSE events must exhaust the shared allowance"
    );
}

#[tokio::test]
async fn ordinary_expanding_redaction_still_succeeds() {
    let plugin = make_plugin(json!({
        "blocked_patterns": [{"name": "digit", "regex": "[0-9]"}],
        "action": "redact"
    }));
    let body = serde_json::to_vec(&json!({
        "choices": [{"message": {"content": "code 1234"}}]
    }))
    .unwrap();
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    let transformed =
        transform_on_fresh_context(&plugin, &body, Some("application/json"), &headers)
            .await
            .expect("a modest expansion redacts normally");
    let value: serde_json::Value = serde_json::from_slice(&transformed).unwrap();
    assert_eq!(
        value["choices"][0]["message"]["content"],
        "code [REDACTED:digit][REDACTED:digit][REDACTED:digit][REDACTED:digit]"
    );
}

/// `\b` does not match the empty string, so admission accepts it, but it only
/// ever produces zero-width spans. With a later `\w+` pass and a literal `!`
/// placeholder, main inserted `!` at every boundary, then collapsed the words,
/// and delivered a clean but amplified rewrite. The runtime refusal must stop
/// it at the first zero-width match instead.
#[tokio::test]
async fn runtime_zero_width_matches_are_refused_by_every_redaction_path() {
    for scan_fields in ["all", "content"] {
        let plugin = make_plugin(json!({
            "blocked_patterns": [
                {"name": "boundary", "regex": "\\b"},
                {"name": "word", "regex": "\\w+"}
            ],
            "redaction_placeholder": "!",
            "scan_fields": scan_fields,
            "action": "redact"
        }));
        let mut headers = HashMap::new();
        if scan_fields == "all" {
            headers.insert("content-type".to_string(), "text/plain".to_string());
            assert!(
                transform_on_fresh_context(&plugin, b"hello world", Some("text/plain"), &headers)
                    .await
                    .is_none(),
                "whole-body text redaction must refuse zero-width spans"
            );
        }
        headers.insert("content-type".to_string(), "application/json".to_string());
        let body = br#"{"choices":[{"message":{"content":"hello world"}}]}"#;
        assert!(
            transform_on_fresh_context(&plugin, body, Some("application/json"), &headers)
                .await
                .is_none(),
            "{scan_fields}: structured redaction must refuse zero-width spans"
        );
    }
}

/// A grow-then-shrink policy (`7` → 128 bytes, then the run → one byte) spends
/// no net allowance. Every rewritten scalar must still come out exact, and the
/// retained strings are compacted rather than keeping the amplified
/// intermediate capacity.
#[tokio::test]
async fn grow_then_shrink_redaction_across_many_fields_is_exact() {
    let plugin = make_plugin(json!({
        "blocked_patterns": [
            {"name": "8".repeat(128), "regex": "7"},
            {"name": "x", "regex": "8+"}
        ],
        "redaction_placeholder": "{type}",
        "action": "redact"
    }));
    let contents = vec!["7".repeat(512); 64];
    let body = chat_body(&contents);
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    let redacted = transform_on_fresh_context(&plugin, &body, Some("application/json"), &headers)
        .await
        .expect("a shrinking rewrite spends no allowance");
    let value: serde_json::Value = serde_json::from_slice(&redacted).unwrap();
    for index in 0..64 {
        assert_eq!(value["choices"][index]["message"]["content"], "x");
    }
}

/// Re-serializing a tool-argument document can multiply a placeholder (a
/// control character becomes `\u0000`, six bytes). That growth is charged
/// too, so a rewrite whose decoded leaves fit the allowance but whose
/// serialized form does not is refused on the JSON and SSE paths.
#[tokio::test]
async fn tool_argument_serialization_growth_is_charged() {
    let plugin = make_plugin(json!({
        "blocked_patterns": [{"name": "digit", "regex": "7"}],
        "redaction_placeholder": "\u{0}".repeat(512),
        "action": "redact"
    }));
    let call = |count: usize| serde_json::to_string(&json!({"a": "7".repeat(count)})).unwrap();
    let json_body = |count: usize| {
        serde_json::to_vec(&json!({"choices": [{"message": {"tool_calls": [{
            "type": "function",
            "function": {"name": "f", "arguments": call(count)}
        }]}}]}))
        .unwrap()
    };
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    // Control: 18 matches. Leaf growth (~55 KB escaped) and the embedded
    // argument string (~64.5 KB once escaped again) both fit the 64 KiB floor.
    assert!(
        transform_on_fresh_context(&plugin, &json_body(18), Some("application/json"), &headers)
            .await
            .is_some()
    );
    // 20 matches: the leaves (~61 KB escaped) fit, but embedding the
    // re-serialized argument document escapes it again (~71.7 KB), which only
    // the argument-serialization charge catches.
    assert!(
        transform_on_fresh_context(&plugin, &json_body(20), Some("application/json"), &headers)
            .await
            .is_none(),
        "escaping growth of re-serialized arguments must be charged"
    );

    let sse = |count: usize| {
        let frame = json!({"choices": [{"index": 0, "delta": {"tool_calls": [{
            "index": 0,
            "function": {"name": "f", "arguments": call(count)}
        }]}}]});
        format!("data: {frame}\n\ndata: [DONE]\n\n").into_bytes()
    };
    assert!(
        transform_on_fresh_context(&plugin, &sse(18), Some("text/event-stream"), &sse_headers())
            .await
            .is_some()
    );
    assert!(
        transform_on_fresh_context(&plugin, &sse(20), Some("text/event-stream"), &sse_headers())
            .await
            .is_none(),
        "the SSE argument path charges the same serialization growth"
    );
}

#[test]
fn repeated_built_in_pattern_names_are_refused_before_compilation() {
    let repeated = vec!["ssn"; 5000];
    let err = match AiResponseGuard::new(&json!({"pii_patterns": repeated})) {
        Ok(_) => panic!("a repeated built-in name must be refused"),
        Err(err) => err,
    };
    assert!(err.contains("repeats built-in pattern"), "{err}");
    assert!(AiResponseGuard::new(&json!({"pii_patterns": ["ssn", "email"]})).is_ok());
}

/// The growth allowance is shared across every rewritten protobuf string in
/// every frame of one response.
#[tokio::test]
async fn grpc_redaction_budget_is_aggregate_across_frames() {
    let plugin = make_plugin(json!({
        "action": "redact",
        "blocked_patterns": [{"name": "x".repeat(128), "regex": "7"}],
        "redaction_placeholder": "{type}",
        "grpc": {
            "descriptor_path": grpc_descriptor_path(),
            "methods": {
                "/test.Greeter/SayHello": {"response_type": "test.HelloResponse"}
            }
        }
    }));
    let body = |frames: usize| -> Vec<u8> {
        (0..frames)
            .flat_map(|_| grpc_frame(&hello_response_bytes(&"7".repeat(100))))
            .collect()
    };
    let transform = |bytes: Vec<u8>| {
        let plugin = &plugin;
        async move {
            let mut ctx = grpc_ctx("/test.Greeter/SayHello");
            let _ = plugin
                .on_response_body(&mut ctx, 200, &mut grpc_headers(), &bytes)
                .await;
            plugin
                .transform_response_body_with_context(
                    &mut ctx,
                    &bytes,
                    Some("application/grpc"),
                    &grpc_headers(),
                )
                .await
        }
    };
    // Two frames (~25 KB of growth) fit; six (~76 KB) exhaust the allowance.
    assert!(transform(body(2)).await.is_some(), "two frames fit");
    assert!(
        transform(body(6)).await.is_none(),
        "combined growth across frames must exhaust the shared allowance"
    );
}

/// The growth allowance is also capped by the window that covers the
/// rewritten candidate, so inspection refuses a structured rewrite that could
/// only be built larger than this response's retained ceiling.
#[tokio::test]
async fn structured_redaction_budget_respects_the_covering_window() {
    let plugin = make_plugin(json!({
        "blocked_patterns": [{"name": "x".repeat(128), "regex": "7"}],
        "redaction_placeholder": "{type}",
        "action": "redact"
    }));
    let content = format!("{} {}", "7".repeat(512), "a".repeat(32_000));
    let body = chat_body(&[content]);
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    // Control: under an ordinary ceiling the ~65 KB rewrite is promised.
    let mut roomy = ctx_with_content_type("POST", "application/json");
    assert!(matches!(
        plugin
            .on_response_body(&mut roomy, 200, &mut headers.clone(), &body)
            .await,
        PluginResult::Continue
    ));

    // A 64 KiB window over a ~32 KiB body leaves ~32 KiB of room, below the
    // ~65 KB the rewrite needs: inspection must refuse instead of building it.
    let mut ctx = ctx_with_content_type("POST", "application/json");
    ctx.max_response_body_size_bytes = 64 * 1024;
    assert!(body.len() < ctx.max_response_body_size_bytes);
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut headers.clone(), &body)
            .await,
        PluginResult::Reject { .. }
    ));
}

/// A refused SSE rewrite (growth allowance or a runtime zero-width match) must
/// fail closed. Before, the refusal looked like "no frame modified": the
/// residual pre-check then scanned the ORIGINAL bytes with placeholders
/// stripped, and content equal to a placeholder made it look clean.
#[tokio::test]
async fn refused_sse_rewrites_fail_closed_at_inspection() {
    let budget_plugin = make_plugin(json!({
        "action": "redact",
        "blocked_patterns": [{"name": "x".repeat(128), "regex": "x"}],
        "redaction_placeholder": "{type}"
    }));
    // 640 `x` = five placeholders' worth; rewriting needs ~81 KB of growth.
    let body = openai_sse_body(&[&"x".repeat(640)]);
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");
    assert!(matches!(
        budget_plugin
            .on_response_body(&mut ctx, 200, &mut sse_headers(), &body)
            .await,
        PluginResult::Reject { .. }
    ));
    assert!(
        transform_on_fresh_context(
            &budget_plugin,
            &body,
            Some("text/event-stream"),
            &sse_headers()
        )
        .await
        .is_none()
    );

    let zero_width = make_plugin(json!({
        "action": "redact",
        "blocked_patterns": [
            {"name": "boundary", "regex": "\\b"},
            {"name": "word", "regex": "\\w+"}
        ],
        "redaction_placeholder": "!"
    }));
    let body = openai_sse_body(&["hello world"]);
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");
    assert!(matches!(
        zero_width
            .on_response_body(&mut ctx, 200, &mut sse_headers(), &body)
            .await,
        PluginResult::Reject { .. }
    ));
}

/// Growth is charged on the JSON-escaped form for every rewritten string, not
/// only tool arguments: a control-character placeholder escapes six-fold.
#[tokio::test]
async fn escaped_placeholder_growth_is_charged_for_completion_strings() {
    let plugin = make_plugin(json!({
        "blocked_patterns": [{"name": "digit", "regex": "7"}],
        "redaction_placeholder": "\u{0}".repeat(512),
        "action": "redact"
    }));
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    // 10 matches: ~30 KB escaped growth fits the 64 KiB floor.
    assert!(
        transform_on_fresh_context(
            &plugin,
            &chat_body(&["7".repeat(10)]),
            Some("application/json"),
            &headers
        )
        .await
        .is_some()
    );
    // 30 matches: 15 KB decoded growth, but ~92 KB once escaped.
    assert!(
        transform_on_fresh_context(
            &plugin,
            &chat_body(&["7".repeat(30)]),
            Some("application/json"),
            &headers
        )
        .await
        .is_none()
    );
    let sse = |count: usize| openai_sse_body(&[&"7".repeat(count)]);
    assert!(
        transform_on_fresh_context(&plugin, &sse(10), Some("text/event-stream"), &sse_headers())
            .await
            .is_some()
    );
    assert!(
        transform_on_fresh_context(&plugin, &sse(30), Some("text/event-stream"), &sse_headers())
            .await
            .is_none()
    );
}

/// The live-capacity bound still admits a grow-then-shrink rewrite whose
/// intermediate nearly fills a 64 KiB window: the shrinking pass reserves only
/// the room the resident intermediate leaves.
#[tokio::test]
async fn grow_then_shrink_fits_a_tight_window() {
    let plugin = make_plugin(json!({
        "blocked_patterns": [
            {"name": "8".repeat(128), "regex": "7"},
            {"name": "x", "regex": "8+"}
        ],
        "redaction_placeholder": "{type}",
        "action": "redact"
    }));
    let body = chat_body(&["7".repeat(480)]);
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    let mut ctx = ctx_with_content_type("POST", "application/json");
    ctx.max_response_body_size_bytes = 64 * 1024;
    let redacted = plugin
        .transform_response_body_with_context(&mut ctx, &body, Some("application/json"), &headers)
        .await
        .expect("intermediate plus result fit the window");
    let value: serde_json::Value = serde_json::from_slice(&redacted).unwrap();
    assert_eq!(value["choices"][0]["message"]["content"], "x");
}

/// Protobuf strings are raw UTF-8, so a placeholder that is shorter once
/// JSON-escaped than the control characters it replaces must still be charged
/// its raw growth.
#[tokio::test]
async fn grpc_raw_growth_is_charged_even_when_escaped_size_shrinks() {
    let plugin = make_plugin(json!({
        "action": "redact",
        "blocked_patterns": [{"name": "x".repeat(128), "regex": "\\x00{86}"}],
        "redaction_placeholder": "{type}{type}{type}{type}",
        "grpc": {
            "descriptor_path": grpc_descriptor_path(),
            "methods": {
                "/test.Greeter/SayHello": {"response_type": "test.HelloResponse"}
            }
        }
    }));
    let frame = || grpc_frame(&hello_response_bytes(&"\u{0}".repeat(860)));
    let body: Vec<u8> = (0..20).flat_map(|_| frame()).collect();
    // Each frame grows 10 x (512 - 86) = 4 260 raw bytes; twenty frames need
    // ~85 KB against a ~70 KB allowance even though the escaped size shrinks.
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    let _ = plugin
        .on_response_body(&mut ctx, 200, &mut grpc_headers(), &body)
        .await;
    assert!(
        plugin
            .transform_response_body_with_context(
                &mut ctx,
                &body,
                Some("application/grpc"),
                &grpc_headers(),
            )
            .await
            .is_none()
    );
}

/// Negative control for the live-capacity bound: a same-size second pass
/// (`8` → `x`, one byte each) would need a second ~61 KB buffer beside the
/// resident ~61 KB intermediate, which does not fit a 64 KiB window, even
/// though the final output and its growth charge would.
#[tokio::test]
async fn second_pass_cannot_double_the_live_capacity() {
    let plugin = make_plugin(json!({
        "blocked_patterns": [
            {"name": "8".repeat(128), "regex": "7"},
            {"name": "x", "regex": "8"}
        ],
        "redaction_placeholder": "{type}",
        "action": "redact"
    }));
    let body = chat_body(&["7".repeat(480)]);
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    let mut ctx = ctx_with_content_type("POST", "application/json");
    ctx.max_response_body_size_bytes = 64 * 1024;
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut headers.clone(), &body)
            .await,
        PluginResult::Reject { .. }
    ));
    let mut ctx = ctx_with_content_type("POST", "application/json");
    ctx.max_response_body_size_bytes = 64 * 1024;
    assert!(
        plugin
            .transform_response_body_with_context(
                &mut ctx,
                &body,
                Some("application/json"),
                &headers
            )
            .await
            .is_none()
    );
}
/// Issue #6624: provider-chosen choice/output indexes cannot grow the guard's
/// SSE accumulators without bound. Past the per-family ceiling the excess is
/// folded, and an enforcing guard treats the stream as uninspectable instead
/// of allowing on merged text.
#[tokio::test]
async fn sse_index_families_past_the_ceiling_fail_closed() {
    let plugin = make_plugin(json!({
        "blocked_phrases": ["never-present-phrase"],
        "action": "reject"
    }));
    type FrameBuilder = fn(usize) -> serde_json::Value;
    fn chat_content(i: usize) -> serde_json::Value {
        json!({"choices": [{"index": i, "delta": {"content": "c"}}]})
    }
    fn chat_refusal(i: usize) -> serde_json::Value {
        json!({"choices": [{"index": i, "delta": {"refusal": "r"}}]})
    }
    fn legacy_function_call(i: usize) -> serde_json::Value {
        json!({"choices": [{"index": i, "delta": {"function_call": {"name": "n"}}}]})
    }
    fn responses_refusal(i: usize) -> serde_json::Value {
        json!({"type": "response.refusal.delta", "output_index": i, "delta": "r"})
    }
    let frame_sets: [(&str, FrameBuilder); 4] = [
        ("chat content (shared reassembler)", chat_content),
        ("chat refusal (guard side accumulator)", chat_refusal),
        (
            "legacy function_call name (guard side accumulator)",
            legacy_function_call,
        ),
        (
            "Responses refusal (guard side accumulator)",
            responses_refusal,
        ),
    ];
    for (label, frame) in frame_sets {
        let build = |count: usize| -> Vec<u8> {
            let mut body = String::new();
            for i in 0..count {
                body.push_str(&format!("data: {}\n\n", frame(i)));
            }
            body.into_bytes()
        };

        // Control: within the ceiling, a clean stream passes.
        let mut ctx = ctx_with_content_type("POST", "text/event-stream");
        let result = plugin
            .on_response_body(&mut ctx, 200, &mut sse_headers(), &build(8))
            .await;
        assert!(
            matches!(result, PluginResult::Continue),
            "{label}: a small clean stream must pass: {result:?}"
        );

        let mut ctx = ctx_with_content_type("POST", "text/event-stream");
        let result = plugin
            .on_response_body(&mut ctx, 200, &mut sse_headers(), &build(300))
            .await;
        assert!(
            matches!(result, PluginResult::Reject { .. }),
            "{label}: folded index families must fail closed: {result:?}"
        );
    }
}

// ══════════════════════════════════════════════════════════════════════
//  Production-launch review fixes
// ══════════════════════════════════════════════════════════════════════

fn json_headers() -> HashMap<String, String> {
    HashMap::from([("content-type".to_string(), "application/json".to_string())])
}

fn rejected_metadata(ctx: &RequestContext) -> Option<&str> {
    ctx.metadata
        .get("ai_response_guard_rejected")
        .map(String::as_str)
}

// ─── ai_response_guard-SOL-1 / MUSE-4: duplicate JSON members ─────────

#[tokio::test]
async fn duplicate_member_with_escaped_pii_is_refused_by_enforcing_actions() {
    // serde keeps the last `x`; the first carries an escaped email that the
    // raw pass cannot see (`\u0040`, not `@`) and the decoded pass never sees.
    let body = br#"{"x":"user\u0040example.com","x":"safe"}"#;
    for action in ["reject", "redact"] {
        let plugin = make_plugin(json!({
            "pii_patterns": ["email"], "scan_fields": "all", "action": action
        }));
        let mut ctx = ctx_with_content_type("POST", "application/json");
        assert!(
            matches!(
                plugin
                    .on_response_body(&mut ctx, 200, &mut json_headers(), body)
                    .await,
                PluginResult::Reject {
                    status_code: 502,
                    ..
                }
            ),
            "{action}: an ambiguous duplicate-member body must fail closed"
        );
        assert_eq!(rejected_metadata(&ctx), Some("ambiguous_json_document"));
        // The context-free transform is representation-safe on its own.
        assert!(
            transform_on_fresh_context(&plugin, body, Some("application/json"), &json_headers())
                .await
                .is_none()
        );
    }

    let warner = make_plugin(json!({
        "pii_patterns": ["email"], "scan_fields": "all", "action": "warn"
    }));
    let mut ctx = ctx_with_content_type("POST", "application/json");
    assert!(matches!(
        warner
            .on_response_body(&mut ctx, 200, &mut json_headers(), body)
            .await,
        PluginResult::Continue
    ));
    assert_eq!(
        ctx.metadata
            .get("ai_response_guard_warning")
            .map(String::as_str),
        Some("ambiguous_json_document")
    );
}

#[tokio::test]
async fn content_mode_duplicate_governed_field_is_refused() {
    let plugin = make_plugin(json!({"pii_patterns": ["ssn"], "action": "reject"}));
    for body in [
        // A literal duplicate governed field.
        br#"{"choices":[{"message":{"content":"SSN 123-45-6789","content":"clean"}}]}"#.as_slice(),
        // Escaped-equivalent member names are the same member.
        br#"{"choices":[{"message":{"content":"SSN 123-45-6789","cont\u0065nt":"clean"}}]}"#
            .as_slice(),
    ] {
        let mut ctx = ctx_with_content_type("POST", "application/json");
        assert!(
            matches!(
                plugin
                    .on_response_body(&mut ctx, 200, &mut json_headers(), body)
                    .await,
                PluginResult::Reject { .. }
            ),
            "duplicate governed field passed: {}",
            String::from_utf8_lossy(body)
        );
        assert_eq!(rejected_metadata(&ctx), Some("ambiguous_json_document"));
    }

    // Control: the same document without the duplicate is inspected normally.
    let mut ctx = ctx_with_content_type("POST", "application/json");
    assert!(matches!(
        plugin
            .on_response_body(
                &mut ctx,
                200,
                &mut json_headers(),
                br#"{"choices":[{"message":{"content":"clean"}}]}"#,
            )
            .await,
        PluginResult::Continue
    ));
}

#[tokio::test]
async fn duplicate_member_tool_arguments_are_refused() {
    let arguments = r#"{"x":"user\u0040example.com","x":"safe"}"#;
    let body = serde_json::to_vec(&json!({
        "choices": [{"message": {"tool_calls": [{
            "function": {"name": "lookup", "arguments": arguments}
        }]}}]
    }))
    .unwrap();
    for scan_fields in ["content", "all"] {
        let plugin = make_plugin(json!({
            "pii_patterns": ["email"], "scan_fields": scan_fields, "action": "reject"
        }));
        let mut ctx = ctx_with_content_type("POST", "application/json");
        assert!(
            matches!(
                plugin
                    .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
                    .await,
                PluginResult::Reject { .. }
            ),
            "{scan_fields}: a duplicate-member argument document passed"
        );
        assert_eq!(rejected_metadata(&ctx), Some("ambiguous_json_document"));
    }
}

#[tokio::test]
async fn duplicate_member_sse_payloads_and_reassembled_arguments_are_refused() {
    let plugin = make_plugin(json!({"pii_patterns": ["email"], "action": "reject"}));
    // One frame with a duplicate governed member.
    let frame = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":",
        "{\"content\":\"user\\u0040example.com\",\"content\":\"safe\"}}]}\n\n",
        "data: [DONE]\n\n"
    );
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut sse_headers(), frame.as_bytes())
            .await,
        PluginResult::Reject { .. }
    ));
    assert_eq!(rejected_metadata(&ctx), Some("ambiguous_json_document"));

    // Tool arguments whose duplicate member only exists once the deltas are
    // reassembled across frames.
    let split = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,",
        "\"id\":\"call_1\",\"function\":{\"name\":\"lookup\",",
        "\"arguments\":\"{\\\"x\\\":\\\"user\\\\u0040example.com\\\",\"}}]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,",
        "\"function\":{\"arguments\":\"\\\"x\\\":\\\"safe\\\"}\"}}]}}]}\n\n",
        "data: [DONE]\n\n"
    );
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut sse_headers(), split.as_bytes())
            .await,
        PluginResult::Reject { .. }
    ));
    assert_eq!(rejected_metadata(&ctx), Some("uninspectable_sse"));
}

#[tokio::test]
async fn require_json_alone_accepts_duplicate_members() {
    // Duplicates do not change whether the bytes parse, and no rule here
    // decides on member values.
    let plugin = make_plugin(json!({"require_json": true}));
    let mut ctx = ctx_with_content_type("POST", "application/json");
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), br#"{"a":1,"a":2}"#)
            .await,
        PluginResult::Continue
    ));
}

// ─── ai_response_guard-SOL-2: router-free gRPC enrollment ─────────────

#[test]
fn grpc_enrolled_guard_joins_the_backend_path_boundary() {
    assert!(grpc_guard("reject").requires_backend_path_resolution());
    assert!(!make_plugin(json!({"pii_patterns": ["email"]})).requires_backend_path_resolution());
}

#[tokio::test]
async fn grpc_bound_backend_path_decides_enrollment_without_method_router() {
    let plugin = grpc_guard("reject");
    let body = grpc_frame(&hello_response_bytes("ops@example.com"));

    // `listen_path: /api` stripped and `backend_path: /test.Greeter`
    // assembled: the client sends `/api/SayHello`, the backend serves the
    // enrolled method.
    let mut ctx = grpc_ctx("/api/SayHello");
    assert!(
        !plugin.should_buffer_response_body(&ctx),
        "precondition: the client path alone is not enrolled"
    );
    ferrum_edge::_test_support::bind_authorized_backend_path_for_test(
        &mut ctx,
        "/test.Greeter/SayHello",
    );
    assert!(plugin.should_buffer_response_body(&ctx));
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut grpc_headers(), &body)
            .await,
        PluginResult::Reject { .. }
    ));

    // The reverse transition: an enrolled client path routed to another
    // backend method keeps streaming and is not inspected.
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    ferrum_edge::_test_support::bind_authorized_backend_path_for_test(
        &mut ctx,
        "/test.Greeter/Other",
    );
    assert!(!plugin.should_buffer_response_body(&ctx));
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut grpc_headers(), &body)
            .await,
        PluginResult::Continue
    ));
}

/// Before the backend path is bound (a pre-dispatch synthetic reply), an empty
/// `grpc_full_method` names no method and falls through to the request path,
/// and a prefixed request path selects its trailing `/Service/Method`.
#[tokio::test]
async fn grpc_pre_bind_resolution_falls_through_empty_metadata_and_canonicalizes() {
    let plugin = grpc_guard("reject");
    let body = grpc_frame(&hello_response_bytes("ops@example.com"));

    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    ctx.metadata
        .insert("grpc_full_method".to_string(), String::new());
    assert!(plugin.should_buffer_response_body(&ctx));
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut grpc_headers(), &body)
            .await,
        PluginResult::Reject { .. }
    ));

    let mut ctx = grpc_ctx("/api/test.Greeter/SayHello");
    assert!(plugin.should_buffer_response_body(&ctx));
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut grpc_headers(), &body)
            .await,
        PluginResult::Reject { .. }
    ));
}

/// Plugin-writable `grpc_full_method` metadata never outranks the private bound
/// backend path, in either direction, and the bound path selects on its
/// canonical trailing `/Service/Method` (the `body_validator` #6845 rule).
#[tokio::test]
async fn grpc_bound_backend_path_outranks_plugin_writable_method_metadata() {
    let plugin = grpc_guard("reject");
    let body = grpc_frame(&hello_response_bytes("ops@example.com"));

    // Metadata naming an unenrolled method cannot un-enroll the backend's
    // enrolled method and stream its response past inspection.
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    ferrum_edge::_test_support::bind_authorized_backend_path_for_test(
        &mut ctx,
        "/test.Greeter/SayHello",
    );
    ctx.metadata.insert(
        "grpc_full_method".to_string(),
        "test.Greeter/Other".to_string(),
    );
    assert!(plugin.should_buffer_response_body(&ctx));
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut grpc_headers(), &body)
            .await,
        PluginResult::Reject { .. }
    ));

    // Nor can metadata enroll a method the backend is not serving.
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    ferrum_edge::_test_support::bind_authorized_backend_path_for_test(
        &mut ctx,
        "/test.Greeter/Other",
    );
    ctx.metadata.insert(
        "grpc_full_method".to_string(),
        "/test.Greeter/SayHello".to_string(),
    );
    assert!(!plugin.should_buffer_response_body(&ctx));

    // An upstream base path in front of the method does not hide it.
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    ferrum_edge::_test_support::bind_authorized_backend_path_for_test(
        &mut ctx,
        "/base/test.Greeter/SayHello",
    );
    assert!(plugin.should_buffer_response_body(&ctx));
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut grpc_headers(), &body)
            .await,
        PluginResult::Reject { .. }
    ));
}

// ─── ai_response_guard-SOL-3: empty synthetic successes ──────────────

#[tokio::test]
async fn empty_synthetic_success_runs_structural_rules() {
    for config in [
        json!({"require_json": true}),
        json!({"required_fields": ["choices"]}),
    ] {
        let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(make_plugin(config.clone()))];
        let mut ctx = ctx_with_content_type("POST", "application/json");
        let mut status = 200;
        let mut headers = json_headers();
        let mut body = bytes::Bytes::new();
        ferrum_edge::_test_support::finalize_synthetic_response_for_test(
            &plugins,
            &mut ctx,
            &mut status,
            &mut headers,
            &mut body,
        )
        .await;
        assert_eq!(
            status, 502,
            "{config}: an empty synthetic 200 bypassed the guard"
        );
        assert_eq!(rejected_metadata(&ctx), Some("empty_response_body"));
    }

    // Content-only rules and no-content statuses keep the empty answer.
    for (config, start_status) in [
        (json!({"pii_patterns": ["email"]}), 200),
        (json!({"require_json": true}), 204),
    ] {
        let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(make_plugin(config.clone()))];
        let mut ctx = ctx_with_content_type("POST", "application/json");
        let mut status = start_status;
        let mut headers = json_headers();
        let mut body = bytes::Bytes::new();
        ferrum_edge::_test_support::finalize_synthetic_response_for_test(
            &plugins,
            &mut ctx,
            &mut status,
            &mut headers,
            &mut body,
        )
        .await;
        assert_eq!(status, start_status, "{config}");
    }

    let plugin = make_plugin(json!({"require_json": true}));
    let ctx = ctx_with_content_type("POST", "application/json");
    assert!(plugin.should_process_empty_synthetic_response_body(&ctx, 200));
    assert!(!plugin.should_process_empty_synthetic_response_body(&ctx, 204));
    assert!(!plugin.should_process_empty_synthetic_response_body(&ctx, 500));
    let head = ctx_with_content_type("HEAD", "application/json");
    assert!(!plugin.should_process_empty_synthetic_response_body(&head, 200));
}

// ─── ai_response_guard-SOL-4: gRPC placeholders are not residual ──────

fn grpc_self_matching_redactor() -> AiResponseGuard {
    make_plugin(json!({
        "action": "redact",
        "blocked_patterns": [{"name": "draft", "regex": "draft"}],
        "grpc": {
            "descriptor_path": grpc_descriptor_path(),
            "methods": {
                "/test.Greeter/SayHello": {"response_type": "test.HelloResponse"}
            }
        }
    }))
}

#[tokio::test]
async fn grpc_redaction_accepts_its_own_self_matching_placeholder() {
    for gzip in [false, true] {
        let plugin = grpc_self_matching_redactor();
        let payload = hello_response_bytes("draft");
        let body = if gzip {
            gzip_grpc_frame(&payload)
        } else {
            grpc_frame(&payload)
        };
        let mut headers = grpc_headers();
        if gzip {
            headers.insert("grpc-encoding".to_string(), "gzip".to_string());
        }
        let mut ctx = grpc_ctx("/test.Greeter/SayHello");
        assert!(
            matches!(
                plugin
                    .on_response_body(&mut ctx, 200, &mut headers, &body)
                    .await,
                PluginResult::Continue
            ),
            "gzip={gzip}: a fully redactable message must not be rejected"
        );
        let redacted = plugin
            .transform_response_body_with_context(
                &mut ctx,
                &body,
                Some("application/grpc"),
                &headers,
            )
            .await
            .expect("the verified redaction must be installed");
        if !gzip {
            assert_eq!(
                hello_response_text(&grpc_frame_payloads(&redacted)[0]),
                "[REDACTED:draft]"
            );
        }
        assert!(
            matches!(
                plugin
                    .finalize_client_visible_response_body(&mut ctx, 200, &headers, &redacted)
                    .await,
                PluginResult::Continue
            ),
            "gzip={gzip}: the exact verified output must pass the final phase"
        );
    }

    // A later change to the output loses the exemption and is re-detected.
    let plugin = grpc_self_matching_redactor();
    let body = grpc_frame(&hello_response_bytes("draft"));
    let mut ctx = grpc_ctx("/test.Greeter/SayHello");
    let headers = grpc_headers();
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut headers.clone(), &body)
            .await,
        PluginResult::Continue
    ));
    plugin
        .transform_response_body_with_context(&mut ctx, &body, Some("application/grpc"), &headers)
        .await
        .expect("redaction installed");
    let mutated = grpc_frame(&hello_response_bytes("[REDACTED:draft] draft"));
    assert!(matches!(
        plugin
            .finalize_client_visible_response_body(&mut ctx, 200, &headers, &mutated)
            .await,
        PluginResult::Reject { .. }
    ));
}

// ─── ai_response_guard-MUSE-1: reasoning and tool fields ──────────────

fn reasoning_and_tool_bodies() -> Vec<(&'static str, serde_json::Value)> {
    vec![
        (
            "anthropic thinking",
            json!({"content": [
                {"type": "thinking", "thinking": "The SSN is 123-45-6789", "signature": "sig"},
                {"type": "text", "text": "Done."}
            ]}),
        ),
        (
            "converse toolUse",
            json!({"output": {"message": {"content": [{"toolUse": {
                "toolUseId": "t1", "name": "lookup", "input": {"ssn": "123-45-6789"}
            }}]}}}),
        ),
        (
            "converse reasoningContent",
            json!({"output": {"message": {"content": [
                {"reasoningContent": {"reasoningText": {"text": "ssn 123-45-6789"}}},
                {"text": "ok"}
            ]}}}),
        ),
        (
            "responses reasoning summary",
            json!({"output": [{"type": "reasoning", "summary": [
                {"type": "summary_text", "text": "ssn 123-45-6789"}
            ]}]}),
        ),
        (
            "chat reasoning_content",
            json!({"choices": [{"message": {"content": "ok", "reasoning_content": "ssn 123-45-6789"}}]}),
        ),
        (
            "chat reasoning",
            json!({"choices": [{"message": {"content": "ok", "reasoning": "ssn 123-45-6789"}}]}),
        ),
    ]
}

#[tokio::test]
async fn content_mode_inspects_reasoning_and_tool_fields() {
    let plugin = make_plugin(json!({"pii_patterns": ["ssn"], "action": "reject"}));
    for (label, value) in reasoning_and_tool_bodies() {
        let body = serde_json::to_vec(&value).unwrap();
        let mut ctx = ctx_with_content_type("POST", "application/json");
        assert!(
            matches!(
                plugin
                    .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
                    .await,
                PluginResult::Reject { .. }
            ),
            "{label}: PII in a client-visible field passed content mode"
        );
    }
}

#[tokio::test]
async fn content_mode_redacts_reasoning_and_tool_fields() {
    for (label, value) in reasoning_and_tool_bodies() {
        let (status, _, body) = publish_guarded_response(
            json!({"pii_patterns": ["ssn"], "action": "redact"}),
            "application/json",
            None,
            serde_json::to_vec(&value).unwrap(),
        )
        .await;
        assert_eq!(status, 200, "{label}");
        let delivered = String::from_utf8(body.to_vec()).unwrap();
        assert!(!delivered.contains("123-45-6789"), "{label}: {delivered}");
        assert!(
            delivered.contains("[REDACTED:pii:ssn]"),
            "{label}: {delivered}"
        );
    }
}

#[tokio::test]
async fn streamed_reasoning_deltas_are_reassembled() {
    let plugin = make_plugin(json!({"pii_patterns": ["ssn"], "action": "reject"}));
    for key in ["reasoning_content", "reasoning"] {
        let mut body = String::new();
        for fragment in ["ssn 123-", "45-6789"] {
            let frame = json!({"choices": [{"index": 0, "delta": {key: fragment}}]});
            body.push_str(&format!("data: {frame}\n\n"));
        }
        body.push_str("data: [DONE]\n\n");
        let mut ctx = ctx_with_content_type("POST", "text/event-stream");
        assert!(
            matches!(
                plugin
                    .on_response_body(&mut ctx, 200, &mut sse_headers(), body.as_bytes())
                    .await,
                PluginResult::Reject { .. }
            ),
            "{key}: a match split across reasoning deltas passed"
        );
        assert_eq!(rejected_metadata(&ctx), Some("pii:ssn"), "{key}");
    }

    let mut body = String::new();
    for fragment in ["ssn 123-", "45-6789"] {
        let frame = json!({
            "type": "response.reasoning_summary_text.delta",
            "output_index": 0, "delta": fragment
        });
        body.push_str(&format!("data: {frame}\n\n"));
    }
    let mut ctx = ctx_with_content_type("POST", "text/event-stream");
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut sse_headers(), body.as_bytes())
            .await,
        PluginResult::Reject { .. }
    ));
}

// ─── ai_response_guard-MUSE-3: final phase reuses a complete decision ─

#[tokio::test]
async fn final_phase_reuses_an_unchanged_inspection_and_rescans_changes() {
    let plugin = make_plugin(json!({"pii_patterns": ["email"], "action": "warn"}));
    let headers = json_headers();
    let body = br#"{"choices":[{"message":{"content":"mail ops@example.com"}}]}"#;
    let mut ctx = ctx_with_content_type("POST", "application/json");
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut headers.clone(), body)
            .await,
        PluginResult::Continue
    ));
    // Observable proof of reuse: the final phase does not re-run detection,
    // so it does not re-publish the finding cleared here.
    ctx.metadata.remove("ai_response_guard_detected");
    assert!(matches!(
        plugin
            .finalize_client_visible_response_body(&mut ctx, 200, &headers, body)
            .await,
        PluginResult::Continue
    ));
    assert!(!ctx.metadata.contains_key("ai_response_guard_detected"));

    // A different status, media type, or body is inspected afresh.
    for (status, content_type) in [(201, "application/json"), (200, "application/vnd.x+json")] {
        let changed_headers =
            HashMap::from([("content-type".to_string(), content_type.to_string())]);
        assert!(matches!(
            plugin
                .finalize_client_visible_response_body(&mut ctx, status, &changed_headers, body)
                .await,
            PluginResult::Continue
        ));
        assert!(
            ctx.metadata.contains_key("ai_response_guard_detected"),
            "{status} {content_type}: a changed representation was not re-inspected"
        );
        ctx.metadata.remove("ai_response_guard_detected");
    }

    // An enforcing instance still rejects content a later transform moved in.
    let rejecter = make_plugin(json!({"pii_patterns": ["email"], "action": "reject"}));
    let clean = br#"{"choices":[{"message":{"content":"hello"}}]}"#;
    let mut ctx = ctx_with_content_type("POST", "application/json");
    assert!(matches!(
        rejecter
            .on_response_body(&mut ctx, 200, &mut headers.clone(), clean)
            .await,
        PluginResult::Continue
    ));
    assert!(matches!(
        rejecter
            .finalize_client_visible_response_body(&mut ctx, 200, &headers, body)
            .await,
        PluginResult::Reject { .. }
    ));
}

// ─── ai_response_guard-MUSE-5: metadata is a union across instances ───

#[tokio::test]
async fn guard_metadata_keeps_every_instance_finding() {
    let email = make_plugin(json!({"pii_patterns": ["email"], "action": "warn"}));
    let ssn = make_plugin(json!({"pii_patterns": ["ssn"], "action": "warn"}));
    let body = br#"{"choices":[{"message":{"content":"ops@example.com 123-45-6789"}}]}"#;
    let mut ctx = ctx_with_content_type("POST", "application/json");
    for plugin in [&email, &ssn, &email] {
        assert!(matches!(
            plugin
                .on_response_body(&mut ctx, 200, &mut json_headers(), body)
                .await,
            PluginResult::Continue
        ));
    }
    assert_eq!(
        ctx.metadata
            .get("ai_response_guard_detected")
            .map(String::as_str),
        Some("pii:email,pii:ssn"),
        "a later instance must not erase an earlier finding, and a re-run must not repeat it"
    );
}

// ─── ai_response_guard-MUSE-9: allowlist and Luhn confirmation ────────

#[tokio::test]
async fn allowlisted_values_are_not_findings_in_any_action() {
    let allowlist = json!({"values": ["support@example.com"]});
    let allowed = br#"{"choices":[{"message":{"content":"write to support@example.com"}}]}"#;
    let mixed =
        br#"{"choices":[{"message":{"content":"support@example.com or ops@example.com"}}]}"#;

    let rejecter = make_plugin(json!({
        "pii_patterns": ["email"], "action": "reject", "allowlist": allowlist
    }));
    let mut ctx = ctx_with_content_type("POST", "application/json");
    assert!(matches!(
        rejecter
            .on_response_body(&mut ctx, 200, &mut json_headers(), allowed)
            .await,
        PluginResult::Continue
    ));
    let mut ctx = ctx_with_content_type("POST", "application/json");
    assert!(matches!(
        rejecter
            .on_response_body(&mut ctx, 200, &mut json_headers(), mixed)
            .await,
        PluginResult::Reject { .. }
    ));

    let warner = make_plugin(json!({
        "pii_patterns": ["email"], "action": "warn", "allowlist": allowlist
    }));
    let mut ctx = ctx_with_content_type("POST", "application/json");
    assert!(matches!(
        warner
            .on_response_body(&mut ctx, 200, &mut json_headers(), allowed)
            .await,
        PluginResult::Continue
    ));
    assert!(!ctx.metadata.contains_key("ai_response_guard_detected"));

    for scan_fields in ["content", "all"] {
        let (status, _, body) = publish_guarded_response(
            json!({
                "pii_patterns": ["email"], "action": "redact",
                "scan_fields": scan_fields, "allowlist": allowlist
            }),
            "application/json",
            None,
            mixed.to_vec(),
        )
        .await;
        assert_eq!(status, 200, "{scan_fields}");
        let delivered: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            delivered["choices"][0]["message"]["content"],
            "support@example.com or [REDACTED:pii:email]",
            "{scan_fields}"
        );
    }
}

#[tokio::test]
async fn allowlist_patterns_match_whole_values_and_never_excuse_blocked_content() {
    let plugin = make_plugin(json!({
        "custom_pii_patterns": [{"name": "order", "regex": "ORD-\\d+"}],
        "blocked_phrases": ["classified"],
        "action": "reject",
        "allowlist": {"patterns": ["ORD-1\\d*"], "values": ["classified"]}
    }));
    let cases = [
        ("order ORD-123", true),
        ("order ORD-923", false),
        ("this is classified", false),
    ];
    for (text, passes) in cases {
        let body =
            serde_json::to_vec(&json!({"choices": [{"message": {"content": text}}]})).unwrap();
        let mut ctx = ctx_with_content_type("POST", "application/json");
        let result = plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await;
        assert_eq!(
            matches!(result, PluginResult::Continue),
            passes,
            "{text}: {result:?}"
        );
    }

    // `ORD` does not match the whole `ORD-123` match, so it excuses nothing.
    let partial = make_plugin(json!({
        "custom_pii_patterns": [{"name": "order", "regex": "ORD-\\d+"}],
        "allowlist": {"patterns": ["ORD"]}
    }));
    let body =
        serde_json::to_vec(&json!({"choices": [{"message": {"content": "ORD-123"}}]})).unwrap();
    let mut ctx = ctx_with_content_type("POST", "application/json");
    assert!(matches!(
        partial
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
        PluginResult::Reject { .. }
    ));
}

#[test]
fn allowlist_admission_matches_component_schema() {
    let spec: serde_json::Value =
        serde_yaml::from_str(include_str!("../../../openapi.yaml")).unwrap();
    let schema = json!({
        "$ref": "#/components/schemas/AiResponseGuardConfig",
        "components": spec["components"].clone()
    });
    let validator = jsonschema::draft202012::options().build(&schema).unwrap();
    for (allowlist, valid) in [
        (json!({}), true),
        (json!({"values": [], "patterns": []}), true),
        (
            json!({"values": ["support@example.com"], "patterns": ["ORD-\\d+"]}),
            true,
        ),
        (json!({"values": [""]}), false),
        (json!({"patterns": [""]}), false),
        (json!({"values": "support@example.com"}), false),
        (json!({"value": ["support@example.com"]}), false),
        (json!(["support@example.com"]), false),
    ] {
        let config = json!({"pii_patterns": ["email"], "allowlist": allowlist});
        assert_eq!(
            AiResponseGuard::validate_config(&config).is_ok(),
            valid,
            "runtime admission: {config}"
        );
        assert_eq!(
            validator.is_valid(&config),
            valid,
            "schema admission: {config}"
        );
    }
    // Runtime-only: every pattern must compile on its own, so it cannot close
    // the anchoring group, and the byte bound is measured in UTF-8 bytes.
    for allowlist in [
        json!({"patterns": ["("]}),
        json!({"patterns": ["a)|(b"]}),
        json!({"values": ["é".repeat(600)]}),
    ] {
        let config = json!({"pii_patterns": ["email"], "allowlist": allowlist});
        assert!(
            AiResponseGuard::validate_config(&config).is_err(),
            "{config}"
        );
    }
}

#[tokio::test]
async fn credit_card_findings_are_luhn_confirmed() {
    let plugin = make_plugin(json!({"pii_patterns": ["credit_card"], "action": "reject"}));
    for (text, valid) in [
        ("card 4111 1111 1111 1111", true),
        ("card 2223 0031 2200 3222", true),
        ("card 3782 822463 10005", true),
        ("order 4111 1111 1111 1112", false),
        ("order 2223 0031 2200 3223", false),
    ] {
        let body =
            serde_json::to_vec(&json!({"choices": [{"message": {"content": text}}]})).unwrap();
        let mut ctx = ctx_with_content_type("POST", "application/json");
        let result = plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await;
        assert_eq!(
            matches!(result, PluginResult::Reject { .. }),
            valid,
            "{text}: {result:?}"
        );
    }

    let (status, _, body) = publish_guarded_response(
        json!({"pii_patterns": ["credit_card"], "action": "redact"}),
        "application/json",
        None,
        serde_json::to_vec(&json!({"choices": [{"message": {
            "content": "pay 4111-1111-1111-1111, ref 4111-1111-1111-1112"
        }}]}))
        .unwrap(),
    )
    .await;
    assert_eq!(status, 200);
    let delivered: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        delivered["choices"][0]["message"]["content"],
        "pay [REDACTED:pii:credit_card], ref 4111-1111-1111-1112"
    );
}

// ─── ai_response_guard-MUSE-2 / ai_prompt_shield-SOL-4/5: shared catalog ─

fn builtin_regex(name: &str) -> regex::Regex {
    regex::Regex::new(ferrum_edge::plugins::utils::ai_pii::builtin_pii_pattern(name).unwrap())
        .unwrap()
}

/// Whether `text` holds a finding of the built-in `name`, applying its
/// validator the way confirming consumers do.
fn builtin_finds(name: &str, text: &str) -> bool {
    let validator = ferrum_edge::plugins::utils::ai_pii::builtin_pii_validator(name);
    builtin_regex(name)
        .find_iter(text)
        .any(|matched| validator.is_none_or(|valid| valid(matched.as_str())))
}

#[test]
fn shared_catalog_covers_modern_card_key_ip_and_iban_spellings() {
    let anthropic_key = format!("sk-ant-api03-{}", "A".repeat(40));
    let project_key = format!("sk-proj-{}-x_Y9{}", "Ab3".repeat(12), "Q".repeat(8));
    let github_token = format!("ghp_{}", "a".repeat(36));
    let google_key = format!("AIza{}", "B".repeat(35));
    let cases: Vec<(&str, String, bool)> = vec![
        // credit_card
        ("credit_card", "4111-1111-1111-1111".into(), true),
        ("credit_card", "2223003122003222".into(), true),
        ("credit_card", "5555 5555 5555 4444".into(), true),
        ("credit_card", "3782 822463 10005".into(), true),
        ("credit_card", "378282246310005".into(), true),
        ("credit_card", "3782 8224 6310 005".into(), true),
        ("credit_card", "3566 0020 2036 0505".into(), true),
        ("credit_card", "6200000000000005".into(), true),
        ("credit_card", "3056 930902 5904".into(), true),
        ("credit_card", "6011 1111 1111 1117".into(), true),
        ("credit_card", "4111 1111 1111 1112".into(), false),
        ("credit_card", "order 1234 5678 9012 3456".into(), false),
        ("credit_card", "2024 0315 1200 0000".into(), false),
        // api_key
        ("api_key", anthropic_key.clone(), true),
        ("api_key", project_key.clone(), true),
        ("api_key", "sk_liveabcdefghijklmnopqrstuvwxyz".into(), true),
        ("api_key", github_token, true),
        ("api_key", google_key, true),
        ("api_key", "xoxb-1234567890-abcdefABCDEF".into(), true),
        (
            "api_key",
            "token-based-authentication-is-great".into(),
            false,
        ),
        ("api_key", "the secret of the universe".into(), false),
        // ip_address
        ("ip_address", "client 192.168.1.1".into(), true),
        ("ip_address", "2001:db8:85a3:0:0:8a2e:370:7334".into(), true),
        ("ip_address", "2001:db8::1".into(), true),
        ("ip_address", "fe80::1:2".into(), true),
        ("ip_address", "999.999.999.999".into(), false),
        ("ip_address", "256.1.1.1".into(), false),
        ("ip_address", "use std::fmt::Display".into(), false),
        ("ip_address", "a::b::c".into(), false),
        ("ip_address", "12:30:45".into(), false),
        ("ip_address", "00:1A:2B:3C:4D:5E".into(), false),
        // iban
        ("iban", "GB29 NWBK 6016 1331 9268 19".into(), true),
        ("iban", "GB29NWBK60161331926819".into(), true),
        ("iban", "FR1420041010050500013M02606".into(), true),
        ("iban", "NO9386011117947".into(), true),
        ("iban", "XX12ABCD1234567890".into(), false),
    ];
    for (name, text, expected) in cases {
        assert_eq!(builtin_finds(name, &text), expected, "{name}: {text}");
    }

    // A multi-segment key is matched IN FULL, so redaction leaves no suffix.
    for key in [&anthropic_key, &project_key] {
        let text = format!("key {key} end");
        assert_eq!(
            builtin_regex("api_key").replace_all(&text, "[R]"),
            "key [R] end",
            "{key}"
        );
    }
}

#[test]
fn luhn_validator_ignores_separators_and_refuses_other_characters() {
    use ferrum_edge::plugins::utils::ai_pii::luhn_valid_card_number;

    assert!(luhn_valid_card_number("4111111111111111"));
    assert!(luhn_valid_card_number("4111-1111.1111 1111"));
    assert!(luhn_valid_card_number("4111\u{a0}1111\u{a0}1111\u{a0}1111"));
    assert!(!luhn_valid_card_number("4111111111111112"));
    assert!(!luhn_valid_card_number("411111111111"), "12 digits");
    assert!(!luhn_valid_card_number("41111111111111111111"), "20 digits");
    assert!(!luhn_valid_card_number("4111x111111111111"));
}

#[test]
fn transcript_redactor_confirms_cards_and_redacts_whole_keys() {
    use ferrum_edge::plugins::utils::ai_pii::PiiRedactor;

    let redactor = PiiRedactor::from_config(
        &["credit_card".to_string(), "api_key".to_string()],
        &[],
        "[REDACTED:{type}]",
        false,
        None,
        "test",
    )
    .unwrap();
    let key = format!("sk-ant-api03-{}-Zz_9{}", "A".repeat(30), "B".repeat(6));
    assert_eq!(
        redactor.redact(&format!(
            "card 4111111111111111 ref 4111111111111112 key {key}"
        )),
        "card [REDACTED:credit_card] ref 4111111111111112 key [REDACTED:api_key]"
    );
}

#[tokio::test]
async fn prompt_shield_detects_new_card_and_key_formats() {
    use ferrum_edge::plugins::ai_prompt_shield::AiPromptShield;

    let shield = AiPromptShield::new(&json!({"patterns": ["api_key", "credit_card"]})).unwrap();
    for text in [
        format!("use sk-ant-api03-{}", "A".repeat(40)),
        format!("use sk-proj-{}", "Ab3".repeat(10)),
        "card 2223003122003222".to_string(),
        "card 3782 822463 10005".to_string(),
    ] {
        let mut ctx = super::plugin_utils::create_test_context();
        ctx.method = "POST".to_string();
        ctx.headers
            .insert("content-type".to_string(), "application/json".to_string());
        ctx.metadata.insert(
            "request_body".to_string(),
            json!({"model": "m", "messages": [{"role": "user", "content": text}]}).to_string(),
        );
        let mut headers = json_headers();
        assert!(
            matches!(
                shield.before_proxy(&mut ctx, &mut headers).await,
                PluginResult::Reject { .. }
            ),
            "{text}"
        );
    }
}

// ─── PR #6839 fix round 1 ─────────────────────────────────────────────

#[tokio::test]
async fn card_followed_by_a_short_numeric_token_is_still_confirmed() {
    // PR6839-SOL-1: the greedy 17–19-digit tail absorbs ` 123`; the 16-digit
    // card before it must still be a finding.
    let card_and_code = "card 4111 1111 1111 1111 123";
    assert!(builtin_finds("credit_card", card_and_code));
    assert!(
        builtin_finds("credit_card", "6205500000000000004"),
        "a true 19-digit card"
    );
    assert!(!builtin_finds("credit_card", "ref 4111 1111 1111 1112 123"));

    let plugin = make_plugin(json!({"pii_patterns": ["credit_card"], "action": "reject"}));
    let body =
        serde_json::to_vec(&json!({"choices": [{"message": {"content": card_and_code}}]})).unwrap();
    let mut ctx = ctx_with_content_type("POST", "application/json");
    assert!(matches!(
        plugin
            .on_response_body(&mut ctx, 200, &mut json_headers(), &body)
            .await,
        PluginResult::Reject { .. }
    ));

    let (status, _, delivered) = publish_guarded_response(
        json!({"pii_patterns": ["credit_card"], "action": "redact"}),
        "application/json",
        None,
        body,
    )
    .await;
    assert_eq!(status, 200);
    let delivered: serde_json::Value = serde_json::from_slice(&delivered).unwrap();
    assert_eq!(
        delivered["choices"][0]["message"]["content"],
        "card [REDACTED:pii:credit_card]"
    );

    let redactor = ferrum_edge::plugins::utils::ai_pii::PiiRedactor::from_config(
        &["credit_card".to_string()],
        &[],
        "[REDACTED:{type}]",
        false,
        None,
        "test",
    )
    .unwrap();
    assert_eq!(
        redactor.redact(card_and_code),
        "card [REDACTED:credit_card]"
    );
    assert_eq!(
        redactor.redact("ref 4111 1111 1111 1112 123"),
        "ref 4111 1111 1111 1112 123"
    );
}

#[test]
fn api_keys_ending_in_token_punctuation_are_matched_in_full() {
    // PR6839-SOL-2: a 39-character Google key may end in `-` (no word boundary
    // follows it), and provider keys may carry `--` or end in `_`.
    let google_dash = format!("AIza{}-", "A".repeat(34));
    let google_underscore = format!("AIza{}_", "A".repeat(34));
    let doubled = format!("sk-ant-api03-{}--x_y_", "A".repeat(30));
    let trailing_underscore = format!("sk-{}_", "A".repeat(25));
    let regex = builtin_regex("api_key");
    for key in [
        &google_dash,
        &google_underscore,
        &doubled,
        &trailing_underscore,
    ] {
        for (before, after) in [("", ""), ("key ", " end"), ("{\"k\":\"", "\"}")] {
            let text = format!("{before}{key}{after}");
            assert_eq!(
                regex.replace_all(&text, "[R]"),
                format!("{before}[R]{after}"),
                "{text}"
            );
        }
    }
    let redactor = ferrum_edge::plugins::utils::ai_pii::PiiRedactor::from_config(
        &["api_key".to_string()],
        &[],
        "[REDACTED:{type}]",
        false,
        None,
        "test",
    )
    .unwrap();
    assert_eq!(
        redactor.redact(&format!("key {google_dash}")),
        "key [REDACTED:api_key]"
    );
}

#[tokio::test]
async fn guard_redacts_a_google_key_ending_in_a_hyphen() {
    let key = format!("AIza{}-", "A".repeat(34));
    let (status, _, delivered) = publish_guarded_response(
        json!({"pii_patterns": ["api_key"], "action": "redact"}),
        "application/json",
        None,
        serde_json::to_vec(&json!({"choices": [{"message": {"content": key}}]})).unwrap(),
    )
    .await;
    assert_eq!(status, 200);
    let delivered: serde_json::Value = serde_json::from_slice(&delivered).unwrap();
    assert_eq!(
        delivered["choices"][0]["message"]["content"],
        "[REDACTED:pii:api_key]"
    );
}

#[test]
fn trailing_zero_compressed_ipv6_is_matched() {
    // PR6839-SOL-3: three to seven explicit groups followed by `::`.
    let regex = builtin_regex("ip_address");
    for address in [
        "2001:db8:1234::",
        "2001:db8:1234:5::",
        "2001:db8:1:2:3::",
        "2001:db8:1:2:3:4::",
        "1:2:3:4:5:6:7::",
    ] {
        for (before, after) in [("", ""), ("host ", " up"), ("{\"ip\":\"", "\"}")] {
            let text = format!("{before}{address}{after}");
            assert_eq!(
                regex.replace_all(&text, "[R]"),
                format!("{before}[R]{after}"),
                "{text}"
            );
        }
    }
    // A following group is still matched as part of the address, and the
    // excluded two-group and code-like forms stay unmatched.
    assert_eq!(regex.replace_all("2001:db8:1::5", "[R]"), "[R]");
    for text in ["fe80:1::", "use std::fmt::Display", "a::b::c"] {
        assert!(!regex.is_match(text), "{text}");
    }
}
